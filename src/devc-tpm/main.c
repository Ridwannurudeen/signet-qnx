/*
 * devc-tpm: TPM 2.0 driver for QNX 8.0 as a resource manager.
 *
 * /dev/tpm0 follows the Linux character-device contract that every TPM 2.0 stack
 * expects: write() one whole command, then read() its response, on the same open.
 * A second write before the response is read fails with EBUSY. The dispatch loop is
 * single-threaded, so commands from different opens are serialised for free.
 *
 * Usage: devc-tpm [-a physaddr] [-i tis|crb] [-d path] [-q irq] [-v]
 *   -q irq  TIS only: interrupt 1-15, used both as the QNX interrupt and the TIS SIRQ number.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>

struct tpm_ocb;
#define IOFUNC_OCB_T struct tpm_ocb
#define RESMGR_OCB_T struct tpm_ocb
#include <sys/dispatch.h>
#include <sys/iofunc.h>

#include "tpm.h"

struct tpm_ocb {
    iofunc_ocb_t hdr;
    size_t rsp_len;
    size_t rsp_off;
    uint8_t rsp[TPM_BUFSIZE];
};

static struct tpm tpm;
static uint8_t cmd[TPM_BUFSIZE];
static int verbose;

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;

uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

uint64_t tpm_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

void tpm_pause(void) {
    usleep(100);
}

/* mmap_device_memory() wants a page-aligned address; CRB buffers usually are not. */
volatile uint8_t *tpm_map(uint64_t phys, size_t len) {
    uint64_t page = phys & ~(uint64_t)(sysconf(_SC_PAGESIZE) - 1);
    size_t delta = (size_t)(phys - page);
    void *p = mmap_device_memory(NULL, len + delta, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, page);
    if (p == MAP_FAILED) {
        return NULL;
    }
    return (volatile uint8_t *)p + delta;
}

static IOFUNC_OCB_T *ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *a) {
    (void)ctp;
    (void)a;
    return calloc(1, sizeof(struct tpm_ocb));
}

static void ocb_free(IOFUNC_OCB_T *ocb) {
    free(ocb);
}

static iofunc_funcs_t ocb_funcs = {.nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free};
static iofunc_mount_t ocb_mount = {.funcs = &ocb_funcs};

/* The dispatch thread is busy in transmit, so check the kernel's unblock bit there. */
static int client_cancelled(void *arg) {
    resmgr_context_t *ctp = arg;
    struct _msg_info info;
    return MsgInfo(ctp->rcvid, &info) == -1 || (info.flags & _NTO_MI_UNBLOCK_REQ) != 0;
}

static int tpm_unblock(resmgr_context_t *ctp, io_pulse_t *msg, RESMGR_OCB_T *ocb) {
    (void)msg;
    if (ocb != NULL) {
        int status = iofunc_unblock(ctp, ocb->hdr.attr);
        if (status != _RESMGR_DEFAULT) {
            return status;
        }
    }
    struct _msg_info info;
    if (MsgInfo(ctp->rcvid, &info) == -1 || !(info.flags & _NTO_MI_UNBLOCK_REQ)) {
        return _RESMGR_NOREPLY;
    }
    return EINTR;
}

static int tpm_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (ocb->rsp_len != 0) {
        return EBUSY;
    }
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes < TPM_HEADER_SIZE || nbytes > sizeof(cmd)) {
        return EINVAL;
    }
    ssize_t got = resmgr_msgget(ctp, cmd, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if ((size_t)got != nbytes || tpm_be32(cmd + 2) != nbytes) {
        return EINVAL;
    }
    size_t rsp_len = 0;
    tpm.cancel_arg = ctp;
    int err = tpm.transmit(&tpm, cmd, nbytes, ocb->rsp, sizeof(ocb->rsp), &rsp_len);
    tpm.cancel_arg = NULL;
    /* A command the TPM already completed is delivered even if the client was signalled
     * meanwhile: dropping the response would leak the handles or sessions it created. */
    if (verbose) {
        fprintf(stderr, "devc-tpm: cc 0x%08x len %zu -> rc 0x%08x len %zu err %d\n", tpm_be32(cmd + 6),
                nbytes, rsp_len >= TPM_HEADER_SIZE ? tpm_be32(ocb->rsp + 6) : 0, rsp_len, err);
    }
    if (err != 0) {
        return err;
    }
    ocb->rsp_len = rsp_len;
    ocb->rsp_off = 0;
    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return EOK;
}

/* Partial reads are allowed; the response stays pending until all of it has been read. */
static int tpm_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t n = ocb->rsp_len - ocb->rsp_off;
    if (n > _IO_READ_GET_NBYTES(msg)) {
        n = _IO_READ_GET_NBYTES(msg);
    }
    uint8_t *p = ocb->rsp + ocb->rsp_off;
    ocb->rsp_off += n;
    if (ocb->rsp_off == ocb->rsp_len) {
        ocb->rsp_len = 0;
        ocb->rsp_off = 0;
    }
    _IO_SET_READ_NBYTES(ctp, n);
    return _RESMGR_PTR(ctp, p, n);
}

static int usage(void) {
    fprintf(stderr, "usage: devc-tpm [-a physaddr] [-i tis|crb] [-d path] [-q irq] [-v]\n");
    return 2;
}

int main(int argc, char **argv) {
    uint64_t base = TPM_DEFAULT_BASE;
    const char *iface = NULL;
    const char *path = "/dev/tpm0";
    tpm.irq = -1;
    tpm.cancelled = client_cancelled;
    int c;
    while ((c = getopt(argc, argv, "a:i:d:q:v")) != -1) {
        switch (c) {
        case 'a':
            base = strtoull(optarg, NULL, 0);
            break;
        case 'i':
            iface = optarg;
            break;
        case 'd':
            path = optarg;
            break;
        case 'q': {
            char *end;
            errno = 0;
            long irq = strtol(optarg, &end, 0);
            /* The value is both the QNX interrupt number and the TIS SIRQ selector, a 4-bit
             * field where 0 disables routing. */
            if (errno != 0 || end == optarg || *end != '\0' || irq < 1 || irq > 15) {
                return usage();
            }
            tpm.irq = (int)irq;
            break;
        }
        case 'v':
            verbose = 1;
            break;
        default:
            return usage();
        }
    }
    if (iface != NULL && strcmp(iface, "tis") != 0 && strcmp(iface, "crb") != 0) {
        return usage();
    }

    tpm.regs = tpm_map(base, TPM_LOCALITY_SIZE);
    if (tpm.regs == NULL) {
        perror("devc-tpm: mmap_device_memory");
        return 1;
    }
    if (iface == NULL) {
        uint32_t id = *(volatile uint32_t *)(tpm.regs + TPM_INTERFACE_ID);
        iface = (id & 0xF) == TPM_INTERFACE_TYPE_CRB ? "crb" : "tis";
    }
    if (tpm.irq >= 0 && strcmp(iface, "tis") != 0) {
        fprintf(stderr, "devc-tpm: -q applies only to the tis interface\n");
        return usage();
    }
    int err = strcmp(iface, "crb") == 0 ? crb_init(&tpm) : tis_init(&tpm);
    if (err != 0) {
        fprintf(stderr, "devc-tpm: no %s TPM at 0x%llx: %s\n", iface, (unsigned long long)base,
                strerror(err));
        return 1;
    }

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("devc-tpm: dispatch_create");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.write = tpm_write;
    io_funcs.read = tpm_read;
    io_funcs.unblock = tpm_unblock;
    iofunc_attr_init(&attr, S_IFCHR | 0600, NULL, NULL);
    attr.mount = &ocb_mount;
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    /* A whole TPM command arrives in one write, and the largest legal command is 4096
     * bytes. The default 2048 would reject anything above half that. */
    rattr.msg_max_size = TPM_BUFSIZE + 256;
    if (resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("devc-tpm: resmgr_attach");
        return 1;
    }
    unsigned deny = PROCMGR_AOP_DENY | PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_LOCK;
    unsigned lock = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_LOCK;
    int ability_status = procmgr_ability(0, deny | PROCMGR_AID_MEM_PHYS, deny | PROCMGR_AID_IO,
                                       deny | PROCMGR_AID_PATHSPACE, PROCMGR_AID_EOL);
    /* Interrupts are attached from the dispatch thread only when -q was given; polled and
     * CRB operation never need the ability. With -q it stays as granted, but locked. */
    if (ability_status == EOK) {
        ability_status = procmgr_ability(0, (tpm.irq < 0 ? deny : lock) | PROCMGR_AID_INTERRUPT,
                                         PROCMGR_AID_EOL);
    }
    if (ability_status != EOK) {
        fprintf(stderr, "devc-tpm: procmgr_ability: %s\n",
                strerror(ability_status == -1 ? errno : ability_status));
        return 1;
    }
    printf("devc-tpm: %s interface at 0x%llx on %s\n", tpm.name, (unsigned long long)base, path);
    fflush(stdout);
    /* Detach only once the path exists, so a start script can use the device on return. */
    if (!verbose && procmgr_daemon(EXIT_SUCCESS, PROCMGR_DAEMON_NOCLOSE | PROCMGR_DAEMON_NODEVNULL) == -1) {
        perror("devc-tpm: procmgr_daemon");
        return 1;
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("devc-tpm: dispatch_block");
            return 1;
        }
        dispatch_handler(ctp);
    }
}

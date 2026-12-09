/*
 * libtss2-tcti-device for QNX: a TCG TCTI that talks to devc-tpm's /dev/tpm0.
 *
 * The QNX SDP ships the TSS (ESYS, SYS, MU, tctildr), tpm2-tools and the tabrm access
 * broker, but no TCTI that reaches a TPM. This one fills that gap and keeps the Linux
 * name and config string, so "device:/dev/tpm0" means the same thing on both systems.
 * tabrm loads it with -t; tctildr finds it as "device".
 *
 * devc-tpm runs the command inside write(), so the response is ready by the time
 * receive() is called and the timeout never has to be honoured.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <tss2/tss2_tcti.h>
#include <tss2/tss2_tpm2_types.h>

#define TCTI_DEVICE_MAGIC 0x5349474e45544456ULL
#define DEFAULT_DEVICE "/dev/tpm0"
#define HEADER_SIZE 10

enum state { READY_TO_TRANSMIT, READY_TO_RECEIVE };

struct tcti_device {
    TSS2_TCTI_CONTEXT_COMMON_V2 common;
    int fd;
    int handles_fd;
    uint32_t command_code;
    uint32_t command_handle;
    enum state state;
    /* The header is read first to learn the response size; it is kept until delivered. */
    uint8_t header[HEADER_SIZE];
    int have_header;
};

static struct tcti_device *cast(TSS2_TCTI_CONTEXT *ctx) {
    struct tcti_device *t = (struct tcti_device *)ctx;
    if (t == NULL || t->common.v1.magic != TCTI_DEVICE_MAGIC) {
        return NULL;
    }
    return t;
}

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int read_all(int fd, uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t n = read(fd, buf, len);
        if (n <= 0) {
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static TSS2_RC tcti_transmit(TSS2_TCTI_CONTEXT *ctx, size_t size, const uint8_t *command) {
    struct tcti_device *t = cast(ctx);
    if (t == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    if (command == NULL) {
        return TSS2_TCTI_RC_BAD_REFERENCE;
    }
    if (t->state != READY_TO_TRANSMIT) {
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    }
    if (size < HEADER_SIZE || be32(command + 2) != size) {
        return TSS2_TCTI_RC_BAD_VALUE;
    }
    if (write(t->fd, command, size) != (ssize_t)size) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    t->command_code = be32(command + 6);
    t->command_handle = size >= HEADER_SIZE + 4 ? be32(command + HEADER_SIZE) : 0;
    t->state = READY_TO_RECEIVE;
    t->have_header = 0;
    return TSS2_RC_SUCCESS;
}

/* Per the TCTI spec, a NULL response asks only for the size, and a short buffer gets
 * TSS2_TCTI_RC_INSUFFICIENT_BUFFER with the size, leaving the response to be fetched. */
static TSS2_RC tcti_receive(TSS2_TCTI_CONTEXT *ctx, size_t *size, uint8_t *response, int32_t timeout) {
    (void)timeout;
    struct tcti_device *t = cast(ctx);
    if (t == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    if (size == NULL) {
        return TSS2_TCTI_RC_BAD_REFERENCE;
    }
    if (t->state != READY_TO_RECEIVE) {
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    }
    if (!t->have_header) {
        if (read_all(t->fd, t->header, HEADER_SIZE) != 0) {
            t->state = READY_TO_TRANSMIT;
            return TSS2_TCTI_RC_IO_ERROR;
        }
        t->have_header = 1;
    }
    size_t total = be32(t->header + 2);
    if (total < HEADER_SIZE) {
        /* A device must not claim a response shorter than its own header. */
        t->state = READY_TO_TRANSMIT;
        t->have_header = 0;
        return TSS2_TCTI_RC_IO_ERROR;
    }
    if (response == NULL) {
        *size = total;
        return TSS2_RC_SUCCESS;
    }
    if (*size < total) {
        *size = total;
        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    }
    memcpy(response, t->header, HEADER_SIZE);
    t->state = READY_TO_TRANSMIT;
    t->have_header = 0;
    if (read_all(t->fd, response + HEADER_SIZE, total - HEADER_SIZE) != 0) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    *size = total;
    if (t->handles_fd >= 0 && be32(response + 6) == 0) {
        char operation = '+';
        uint32_t handle = 0;
        switch (t->command_code) {
        case TPM2_CC_CreatePrimary:
        case TPM2_CC_CreateLoaded:
        case TPM2_CC_Load:
        case TPM2_CC_LoadExternal:
        case TPM2_CC_ContextLoad:
        case TPM2_CC_StartAuthSession:
            if (total < HEADER_SIZE + 4) {
                return TSS2_TCTI_RC_IO_ERROR;
            }
            handle = be32(response + HEADER_SIZE);
            break;
        case TPM2_CC_FlushContext:
            operation = '-';
            handle = t->command_handle;
            break;
        default:
            return TSS2_RC_SUCCESS;
        }
        /* The caller owns only handles returned by its own successful commands. */
        char record[32];
        int length = snprintf(record, sizeof(record), "%c 0x%08x\n", operation, handle);
        if (write(t->handles_fd, record, (size_t)length) != length) {
            return TSS2_TCTI_RC_IO_ERROR;
        }
    }
    return TSS2_RC_SUCCESS;
}

static void tcti_finalize(TSS2_TCTI_CONTEXT *ctx) {
    struct tcti_device *t = cast(ctx);
    if (t != NULL) {
        close(t->fd);
        if (t->handles_fd >= 0) {
            close(t->handles_fd);
        }
        t->common.v1.magic = 0;
    }
}

static TSS2_RC tcti_init(TSS2_TCTI_CONTEXT *ctx, size_t *size, const char *config) {
    if (size == NULL) {
        return TSS2_TCTI_RC_BAD_VALUE;
    }
    if (ctx == NULL) {
        *size = sizeof(struct tcti_device);
        return TSS2_RC_SUCCESS;
    }
    if (*size < sizeof(struct tcti_device)) {
        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    }
    const char *path = config != NULL && config[0] != '\0' ? config : DEFAULT_DEVICE;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd == -1) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    struct tcti_device *t = (struct tcti_device *)ctx;
    memset(t, 0, sizeof(*t));
    t->handles_fd = -1;
    const char *handles = getenv("SIGNET_TPM_HANDLES");
    if (handles != NULL) {
        t->handles_fd = open(handles, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
        if (t->handles_fd == -1) {
            close(fd);
            return TSS2_TCTI_RC_IO_ERROR;
        }
    }
    t->common.v1.magic = TCTI_DEVICE_MAGIC;
    t->common.v1.version = 2;
    t->common.v1.transmit = tcti_transmit;
    t->common.v1.receive = tcti_receive;
    t->common.v1.finalize = tcti_finalize;
    t->fd = fd;
    t->state = READY_TO_TRANSMIT;
    return TSS2_RC_SUCCESS;
}

static const TSS2_TCTI_INFO info = {
    .version = 2,
    .name = "device",
    .description = "TCTI for the devc-tpm TPM 2.0 character device on QNX.",
    .config_help = "Path to the TPM character device. Default: " DEFAULT_DEVICE ".",
    .init = tcti_init,
};

const TSS2_TCTI_INFO *Tss2_Tcti_Info(void) {
    return &info;
}

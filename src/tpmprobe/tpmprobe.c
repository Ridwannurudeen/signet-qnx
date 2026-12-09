/*
 * tpmprobe: talks to /dev/tpm0 with hand-marshalled TPM 2.0 commands, no TSS at all,
 * so the driver can be proven on its own: TPM2_Startup, TPM2_GetRandom, TPM2_PCR_Read.
 *
 * Usage: tpmprobe [device]
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define TPM_ST_NO_SESSIONS 0x8001
#define TPM_CC_STARTUP 0x144
#define TPM_CC_GET_RANDOM 0x17B
#define TPM_CC_PCR_READ 0x17E
#define TPM_SU_CLEAR 0x0000
#define TPM_ALG_SHA256 0x000B
#define TPM_RC_SUCCESS 0x000
#define TPM_RC_INITIALIZE 0x100

static int fd;
static uint8_t rsp[4096];
static size_t rsp_len;

static void put16(uint8_t *p, uint16_t v) {
    p[0] = v >> 8;
    p[1] = v & 0xFF;
}

static void put32(uint8_t *p, uint32_t v) {
    put16(p, v >> 16);
    put16(p + 2, v & 0xFFFF);
}

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)get16(p) << 16 | get16(p + 2);
}

/* Fills in the header, sends the command, reads the response. Returns the TPM rc, or -1. */
static long run(uint8_t *cmd, size_t len, uint32_t cc) {
    put16(cmd, TPM_ST_NO_SESSIONS);
    put32(cmd + 2, (uint32_t)len);
    put32(cmd + 6, cc);
    if (write(fd, cmd, len) != (ssize_t)len) {
        fprintf(stderr, "tpmprobe: write cc 0x%x: %s\n", cc, strerror(errno));
        return -1;
    }
    ssize_t n = read(fd, rsp, sizeof(rsp));
    if (n < 10 || get32(rsp + 2) != (uint32_t)n) {
        fprintf(stderr, "tpmprobe: read cc 0x%x: bad response (%zd bytes)\n", cc, n);
        return -1;
    }
    rsp_len = (size_t)n;
    return get32(rsp + 6);
}

static int startup(void) {
    uint8_t cmd[12];
    put16(cmd + 10, TPM_SU_CLEAR);
    long rc = run(cmd, sizeof(cmd), TPM_CC_STARTUP);
    if (rc == TPM_RC_SUCCESS) {
        printf("TPM2_Startup: ok\n");
    } else if (rc == TPM_RC_INITIALIZE) {
        /* Firmware (SeaBIOS under QEMU) already started the TPM; that is the normal case. */
        printf("TPM2_Startup: already started by firmware (rc 0x100)\n");
    } else {
        printf("TPM2_Startup: rc 0x%lx\n", rc);
        return 1;
    }
    return 0;
}

static int get_random(void) {
    uint8_t cmd[12];
    put16(cmd + 10, 16);
    long rc = run(cmd, sizeof(cmd), TPM_CC_GET_RANDOM);
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_GetRandom: rc 0x%lx\n", rc);
        return 1;
    }
    if (rsp_len < 12) {
        printf("TPM2_GetRandom: malformed response\n");
        return 1;
    }
    uint16_t n = get16(rsp + 10);
    if (n != 16 || rsp_len != 12u + n) {
        printf("TPM2_GetRandom: malformed response\n");
        return 1;
    }
    printf("TPM2_GetRandom: ");
    for (int i = 0; i < n; i++) {
        printf("%02x", rsp[12 + i]);
    }
    printf("\n");
    return 0;
}

/* Reads the eight SHA-256 PCRs starting at first (a multiple of 8). */
static int pcr_read(int first) {
    uint8_t cmd[20];
    put32(cmd + 10, 1);
    put16(cmd + 14, TPM_ALG_SHA256);
    cmd[16] = 3;
    memset(cmd + 17, 0, 3);
    cmd[17 + first / 8] = 0xFF;
    long rc = run(cmd, sizeof(cmd), TPM_CC_PCR_READ);
    if (rc != TPM_RC_SUCCESS) {
        printf("TPM2_PCR_Read: rc 0x%lx\n", rc);
        return 1;
    }
    /* updateCounter(4), selection count(4) + hash(2) + size(1) + bitmap(size), digest count(4) */
    size_t off = 10 + 4 + 4 + 2;
    if (off + 1 > rsp_len) {
        printf("TPM2_PCR_Read: malformed response\n");
        return 1;
    }
    uint8_t sel_size = rsp[off];
    if (off + 1 + sel_size + 4 > rsp_len) {
        printf("TPM2_PCR_Read: malformed response\n");
        return 1;
    }
    off += 1 + sel_size;
    uint32_t count = get32(rsp + off);
    off += 4;
    if (count != 8) {
        printf("TPM2_PCR_Read: expected 8 digests, got %u\n", count);
        return 1;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (off + 2 > rsp_len) {
            printf("TPM2_PCR_Read: malformed digest\n");
            return 1;
        }
        uint16_t n = get16(rsp + off);
        if (n != 32 || off + 2 + n > rsp_len) {
            printf("TPM2_PCR_Read: malformed digest\n");
            return 1;
        }
        printf("PCR %2d sha256: ", first + (int)i);
        for (int j = 0; j < n; j++) {
            printf("%02x", rsp[off + 2 + j]);
        }
        printf("\n");
        off += 2 + n;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *dev = argc > 1 ? argv[1] : "/dev/tpm0";
    fd = open(dev, O_RDWR);
    if (fd == -1) {
        perror(dev);
        return 1;
    }
    int failed = startup() + get_random() + pcr_read(0) + pcr_read(8) + pcr_read(16);
    close(fd);
    printf("tpmprobe: %d of 5 commands failed\n", failed);
    return failed != 0;
}

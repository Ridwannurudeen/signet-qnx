/*
 * TIS / PTP FIFO interface (TCG PC Client Platform TPM Profile, section 6.5),
 * locality 0, polled. QNX 8.0 has no InterruptAttach() and a TPM command is
 * rare and short, so polling the status register is the simple, correct choice.
 */
#include <errno.h>
#include "tpm.h"

#define TIS_ACCESS 0x00
#define TIS_STS 0x18
#define TIS_DATA_FIFO 0x24
#define TIS_DID_VID 0xF00

#define ACCESS_VALID 0x80
#define ACCESS_ACTIVE 0x20
#define ACCESS_REQUEST_USE 0x02

#define STS_VALID 0x80
#define STS_COMMAND_READY 0x40
#define STS_GO 0x20
#define STS_DATA_AVAIL 0x10
#define STS_EXPECT 0x08

/* Each phase is also capped by the whole exchange deadline. */
#define TIMEOUT_LOCALITY_MS 750
#define TIMEOUT_READY_MS 2000
#define TIMEOUT_VALID_MS 750

static uint8_t r8(struct tpm *t, unsigned off) {
    return t->regs[off];
}

static void w8(struct tpm *t, unsigned off, uint8_t v) {
    t->regs[off] = v;
}

static uint32_t r32(struct tpm *t, unsigned off) {
    return *(volatile uint32_t *)(t->regs + off);
}

static int wait_access(struct tpm *t, uint8_t mask, unsigned ms) {
    uint64_t end = tpm_now_ms() + ms;
    if (end > t->deadline) {
        end = t->deadline;
    }
    while ((r8(t, TIS_ACCESS) & mask) != mask) {
        if (tpm_now_ms() > end) {
            return ETIMEDOUT;
        }
        tpm_pause();
    }
    return 0;
}

static int wait_sts(struct tpm *t, uint32_t mask, unsigned ms) {
    uint64_t end = tpm_now_ms() + ms;
    if (end > t->deadline) {
        end = t->deadline;
    }
    while ((r32(t, TIS_STS) & mask) != mask) {
        if (tpm_now_ms() > end) {
            return ETIMEDOUT;
        }
        tpm_pause();
    }
    return 0;
}

/* Bytes the FIFO will take or give before we must look at the status again. */
static size_t wait_burst(struct tpm *t) {
    uint64_t end = tpm_now_ms() + TIMEOUT_VALID_MS;
    if (end > t->deadline) {
        end = t->deadline;
    }
    for (;;) {
        size_t burst = (r32(t, TIS_STS) >> 8) & 0xFFFF;
        if (burst != 0) {
            return burst;
        }
        if (tpm_now_ms() > end) {
            return 0;
        }
        tpm_pause();
    }
}

static int send_cmd(struct tpm *t, const uint8_t *cmd, size_t len) {
    w8(t, TIS_STS, STS_COMMAND_READY);
    if (wait_sts(t, STS_COMMAND_READY, TIMEOUT_READY_MS)) {
        return ETIMEDOUT;
    }
    size_t sent = 0;
    while (sent < len) {
        size_t burst = wait_burst(t);
        if (burst == 0) {
            return ETIMEDOUT;
        }
        while (burst-- > 0 && sent < len) {
            w8(t, TIS_DATA_FIFO, cmd[sent++]);
        }
        if (wait_sts(t, STS_VALID, TIMEOUT_VALID_MS)) {
            return ETIMEDOUT;
        }
        /* Expect stays set until the TPM has the whole command, and must clear right after. */
        int expect = (r32(t, TIS_STS) & STS_EXPECT) != 0;
        if (expect != (sent < len)) {
            return EIO;
        }
    }
    w8(t, TIS_STS, STS_GO);
    return 0;
}

static int recv_rsp(struct tpm *t, uint8_t *rsp, size_t max, size_t *rsp_len) {
    if (wait_sts(t, STS_VALID | STS_DATA_AVAIL, TPM_COMMAND_TIMEOUT_MS)) {
        return ETIMEDOUT;
    }
    size_t got = 0;
    size_t want = TPM_HEADER_SIZE;
    while (got < want) {
        if (wait_sts(t, STS_VALID | STS_DATA_AVAIL, TIMEOUT_VALID_MS)) {
            return EIO;
        }
        size_t burst = wait_burst(t);
        if (burst == 0) {
            return ETIMEDOUT;
        }
        while (burst-- > 0 && got < want) {
            rsp[got++] = r8(t, TIS_DATA_FIFO);
        }
        if (want == TPM_HEADER_SIZE && got == TPM_HEADER_SIZE) {
            want = tpm_be32(rsp + 2);
            if (want < TPM_HEADER_SIZE || want > max) {
                return EIO;
            }
        }
    }
    if (wait_sts(t, STS_VALID, TIMEOUT_VALID_MS)) {
        return ETIMEDOUT;
    }
    /* Anything left in the FIFO means the size field and the data disagree. */
    if (r32(t, TIS_STS) & STS_DATA_AVAIL) {
        return EIO;
    }
    *rsp_len = got;
    return 0;
}

static int tis_transmit(struct tpm *t, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
                        size_t *rsp_len) {
    t->deadline = tpm_now_ms() + TPM_COMMAND_TIMEOUT_MS;
    w8(t, TIS_ACCESS, ACCESS_REQUEST_USE);
    if (wait_access(t, ACCESS_VALID | ACCESS_ACTIVE, TIMEOUT_LOCALITY_MS)) {
        return ETIMEDOUT;
    }
    int err = send_cmd(t, cmd, len);
    if (err == 0) {
        err = recv_rsp(t, rsp, rsp_max, rsp_len);
    }
    /* commandReady returns the TPM to idle and aborts a half-sent or unread exchange. */
    w8(t, TIS_STS, STS_COMMAND_READY);
    w8(t, TIS_ACCESS, ACCESS_ACTIVE);
    return err;
}

int tis_init(struct tpm *t) {
    uint32_t didvid = r32(t, TIS_DID_VID);
    if (didvid == 0 || didvid == 0xFFFFFFFF) {
        return ENODEV;
    }
    t->name = "tis";
    t->transmit = tis_transmit;
    return 0;
}

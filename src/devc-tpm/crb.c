/*
 * CRB interface (TCG PC Client Platform TPM Profile, section 6.4), locality 0, polled.
 * The command and response buffers live at physical addresses the TPM publishes in its
 * control area, so they are mapped separately from the register page.
 */
#include <errno.h>
#include <string.h>
#include "tpm.h"

#define CRB_LOC_CTRL 0x08
#define CRB_LOC_STS 0x0C
#define CRB_CTRL_REQ 0x40
#define CRB_CTRL_STS 0x44
#define CRB_CTRL_CANCEL 0x48
#define CRB_CTRL_START 0x4C
#define CRB_CTRL_CMD_SIZE 0x58
#define CRB_CTRL_CMD_LADDR 0x5C
#define CRB_CTRL_CMD_HADDR 0x60
#define CRB_CTRL_RSP_SIZE 0x64
#define CRB_CTRL_RSP_ADDR 0x68

#define LOC_CTRL_REQUEST 0x1
#define LOC_CTRL_RELINQUISH 0x2
#define LOC_STS_GRANTED 0x1
#define CTRL_REQ_CMD_READY 0x1
#define CTRL_REQ_GO_IDLE 0x2
#define CTRL_STS_ERROR 0x1
#define CTRL_STS_IDLE 0x2

#define TIMEOUT_LOCALITY_MS 750
#define TIMEOUT_READY_MS 2000
#define TIMEOUT_CANCEL_MS 1000

static uint32_t r32(struct tpm *t, unsigned off) {
    return *(volatile uint32_t *)(t->regs + off);
}

static void w32(struct tpm *t, unsigned off, uint32_t v) {
    *(volatile uint32_t *)(t->regs + off) = v;
}

/* Waits until (reg & mask) == want. */
static int wait_reg(struct tpm *t, unsigned off, uint32_t mask, uint32_t want, unsigned ms) {
    uint64_t end = tpm_now_ms() + ms;
    if (end > t->deadline) {
        end = t->deadline;
    }
    for (;;) {
        if (tpm_cancelled(t)) {
            return EINTR;
        }
        if ((r32(t, off) & mask) == want) {
            return 0;
        }
        if (tpm_now_ms() >= end) {
            return ETIMEDOUT;
        }
        tpm_pause();
    }
}

/*
 * Aborts a started command: set Cancel, wait for the TPM to
 * clear Start, then clear Cancel. The client has already gone, so this wait ignores
 * cancellation and the exchange deadline. If Start never clears, Cancel is left set
 * and the next command reports EBUSY instead of racing the TPM.
 */
static void crb_cancel(struct tpm *t) {
    w32(t, CRB_CTRL_CANCEL, 1);
    uint64_t end = tpm_now_ms() + TIMEOUT_CANCEL_MS;
    while (r32(t, CRB_CTRL_START) & 1) {
        if (tpm_now_ms() >= end) {
            return;
        }
        tpm_pause();
    }
    w32(t, CRB_CTRL_CANCEL, 0);
}

static int exchange(struct tpm *t, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
                    size_t *rsp_len) {
    if (len > t->cmd_size) {
        return E2BIG;
    }
    if (r32(t, CRB_CTRL_START) & 1) {
        return EBUSY;
    }
    w32(t, CRB_CTRL_CANCEL, 0);
    w32(t, CRB_CTRL_REQ, CTRL_REQ_CMD_READY);
    int err = wait_reg(t, CRB_CTRL_REQ, CTRL_REQ_CMD_READY, 0, TIMEOUT_READY_MS);
    if (err == 0) {
        err = wait_reg(t, CRB_CTRL_STS, CTRL_STS_IDLE, 0, TIMEOUT_READY_MS);
    }
    if (err != 0) {
        return err;
    }
    for (size_t i = 0; i < len; i++) {
        t->cmd_buf[i] = cmd[i];
    }
    w32(t, CRB_CTRL_START, 1);
    err = wait_reg(t, CRB_CTRL_START, 1, 0, TPM_COMMAND_TIMEOUT_MS);
    if (err != 0) {
        crb_cancel(t);
        return err;
    }
    if (r32(t, CRB_CTRL_STS) & CTRL_STS_ERROR) {
        return EIO;
    }
    uint8_t hdr[TPM_HEADER_SIZE];
    for (size_t i = 0; i < sizeof(hdr); i++) {
        hdr[i] = t->rsp_buf[i];
    }
    size_t n = tpm_be32(hdr + 2);
    if (n < TPM_HEADER_SIZE || n > t->rsp_size || n > rsp_max) {
        return EIO;
    }
    memcpy(rsp, hdr, sizeof(hdr));
    for (size_t i = TPM_HEADER_SIZE; i < n; i++) {
        rsp[i] = t->rsp_buf[i];
    }
    *rsp_len = n;
    return 0;
}

static int crb_transmit(struct tpm *t, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
                        size_t *rsp_len) {
    t->deadline = tpm_now_ms() + TPM_COMMAND_TIMEOUT_MS;
    *rsp_len = 0;
    w32(t, CRB_LOC_CTRL, LOC_CTRL_REQUEST);
    int err = wait_reg(t, CRB_LOC_STS, LOC_STS_GRANTED, LOC_STS_GRANTED, TIMEOUT_LOCALITY_MS);
    if (err == 0) {
        err = exchange(t, cmd, len, rsp, rsp_max, rsp_len);
        w32(t, CRB_CTRL_REQ, CTRL_REQ_GO_IDLE);
    }
    w32(t, CRB_LOC_CTRL, LOC_CTRL_RELINQUISH);
    return err;
}

int crb_init(struct tpm *t) {
    uint64_t cmd_pa = ((uint64_t)r32(t, CRB_CTRL_CMD_HADDR) << 32) | r32(t, CRB_CTRL_CMD_LADDR);
    uint64_t rsp_pa = *(volatile uint64_t *)(t->regs + CRB_CTRL_RSP_ADDR);
    t->cmd_size = r32(t, CRB_CTRL_CMD_SIZE);
    t->rsp_size = r32(t, CRB_CTRL_RSP_SIZE);
    if (cmd_pa == 0 || rsp_pa == 0 || t->cmd_size < TPM_HEADER_SIZE || t->rsp_size < TPM_HEADER_SIZE) {
        return ENODEV;
    }
    t->cmd_buf = tpm_map(cmd_pa, t->cmd_size);
    t->rsp_buf = tpm_map(rsp_pa, t->rsp_size);
    if (t->cmd_buf == NULL || t->rsp_buf == NULL) {
        return errno;
    }
    t->name = "crb";
    t->transmit = crb_transmit;
    return 0;
}

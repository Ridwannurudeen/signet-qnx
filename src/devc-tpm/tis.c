/*
 * TIS / PTP FIFO interface (TCG PC Client Platform TPM Profile, section 6.5),
 * locality 0. Optional interrupts use InterruptAttachThread() and InterruptWait();
 * unavailable interrupts fall back to polling.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __QNXNTO__
#include <time.h>
#include <sys/neutrino.h>
#endif
#include "tpm.h"

#define TIS_ACCESS 0x00
#define TIS_INT_ENABLE 0x08
#define TIS_INT_VECTOR 0x0C
#define TIS_INT_STATUS 0x10
#define TIS_INTF_CAPS 0x14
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

#define INT_GLOBAL 0x80000000U
#define INT_DATA_AVAIL 0x01
#define INT_STS_VALID 0x02
#define INT_COMMAND_READY 0x80

/* Each phase is also capped by the whole exchange deadline. */
#define TIMEOUT_LOCALITY_MS 750
#define TIMEOUT_READY_MS 2000
#define TIMEOUT_VALID_MS 750
#define TIMEOUT_ABORT_MS 750

static uint8_t r8(struct tpm *t, unsigned off) {
    return t->regs[off];
}

static void w8(struct tpm *t, unsigned off, uint8_t v) {
    t->regs[off] = v;
}

static uint32_t r32(struct tpm *t, unsigned off) {
    return *(volatile uint32_t *)(t->regs + off);
}

static void w32(struct tpm *t, unsigned off, uint32_t v) {
    *(volatile uint32_t *)(t->regs + off) = v;
}

static void irq_detach(struct tpm *t) {
    if (t->irq_enabled) {
        w32(t, TIS_INT_ENABLE, r32(t, TIS_INT_ENABLE) & ~INT_GLOBAL);
        t->irq_enabled = 0;
    }
#ifdef __QNXNTO__
    if (t->irq_id >= 0 && InterruptDetach(t->irq_id) == -1) {
        /* Returning to dispatch while still attached would permit an invalid block. */
        _Exit(EXIT_FAILURE);
    }
#endif
    t->irq_id = -1;
}

static void irq_fallback(struct tpm *t, const char *reason) {
    irq_detach(t);
    t->irq_disabled = 1;
    fprintf(stderr, "devc-tpm: IRQ %d %s; using polling\n", t->irq, reason);
}

/* Called with locality owned, on the dispatch thread after daemonization. */
static void irq_setup(struct tpm *t) {
    t->irq_tested = 1;
#ifdef __QNXNTO__
    t->irq_id = InterruptAttachThread(t->irq, _NTO_INTR_FLAGS_NO_UNMASK);
    if (t->irq_id == -1) {
        irq_fallback(t, "attach failed");
        return;
    }
    uint32_t sources = r32(t, TIS_INTF_CAPS) &
                       (INT_DATA_AVAIL | INT_STS_VALID | INT_COMMAND_READY);
    if (!(sources & INT_DATA_AVAIL)) {
        irq_fallback(t, "has no data interrupt");
        return;
    }
    w8(t, TIS_INT_VECTOR, (uint8_t)t->irq);
    w32(t, TIS_INT_STATUS, r32(t, TIS_INT_STATUS));
    /* Preserve the device's interrupt polarity and trigger selection. */
    w32(t, TIS_INT_ENABLE, (r32(t, TIS_INT_ENABLE) & 0x78U) | sources | INT_GLOBAL);
    t->irq_enabled = 1;
#else
    irq_fallback(t, "unavailable");
#endif
}

static void irq_wait(struct tpm *t, uint64_t end) {
#ifdef __QNXNTO__
    uint64_t now = tpm_now_ms();
    if (now >= end) {
        return;
    }
    /* Short slices also let the busy dispatch thread observe client cancellation. */
    uint64_t ns = (end - now > 10 ? 10 : end - now) * 1000000;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_INTR, NULL, &ns, NULL) == -1) {
        irq_fallback(t, "timeout setup failed");
        return;
    }
    int status = InterruptWait(_NTO_INTR_WAIT_FLAGS_UNMASK, NULL);
    if (status != -1) {
        uint32_t isr = r32(t, TIS_INT_STATUS);
        if (isr != 0) {
            w32(t, TIS_INT_STATUS, isr);
            /* Only the data-available source proves that the interrupt line reaches us. */
            if (isr & INT_DATA_AVAIL) {
                t->irq_seen = 1;
            }
        }
    } else if (errno != ETIMEDOUT && errno != EINTR) {
        irq_fallback(t, "wait failed");
    }
#else
    (void)t;
    (void)end;
#endif
}

static int wait_access(struct tpm *t, uint8_t mask, unsigned ms) {
    uint64_t end = tpm_now_ms() + ms;
    if (end > t->deadline) {
        end = t->deadline;
    }
    for (;;) {
        if (tpm_cancelled(t)) {
            return EINTR;
        }
        if ((r8(t, TIS_ACCESS) & mask) == mask) {
            return 0;
        }
        if (tpm_now_ms() >= end) {
            return ETIMEDOUT;
        }
        if (t->irq_id >= 0 && t->irq_tested) {
            irq_wait(t, end);
        } else {
            tpm_pause();
        }
    }
}

static int wait_sts(struct tpm *t, uint32_t mask, unsigned ms) {
    uint64_t end = tpm_now_ms() + ms;
    if (end > t->deadline) {
        end = t->deadline;
    }
    for (;;) {
        if (tpm_cancelled(t)) {
            return EINTR;
        }
        if ((r32(t, TIS_STS) & mask) == mask) {
            return 0;
        }
        if (tpm_now_ms() >= end) {
            return ETIMEDOUT;
        }
        if (t->irq_id >= 0 && t->irq_tested) {
            irq_wait(t, end);
        } else {
            tpm_pause();
        }
    }
}

/* Bytes the FIFO will take or give before we must look at the status again. */
static int wait_burst(struct tpm *t, size_t *result) {
    uint64_t end = tpm_now_ms() + TIMEOUT_VALID_MS;
    if (end > t->deadline) {
        end = t->deadline;
    }
    for (;;) {
        if (tpm_cancelled(t)) {
            return EINTR;
        }
        size_t burst = (r32(t, TIS_STS) >> 8) & 0xFFFF;
        if (burst != 0) {
            *result = burst;
            return 0;
        }
        if (tpm_now_ms() >= end) {
            return ETIMEDOUT;
        }
        if (t->irq_id >= 0 && t->irq_tested) {
            irq_wait(t, end);
        } else {
            tpm_pause();
        }
    }
}

static int send_cmd(struct tpm *t, const uint8_t *cmd, size_t len) {
    w8(t, TIS_STS, STS_COMMAND_READY);
    int err = wait_sts(t, STS_COMMAND_READY, TIMEOUT_READY_MS);
    if (err != 0) {
        return err;
    }
    size_t sent = 0;
    while (sent < len) {
        size_t burst;
        err = wait_burst(t, &burst);
        if (err != 0) {
            return err;
        }
        while (burst-- > 0 && sent < len) {
            w8(t, TIS_DATA_FIFO, cmd[sent++]);
        }
        err = wait_sts(t, STS_VALID, TIMEOUT_VALID_MS);
        if (err != 0) {
            return err;
        }
        /* Expect stays set until the TPM has the whole command, and must clear right after. */
        int expect = (r32(t, TIS_STS) & STS_EXPECT) != 0;
        if (expect != (sent < len)) {
            return EIO;
        }
    }
    /* Latched command-ready and status-valid bits from the transfer would wake the wait
     * below at once; only the response may count. */
    if (t->irq_enabled) {
        w32(t, TIS_INT_STATUS, r32(t, TIS_INT_STATUS));
    }
    w8(t, TIS_STS, STS_GO);
    t->irq_go = 1;
    if (t->irq_id >= 0 && t->irq_tested && !t->irq_seen) {
        irq_wait(t, t->deadline);
    }
    return 0;
}

static int recv_rsp(struct tpm *t, uint8_t *rsp, size_t max, size_t *rsp_len) {
    int err = wait_sts(t, STS_VALID | STS_DATA_AVAIL, TPM_COMMAND_TIMEOUT_MS);
    if (err != 0) {
        return err;
    }
    size_t got = 0;
    size_t want = TPM_HEADER_SIZE;
    while (got < want) {
        err = wait_sts(t, STS_VALID | STS_DATA_AVAIL, TIMEOUT_VALID_MS);
        if (err != 0) {
            return err;
        }
        size_t burst;
        err = wait_burst(t, &burst);
        if (err != 0) {
            return err;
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
    err = wait_sts(t, STS_VALID, TIMEOUT_VALID_MS);
    if (err != 0) {
        return err;
    }
    /* Anything left in the FIFO means the size field and the data disagree. */
    if (r32(t, TIS_STS) & STS_DATA_AVAIL) {
        return EIO;
    }
    *rsp_len = got;
    return 0;
}

/*
 * After an abort, gives the TPM a moment to return to idle (commandReady set) before the
 * locality is released, so the next client does not meet a half-aborted command. It
 * ignores client cancellation and the exchange deadline, because the abort is why we are here.
 */
static void wait_idle(struct tpm *t) {
    uint64_t end = tpm_now_ms() + TIMEOUT_ABORT_MS;
    while (!(r32(t, TIS_STS) & STS_COMMAND_READY)) {
        if (tpm_now_ms() >= end) {
            return;
        }
        tpm_pause();
    }
}

static int tis_transmit(struct tpm *t, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
                        size_t *rsp_len) {
    t->deadline = tpm_now_ms() + TPM_COMMAND_TIMEOUT_MS;
    *rsp_len = 0;
    t->irq_go = 0;
    w8(t, TIS_ACCESS, ACCESS_REQUEST_USE);
    int err = wait_access(t, ACCESS_VALID | ACCESS_ACTIVE, TIMEOUT_LOCALITY_MS);
    int owned = err == 0;
    int irq_was_seen = t->irq_seen;
    if (err == 0 && t->irq >= 0 && !t->irq_disabled) {
        irq_setup(t);
    }
    if (err == 0) {
        err = send_cmd(t, cmd, len);
    }
    if (err == 0) {
        err = recv_rsp(t, rsp, rsp_max, rsp_len);
    }
    /* commandReady returns the TPM to idle and aborts a half-sent or unread exchange. */
    if (owned) {
        w8(t, TIS_STS, STS_COMMAND_READY);
    }
    if (t->irq_id >= 0) {
        /* A probe that never started a command says nothing about the interrupt line. */
        if (t->irq_go && !t->irq_seen && err != EINTR) {
            irq_fallback(t, "probe received no interrupt");
        } else {
            irq_detach(t);
        }
    }
    if (owned && err != 0) {
        wait_idle(t);
    }
    w8(t, TIS_ACCESS, ACCESS_ACTIVE);
    if (!irq_was_seen && t->irq_seen) {
        fprintf(stderr, "devc-tpm: IRQ %d active\n", t->irq);
    }
    return err;
}

int tis_init(struct tpm *t) {
    uint32_t didvid = r32(t, TIS_DID_VID);
    if (didvid == 0 || didvid == 0xFFFFFFFF) {
        return ENODEV;
    }
    t->name = "tis";
    t->irq_id = -1;
    t->transmit = tis_transmit;
    return 0;
}

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/devc-tpm/tis.c"

static uint32_t page[TPM_LOCALITY_SIZE / sizeof(uint32_t)];
static uint64_t ticks;
static int cancelled;
static int grant_and_cancel;

uint64_t tpm_now_ms(void) {
    return ticks++;
}

void tpm_pause(void) {
}

uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int cancellation(void *arg) {
    assert(arg == &cancelled);
    if (grant_and_cancel) {
        grant_and_cancel = 0;
        ((uint8_t *)page)[TIS_ACCESS] = ACCESS_VALID | ACCESS_ACTIVE;
        cancelled = 1;
        return 0;
    }
    return cancelled;
}

int main(void) {
    struct tpm t = {.regs = (volatile uint8_t *)page, .irq = -1,
                    .cancelled = cancellation, .cancel_arg = &cancelled};
    assert(tis_init(&t) == ENODEV);
    page[TIS_DID_VID / 4] = 0xFFFFFFFF;
    assert(tis_init(&t) == ENODEV);
    page[TIS_DID_VID / 4] = 0x12345678;
    assert(tis_init(&t) == 0);
    assert(strcmp(t.name, "tis") == 0);
    assert(t.transmit != NULL);

    t.deadline = 10;
    assert(wait_access(&t, ACCESS_VALID | ACCESS_ACTIVE, 1000) == ETIMEDOUT);
    assert(ticks <= 15);
    ticks = 0;
    t.deadline = 10;
    assert(wait_sts(&t, STS_DATA_AVAIL, 1000) == ETIMEDOUT);
    assert(ticks <= 15);
    ticks = 0;
    t.deadline = 10;
    size_t burst = 99;
    assert(wait_burst(&t, &burst) == ETIMEDOUT);

    cancelled = 1;
    assert(wait_access(&t, ACCESS_VALID, 1000) == EINTR);
    assert(wait_sts(&t, STS_DATA_AVAIL, 1000) == EINTR);
    assert(wait_burst(&t, &burst) == EINTR);
    uint8_t cmd[TPM_HEADER_SIZE] = {0};
    uint8_t rsp[TPM_BUFSIZE];
    size_t len = 123;
    assert(t.transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EINTR);
    assert(len == 0);
    assert(((uint8_t *)page)[TIS_ACCESS] == ACCESS_ACTIVE);
    assert(((uint8_t *)page)[TIS_STS] == 0);
    cancelled = 0;
    grant_and_cancel = 1;
    assert(t.transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EINTR);
    assert(len == 0);
    assert(((uint8_t *)page)[TIS_STS] == STS_COMMAND_READY);
    cancelled = 0;
    ticks = 0;
    assert(t.transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == ETIMEDOUT);
    assert(len == 0);
    assert(((uint8_t *)page)[TIS_ACCESS] == ACCESS_ACTIVE);
    assert(ticks < TIMEOUT_LOCALITY_MS + 10);

    page[TIS_STS / 4] = (7 << 8) | STS_VALID | STS_DATA_AVAIL;
    t.deadline = ticks + 100;
    assert(wait_burst(&t, &burst) == 0 && burst == 7);
    len = 0;
    assert(recv_rsp(&t, rsp, sizeof(rsp), &len) == EIO);
    assert(len == 0);

    /* Tearing down interrupts that were never enabled leaves the register alone. */
    page[TIS_INT_ENABLE / 4] = 0x55;
    t.irq_enabled = 0;
    irq_detach(&t);
    assert(page[TIS_INT_ENABLE / 4] == 0x55);
    t.irq_enabled = 1;
    irq_detach(&t);
    assert(page[TIS_INT_ENABLE / 4] == 0x55 && !t.irq_enabled);
    page[TIS_INT_ENABLE / 4] = INT_GLOBAL | 0x55;
    t.irq_enabled = 1;
    irq_detach(&t);
    assert(page[TIS_INT_ENABLE / 4] == 0x55 && !t.irq_enabled);

    /* After an abort the wait for idle ignores cancellation and ends at its own bound. */
    cancelled = 1;
    page[TIS_STS / 4] = 0;
    ticks = 0;
    t.deadline = 0;
    wait_idle(&t);
    assert(ticks >= TIMEOUT_ABORT_MS && ticks <= TIMEOUT_ABORT_MS + 5);
    page[TIS_STS / 4] = STS_COMMAND_READY;
    ticks = 0;
    wait_idle(&t);
    assert(ticks <= 2);
    puts("TIS register tests passed");
    return 0;
}

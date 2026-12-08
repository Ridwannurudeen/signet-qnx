#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "tis-device.h"

#define ACCESS 0x00
#define STS 0x18
#define FIFO 0x24
#define READY 0x40
#define GO 0x20
#define RETRY 0x02
#define CANCEL (1u << 24)

static struct tis_device dev;
static const uint8_t random_cmd[] = {0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7b, 0, 1};
static const uint8_t random_reply[] = {0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0, 1, 0x51};

static enum tis_action wr(unsigned offset, unsigned width, uint32_t value) {
    return tis_write(&dev, offset, width, value);
}

static void send_command(const uint8_t *buf, size_t len) {
    assert(wr(STS, 1, READY | 0x80) == TIS_ABORT);
    assert((tis_read(&dev, STS, 1) & READY) != 0);
    for (size_t i = 0; i < len; i++) {
        wr(FIFO + (i % 4), 1, buf[i]);
    }
}

static void consume(const uint8_t *expected, size_t size) {
    for (size_t i = 0; i < size; i++) {
        assert((tis_read(&dev, STS, 1) & 0x90) == 0x90);
        assert(tis_read(&dev, STS + 1, 2) == size - i);
        assert(tis_read(&dev, FIFO + (i % 4), 1) == expected[i]);
        tis_read_done(&dev, FIFO + (i % 4), 1);
    }
    assert((tis_read(&dev, STS, 1) & 0x10) == 0);
}

static void expect_size_error(void) {
    const uint8_t size_error[] = {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x42};
    assert(wr(STS, 1, GO) == TIS_NO_ACTION);
    consume(size_error, sizeof(size_error));
}

static void expect_wiped(void) {
    const uint8_t zeroes[TPM_BUFSIZE] = {0};
    assert(dev.cmd_len == 0 && dev.rsp_len == 0 && dev.rsp_pos == 0);
    assert(memcmp(dev.command, zeroes, sizeof(zeroes)) == 0);
    assert(memcmp(dev.response, zeroes, sizeof(zeroes)) == 0);
}

int main(void) {
    assert(tis_read(&dev, ACCESS, 1) == 0x80);
    unsigned vid = tis_read(&dev, 0xf00, 4) & 0xffff;
    assert(vid != 0 && vid != 0xffff);
    assert((tis_read(&dev, TPM_INTERFACE_ID, 4) & 0xf) == 0);
    assert(((tis_read(&dev, TPM_INTERFACE_ID, 4) >> 11) & 3) == 0);
    assert(((tis_read(&dev, 0x14, 4) >> 9) & 3) == 0);

    wr(STS, 1, READY);
    wr(FIFO, 1, 0x80);
    assert(wr(STS, 1, GO) == TIS_NO_ACTION && dev.phase == TIS_IDLE);
    wr(ACCESS, 1, 2);
    assert(tis_read(&dev, ACCESS, 1) == 0xa0);
    send_command(random_cmd, sizeof(random_cmd));
    assert((tis_read(&dev, STS, 1) & 8) == 0);
    assert(wr(STS, 4, GO | 0x80) == TIS_SUBMIT);
    assert(dev.phase == TIS_EXECUTING && (tis_read(&dev, STS, 1) & 0x10) == 0);
    tis_complete(&dev, random_reply, sizeof(random_reply), 0);
    assert(tis_read(&dev, FIFO, 4) == 0x00000180);
    assert(tis_read(&dev, FIFO, 4) == 0x00000180);
    tis_read_done(&dev, FIFO, 4);
    wr(STS, 1, RETRY | 0x80);
    consume(random_reply, sizeof(random_reply));
    wr(STS, 1, RETRY);
    consume(random_reply, sizeof(random_reply));
    assert(wr(STS, 1, GO) == TIS_NO_ACTION);

    /* Every byte of the FIFO window aliases the next sequential FIFO byte. */
    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 1, GO) == TIS_SUBMIT);
    tis_complete(&dev, random_reply, sizeof(random_reply), 0);
    assert(tis_read(&dev, FIFO + 1, 2) == 0x0180);
    tis_read_done(&dev, FIFO + 1, 2);
    assert(dev.rsp_pos == 2);
    assert(wr(STS, 1, READY | GO | RETRY) == TIS_ABORT);
    assert(dev.phase == TIS_READY);
    expect_wiped();
    wr(FIFO + 2, 2, 0x0180);
    assert(dev.cmd_len == 2 && dev.command[0] == 0x80 && dev.command[1] == 1);

    send_command(random_cmd, 5);
    expect_size_error();
    send_command(random_cmd, sizeof(random_cmd));
    wr(FIFO, 1, 0xff);
    expect_size_error();
    uint8_t maximum[TPM_BUFSIZE] = {0x80, 1, 0, 0, 0x10, 0};
    send_command(maximum, sizeof(maximum));
    for (unsigned i = 0; i < 32; i++) {
        wr(FIFO, 4, UINT32_MAX);
    }
    expect_size_error();
    maximum[5] = 1;
    send_command(maximum, sizeof(maximum));
    expect_size_error();

    uint8_t bad_tag[sizeof(random_cmd)];
    memcpy(bad_tag, random_cmd, sizeof(bad_tag));
    bad_tag[1] = 3;
    send_command(bad_tag, sizeof(bad_tag));
    assert(wr(STS, 1, GO) == TIS_NO_ACTION);
    const uint8_t tag_error[] = {0, 0xc4, 0, 0, 0, 10, 0, 0, 0, 0x1e};
    consume(tag_error, sizeof(tag_error));

    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 1, GO) == TIS_SUBMIT);
    tis_complete(&dev, NULL, 0, EIO);
    const uint8_t backend_error[] = {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1};
    consume(backend_error, sizeof(backend_error));
    assert(wr(ACCESS, 1, 0x20) == TIS_ABORT);
    expect_wiped();
    assert(!dev.active && dev.phase == TIS_IDLE);
    wr(ACCESS, 1, 2);
    assert(wr(STS, 1, GO) == TIS_NO_ACTION);
    /* STS commandCancel (bit 24) during execution aborts and returns TPM_RC_CANCELLED. */
    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 4, GO | 0x80) == TIS_SUBMIT);
    assert(dev.phase == TIS_EXECUTING);
    assert(wr(STS, 4, CANCEL) == TIS_ABORT);
    {
        const uint8_t cancelled[] = {0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x09, 0x09};
        consume(cancelled, sizeof(cancelled));
    }
    /* commandCancel outside command execution is ignored. */
    assert(wr(STS, 4, CANCEL) == TIS_NO_ACTION);
    assert(dev.phase != TIS_EXECUTING);

    /* A byte or halfword write to the STS byte that holds the cancel bit cancels too: the
     * value is placed at the bit position the offset addresses. */
    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 1, GO) == TIS_SUBMIT && dev.phase == TIS_EXECUTING);
    /* Other bytes of STS carry no command bits here and leave the command running. */
    assert(wr(STS + 1, 1, 0x01) == TIS_NO_ACTION && dev.phase == TIS_EXECUTING);
    assert(wr(STS + 2, 1, 0x01) == TIS_NO_ACTION && dev.phase == TIS_EXECUTING);
    assert(wr(STS + 1, 2, 0x0101) == TIS_NO_ACTION && dev.phase == TIS_EXECUTING);
    assert(wr(STS + 3, 1, 0x01) == TIS_ABORT);
    {
        const uint8_t cancelled[] = {0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x09, 0x09};
        consume(cancelled, sizeof(cancelled));
    }
    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 1, GO) == TIS_SUBMIT && dev.phase == TIS_EXECUTING);
    assert(wr(STS + 2, 2, 0x0100) == TIS_ABORT);
    {
        const uint8_t cancelled[] = {0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x09, 0x09};
        consume(cancelled, sizeof(cancelled));
    }
    /* The same byte write outside execution is ignored. */
    assert(wr(STS + 3, 1, 0x01) == TIS_NO_ACTION && dev.phase == TIS_RESPONSE);
    assert(wr(STS, 1, READY | 0x80) == TIS_ABORT);

    /* A backend reply larger than the device's response buffer is replaced by a failure
     * response; nothing past the buffer is copied. */
    send_command(random_cmd, sizeof(random_cmd));
    assert(wr(STS, 1, GO) == TIS_SUBMIT);
    {
        static uint8_t oversize[TPM_BUFSIZE + 64];
        const uint8_t overflow[] = {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1};
        memset(oversize, 0xa5, sizeof(oversize));
        tis_complete(&dev, oversize, sizeof(oversize), 0);
        assert(dev.rsp_len == sizeof(overflow));
        consume(overflow, sizeof(overflow));
        /* The largest reply that fits is delivered whole. */
        assert(wr(STS, 1, READY | 0x80) == TIS_ABORT);
        send_command(random_cmd, sizeof(random_cmd));
        assert(wr(STS, 1, GO) == TIS_SUBMIT);
        tis_complete(&dev, oversize, TPM_BUFSIZE, 0);
        assert(dev.rsp_len == TPM_BUFSIZE);
        assert(tis_read(&dev, FIFO, 1) == 0xa5);
    }
    tis_reset(&dev);
    expect_wiped();
    puts("TIS register checks passed");
    return 0;
}

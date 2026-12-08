#include <errno.h>
#include <string.h>

#include "tis-device.h"

#define ACCESS 0x00
#define CAPABILITIES 0x14
#define STATUS 0x18
#define FIFO 0x24
#define DID_VID 0xf00

#define ACTIVE 0x20
#define REQUEST_USE 0x02
#define VALID 0x80
#define COMMAND_READY 0x40
#define GO 0x20
#define DATA_AVAILABLE 0x10
#define EXPECT 0x08
#define RESPONSE_RETRY 0x02
/* Write-only STS commandCancel bit; cancels the executing command (returns
 * TPM_RC_CANCELLED). Ignored outside command execution. */
#define COMMAND_CANCEL (1u << 24)
#define TPM_FAMILY_2 (1u << 26)

void tis_wipe(void *data, size_t size) {
    volatile uint8_t *p = data;
    while (size-- != 0) {
        *p++ = 0;
    }
}

void tis_reset(struct tis_device *dev) {
    tis_wipe(dev, sizeof(*dev));
}

static uint32_t status(const struct tis_device *dev) {
    unsigned flags = TPM_FAMILY_2 | VALID;
    size_t burst = 0;
    switch (dev->phase) {
    case TIS_READY:
        flags |= COMMAND_READY;
        burst = TPM_BUFSIZE;
        break;
    case TIS_RECEIVING:
        flags |= EXPECT;
        burst = TPM_BUFSIZE - dev->cmd_len;
        break;
    case TIS_RESPONSE:
        burst = dev->rsp_len - dev->rsp_pos;
        if (burst != 0) {
            flags |= DATA_AVAILABLE;
        }
        break;
    default:
        break;
    }
    return flags | (uint32_t)burst << 8;
}

uint32_t tis_read(const struct tis_device *dev, unsigned offset, unsigned width) {
    if (offset >= FIFO && offset + width <= FIFO + 4) {
        uint32_t value = 0;
        for (unsigned i = 0; i < width; i++) {
            size_t pos = dev->rsp_pos + i;
            unsigned byte = dev->active && dev->phase == TIS_RESPONSE && pos < dev->rsp_len
                            ? dev->response[pos] : 0xff;
            value |= byte << (8 * i);
        }
        return value;
    }

    uint32_t value = 0;
    switch (offset & ~3u) {
    case ACCESS:
        value = VALID | (dev->active ? ACTIVE : 0);
        break;
    case STATUS:
        value = dev->active ? status(dev) : UINT32_MAX;
        break;
    case CAPABILITIES:
        /* Transfer size 00 is legacy byte/halfword/word, not 8-byte support. */
        value = 3u << 28; /* TPM 2.0 FIFO, dynamic burst count, polling only. */
        break;
    case TPM_INTERFACE_ID:
        value = 1u << 13; /* FIFO, one locality, CapDataXferSizeSupport=00 (4 bytes). */
        break;
    case DID_VID:
        value = 0x00011234u; /* Local prototype identifier, not an assigned vendor claim. */
        break;
    }
    value >>= (offset & 3u) * 8;
    return width == 4 ? value : value & ((1u << (8 * width)) - 1);
}

/* A guest operand fault must not consume bytes from the response. */
void tis_read_done(struct tis_device *dev, unsigned offset, unsigned width) {
    if (offset >= FIFO && offset + width <= FIFO + 4 && dev->active && dev->phase == TIS_RESPONSE) {
        size_t remaining = dev->rsp_len - dev->rsp_pos;
        dev->rsp_pos += width < remaining ? width : remaining;
    }
}

static void receive_byte(struct tis_device *dev, uint8_t byte) {
    if (dev->phase == TIS_COMPLETE) {
        dev->phase = TIS_INVALID;
    }
    if (dev->phase != TIS_READY && dev->phase != TIS_RECEIVING) {
        return;
    }

    dev->phase = TIS_RECEIVING;
    dev->command[dev->cmd_len++] = byte;
    if (dev->cmd_len < 6) {
        return;
    }
    const uint8_t *p = dev->command + 2;
    uint32_t declared = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    if (declared < TPM_HEADER_SIZE || declared > sizeof(dev->command)) {
        dev->phase = TIS_INVALID;
    } else if (dev->cmd_len == declared) {
        dev->phase = TIS_COMPLETE;
    }
}

void tis_complete(struct tis_device *dev, const uint8_t *response, size_t size, int error) {
    if (error != 0) {
        uint8_t failure[TPM_HEADER_SIZE] = {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1};
        if (error == EMSGSIZE) {
            failure[9] = 0x42; /* TPM_RC_COMMAND_SIZE */
        } else if (error == EBADMSG) {
            failure[0] = 0;
            failure[1] = 0xc4; /* TPM_ST_RSP_COMMAND */
            failure[8] = 0;
            failure[9] = 0x1e; /* TPM_RC_BAD_TAG */
        }
        memcpy(dev->response, failure, sizeof(failure));
        dev->rsp_len = sizeof(failure);
    } else {
        if (size > sizeof(dev->response)) {
            uint8_t failure[TPM_HEADER_SIZE] = {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x01};
            memcpy(dev->response, failure, sizeof(failure));
            dev->rsp_len = sizeof(failure);
        } else {
            memcpy(dev->response, response, size);
            dev->rsp_len = size;
        }
    }
    tis_wipe(dev->command, sizeof(dev->command));
    dev->cmd_len = 0;
    dev->rsp_pos = 0;
    dev->phase = TIS_RESPONSE;
}

enum tis_action tis_write(struct tis_device *dev, unsigned offset, unsigned width, uint32_t value) {
    if (offset == ACCESS) {
        if (value & ACTIVE) {
            tis_reset(dev);
            return TIS_ABORT;
        } else if (value & REQUEST_USE) {
            dev->active = true;
        }
    } else if (dev->active && offset >= FIFO && offset + width <= FIFO + 4) {
        for (unsigned i = 0; i < width; i++) {
            receive_byte(dev, (uint8_t)(value >> (8 * i)));
        }
    } else if (dev->active && (offset & ~3u) == STATUS && offset + width <= STATUS + 4) {
        /* Accept sub-word writes across the STATUS register (the commandCancel bit
         * lives at byte STATUS+3); shift the value to the bit position the offset addresses. */
        value &= width == 4 ? 0xffffffffu : ((1u << (8u * width)) - 1u);
        value <<= (offset & 3u) * 8;
        if (value & COMMAND_READY) {
            tis_reset(dev);
            dev->active = true;
            dev->phase = TIS_READY;
            return TIS_ABORT;
        }
        if (value & GO) {
            if (dev->phase == TIS_COMPLETE) {
                if (dev->command[0] != 0x80 ||
                    (dev->command[1] != 1 && dev->command[1] != 2)) {
                    tis_complete(dev, NULL, 0, EBADMSG);
                } else {
                    dev->phase = TIS_EXECUTING;
                    return TIS_SUBMIT;
                }
            } else if (dev->phase == TIS_READY || dev->phase == TIS_RECEIVING ||
                       dev->phase == TIS_INVALID) {
                tis_complete(dev, NULL, 0, EMSGSIZE);
            }
        }
        if (value & RESPONSE_RETRY) {
            if (dev->phase == TIS_RESPONSE) {
                dev->rsp_pos = 0;
            }
        }
        if (value & COMMAND_CANCEL) {
            if (dev->phase == TIS_EXECUTING) {
                uint8_t cancelled[TPM_HEADER_SIZE] = {0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0x09, 0x09};
                tis_complete(dev, cancelled, sizeof(cancelled), 0);
                return TIS_ABORT;
            }
            /* commandCancel outside command execution is ignored. */
        }
    }
    return TIS_NO_ACTION;
}

#ifndef SIGNET_TIS_DEVICE_H
#define SIGNET_TIS_DEVICE_H

#include <stdbool.h>
#include "../../src/devc-tpm/tpm.h"

struct tis_device {
    enum { TIS_IDLE, TIS_READY, TIS_RECEIVING, TIS_COMPLETE, TIS_INVALID,
           TIS_EXECUTING, TIS_RESPONSE } phase;
    bool active;
    uint8_t command[TPM_BUFSIZE];
    uint8_t response[TPM_BUFSIZE];
    size_t cmd_len;
    size_t rsp_len;
    size_t rsp_pos;
};

enum tis_action { TIS_NO_ACTION, TIS_ABORT, TIS_SUBMIT };

void tis_wipe(void *data, size_t size);
void tis_reset(struct tis_device *dev);
uint32_t tis_read(const struct tis_device *dev, unsigned offset, unsigned width);
void tis_read_done(struct tis_device *dev, unsigned offset, unsigned width);
enum tis_action tis_write(struct tis_device *dev, unsigned offset, unsigned width, uint32_t value);
void tis_complete(struct tis_device *dev, const uint8_t *response, size_t size, int error);

#endif

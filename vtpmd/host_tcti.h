#ifndef SIGNET_VTPMD_HOST_TCTI_H
#define SIGNET_VTPMD_HOST_TCTI_H

#include <tss2/tss2_tcti.h>
#include "../vdev/vdev-tpm-tis/backend.h"

#define HOST_TCTI_RESPONSE_SIZE 4096

struct host_tcti {
    TSS2_TCTI_CONTEXT_COMMON_V1 common;
    struct tpm_backend backend;
    uint8_t response[HOST_TCTI_RESPONSE_SIZE];
    size_t response_size;
    int pending;
    TSS2_TCTI_CONTEXT *device;
};

TSS2_RC host_tcti_init(struct host_tcti *tcti, const char *endpoint);

#endif

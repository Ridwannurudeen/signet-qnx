#include "host_tcti.h"

#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HOST_TCTI_MAGIC 0x5349474e45545654ULL
#define TPM_HEADER_SIZE 10

const TSS2_TCTI_INFO *Tss2_Tcti_Info(void);

static struct host_tcti *cast(TSS2_TCTI_CONTEXT *ctx) {
    struct host_tcti *tcti = (struct host_tcti *)ctx;
    if (tcti == NULL || tcti->common.magic != HOST_TCTI_MAGIC) {
        return NULL;
    }
    return tcti;
}

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static TSS2_RC transmit(TSS2_TCTI_CONTEXT *ctx, size_t size, const uint8_t *command) {
    struct host_tcti *tcti = cast(ctx);
    if (tcti == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    if (tcti->device != NULL) {
        return Tss2_Tcti_Transmit(tcti->device, size, command);
    }
    if (command == NULL) {
        return TSS2_TCTI_RC_BAD_REFERENCE;
    }
    if (tcti->pending) {
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    }
    if (size < TPM_HEADER_SIZE || be32(command + 2) != size) {
        return TSS2_TCTI_RC_BAD_VALUE;
    }
    size_t response_size = 0;
    int err = tpm_backend_exchange(&tcti->backend, command, size, tcti->response,
                                   sizeof(tcti->response), &response_size);
    if (err != 0) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    tcti->response_size = response_size;
    tcti->pending = 1;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *ctx, size_t *size, uint8_t *response, int32_t timeout) {
    (void)timeout;
    struct host_tcti *tcti = cast(ctx);
    if (tcti == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    if (tcti->device != NULL) {
        return Tss2_Tcti_Receive(tcti->device, size, response, timeout);
    }
    if (size == NULL) {
        return TSS2_TCTI_RC_BAD_REFERENCE;
    }
    if (!tcti->pending) {
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    }
    if (response == NULL) {
        *size = tcti->response_size;
        return TSS2_RC_SUCCESS;
    }
    if (*size < tcti->response_size) {
        *size = tcti->response_size;
        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    }
    memcpy(response, tcti->response, tcti->response_size);
    *size = tcti->response_size;
    OPENSSL_cleanse(tcti->response, tcti->response_size);
    tcti->response_size = 0;
    tcti->pending = 0;
    return TSS2_RC_SUCCESS;
}

static void finalize(TSS2_TCTI_CONTEXT *ctx) {
    struct host_tcti *tcti = cast(ctx);
    if (tcti != NULL) {
        if (tcti->device != NULL) {
            Tss2_Tcti_Finalize(tcti->device);
            free(tcti->device);
            tcti->device = NULL;
        }
        OPENSSL_cleanse(tcti->response, sizeof(tcti->response));
        tpm_backend_close(&tcti->backend);
        tcti->common.magic = 0;
    }
}

static TSS2_RC cancel(TSS2_TCTI_CONTEXT *ctx) {
    return cast(ctx) == NULL ? TSS2_TCTI_RC_BAD_CONTEXT : TSS2_TCTI_RC_NOT_IMPLEMENTED;
}

static TSS2_RC get_poll_handles(TSS2_TCTI_CONTEXT *ctx, TSS2_TCTI_POLL_HANDLE *handles,
                                size_t *count) {
    (void)handles;
    if (cast(ctx) == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    if (count == NULL) {
        return TSS2_TCTI_RC_BAD_REFERENCE;
    }
    *count = 0;
    return TSS2_TCTI_RC_NOT_IMPLEMENTED;
}

static TSS2_RC set_locality(TSS2_TCTI_CONTEXT *ctx, uint8_t locality) {
    if (cast(ctx) == NULL) {
        return TSS2_TCTI_RC_BAD_CONTEXT;
    }
    return locality == 0 ? TSS2_RC_SUCCESS : TSS2_TCTI_RC_BAD_VALUE;
}

TSS2_RC host_tcti_init(struct host_tcti *tcti, const char *endpoint) {
    memset(tcti, 0, sizeof(*tcti));
    tcti->backend.fd = -1;
    if (strncmp(endpoint, "device:", 7) == 0) {
        const TSS2_TCTI_INFO *info = Tss2_Tcti_Info();
        size_t size = 0;
        TSS2_RC rc = info->init(NULL, &size, endpoint + 7);
        if (rc != TSS2_RC_SUCCESS) {
            return rc;
        }
        tcti->device = calloc(1, size);
        if (tcti->device == NULL) {
            return TSS2_TCTI_RC_MEMORY;
        }
        rc = info->init(tcti->device, &size, endpoint + 7);
        if (rc != TSS2_RC_SUCCESS) {
            free(tcti->device);
            tcti->device = NULL;
            return rc;
        }
    } else if (tpm_backend_parse(strncmp(endpoint, "tcp:", 4) == 0 ? endpoint + 4 : endpoint,
                                 &tcti->backend.endpoint) != 0) {
        return TSS2_TCTI_RC_BAD_VALUE;
    }
    tcti->common.magic = HOST_TCTI_MAGIC;
    tcti->common.version = 1;
    tcti->common.transmit = transmit;
    tcti->common.receive = receive;
    tcti->common.finalize = finalize;
    tcti->common.cancel = cancel;
    tcti->common.getPollHandles = get_poll_handles;
    tcti->common.setLocality = set_locality;
    return TSS2_RC_SUCCESS;
}

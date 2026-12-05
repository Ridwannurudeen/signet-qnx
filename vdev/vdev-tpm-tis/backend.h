#ifndef SIGNET_TPM_BACKEND_H
#define SIGNET_TPM_BACKEND_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/un.h>

struct tpm_backend {
    struct sockaddr_in endpoint;
    struct sockaddr_un unix_endpoint;
    int fd;
};

int tpm_backend_parse(const char *text, struct sockaddr_in *endpoint);
int tpm_backend_configure(struct tpm_backend *backend, const char *text);
void tpm_backend_close(struct tpm_backend *backend);
int tpm_backend_exchange(struct tpm_backend *backend, const uint8_t *cmd, size_t cmd_len,
                         uint8_t *rsp, size_t rsp_max, size_t *rsp_len);
int tpm_backend_exchange_cancel(struct tpm_backend *backend, const uint8_t *cmd, size_t cmd_len,
                                uint8_t *rsp, size_t rsp_max, size_t *rsp_len, int cancel_fd);

#endif

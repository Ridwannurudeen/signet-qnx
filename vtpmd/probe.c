#include "../vdev/vdev-tpm-tis/backend.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The demo reads its persistent AK before and after reload, then removes it to
 * make a newer permanent state for the rollback trial. */
int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[2], "read") != 0 && strcmp(argv[2], "evict") != 0)) {
        fprintf(stderr, "usage: vtpm-state-probe endpoint read|evict\n");
        return 2;
    }
    struct tpm_backend backend;
    if (tpm_backend_configure(&backend, argv[1]) != 0) {
        fprintf(stderr, "vtpm-state-probe: invalid backend\n");
        return 2;
    }
    const uint8_t startup[] = {0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0};
    const uint8_t read_public[] = {0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x73,
                                   0x81, 1, 0, 2};
    const uint8_t evict[] = {
        0x80, 2, 0, 0, 0, 35, 0, 0, 1, 0x20,
        0x40, 0, 0, 1, 0x81, 1, 0, 2,
        0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0,
        0x81, 1, 0, 2
    };
    uint8_t response[4096];
    size_t size = 0;
    int err = tpm_backend_exchange(&backend, startup, sizeof(startup), response,
                                   sizeof(response), &size);
    if (err == 0 && (size != 10 || response[6] != 0 || response[7] != 0 ||
                     response[9] != 0 || response[8] > 1)) {
        err = 1;
    }
    if (err == 0) {
        const uint8_t *command = strcmp(argv[2], "read") == 0 ? read_public : evict;
        size_t length = command == read_public ? sizeof(read_public) : sizeof(evict);
        err = tpm_backend_exchange(&backend, command, length, response, sizeof(response), &size);
        if (err == 0 && (response[6] | response[7] | response[8] | response[9]) != 0) {
            err = 1;
        }
        if (err == 0 && command == read_public &&
            (size <= 10 || fwrite(response, 1, size, stdout) != size || fflush(stdout) != 0)) {
            err = 1;
        }
    }
    if (backend.fd >= 0) {
        close(backend.fd);
    }
    if (err != 0) {
        fprintf(stderr, "vtpm-state-probe: TPM exchange failed (%d)\n", err);
        return 1;
    }
    return 0;
}

/*
 * signet-controller: stands in for a safety application that must not run on a modified
 * system. Its key only exists if signet-gate could unseal it from the TPM, which happens
 * only when the measured boot matches the PCR policy the key was sealed to.
 * It prints the key's fingerprint, never the key.
 *
 * Usage: signet-controller keyfile | signet-controller --key-fd fd
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

int main(int argc, char **argv) {
    int fd = -1;
    FILE *f = NULL;
    if (argc == 3 && strcmp(argv[1], "--key-fd") == 0) {
        char *end;
        errno = 0;
        long value = strtol(argv[2], &end, 10);
        if (argv[2][0] < '0' || argv[2][0] > '9' || *end != '\0' ||
            errno != 0 || value < 0 || value > INT_MAX) {
            fprintf(stderr, "signet-controller: invalid key descriptor\n");
            return 2;
        }
        fd = (int)value;
    } else if (argc == 2 && strcmp(argv[1], "--key-fd") != 0) {
        f = fopen(argv[1], "rb");
        if (f != NULL) {
            fd = fileno(f);
        }
    } else {
        fprintf(stderr, "usage: signet-controller keyfile | --key-fd fd\n");
        return 2;
    }
    if (fd == -1) {
        fprintf(stderr, "signet-controller: no key (%s): refusing to run\n", strerror(errno));
        return 1;
    }
    unsigned char key[33];
    size_t n = 0;
    int err = 0;
    while (n < sizeof(key)) {
        ssize_t got = read(fd, key + n, sizeof(key) - n);
        if (got == -1 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            err = got == -1;
            break;
        }
        n += (size_t)got;
    }
    if ((f != NULL ? fclose(f) : close(fd)) != 0) {
        err = 1;
    }
    if (err || n != 32) {
        OPENSSL_cleanse(key, sizeof(key));
        fprintf(stderr, "signet-controller: key must contain exactly 32 bytes: refusing to run\n");
        return 1;
    }
    unsigned char md[32];
    unsigned len = 0;
    int ok = EVP_Digest(key, n, md, &len, EVP_sha256(), NULL);
    OPENSSL_cleanse(key, sizeof(key));
    if (ok != 1 || len != sizeof(md)) {
        fprintf(stderr, "signet-controller: fingerprint failed: refusing to run\n");
        return 1;
    }
    printf("signet-controller: armed, key fingerprint ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", md[i]);
    }
    printf("\n");
    return 0;
}

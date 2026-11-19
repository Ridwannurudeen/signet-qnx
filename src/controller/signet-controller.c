/*
 * signet-controller: stands in for a safety application that must not run on a modified
 * system. Its key only exists if signet-gate could unseal it from the TPM, which happens
 * only when the measured boot matches the PCR policy the key was sealed to.
 * It prints the key's fingerprint, never the key.
 *
 * Usage: signet-controller keyfile
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: signet-controller keyfile\n");
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        fprintf(stderr, "signet-controller: no key (%s): refusing to run\n", strerror(errno));
        return 1;
    }
    unsigned char key[128];
    size_t n = fread(key, 1, sizeof(key), f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "signet-controller: empty key: refusing to run\n");
        return 1;
    }
    unsigned char md[32];
    unsigned len = 0;
    EVP_Digest(key, n, md, &len, EVP_sha256(), NULL);
    printf("signet-controller: armed, key fingerprint ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", md[i]);
    }
    printf("\n");
    return 0;
}

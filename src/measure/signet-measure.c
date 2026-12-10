/*
 * signet-measure: measures what this QNX system runs into TPM PCRs, and writes the
 * event log a remote verifier replays.
 *
 * The manifest has one "<pcr> <path>" per line; a directory stands for every regular
 * file in it, in name order. A line "! <path>" excludes exactly that path, for a file the
 * platform cannot serve reproducibly (see measure.list). For each file, with digest =
 * SHA-256 of its bytes: TPM2_PCR_Extend into <pcr> of
 * SHA-256("signet-file-v1\0" || path || "\0" || digest), then one log line
 * "<pcr> <digest hex> <path>". The log starts with the header line "# signet-eventlog-v2";
 * a verifier replays it with the path bound into each extend (--log-format 2).
 * PCR 11 is reserved for signet-gate and is rejected in a manifest.
 * The log is written after the extend, so the log never claims more than the PCRs hold.
 * Any unreadable file stops the run: the PCRs then can never match the reference, which is
 * the fail-closed outcome.
 *
 * Usage: signet-measure [-S] [-T tcti] [-l log] manifest
 * -S starts a vTPM before measurement; already-started TPMs retain their PCRs.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#include "signet-broker.h"

#define SHA256_LEN 32
/* PCRs 0-7 belong to firmware; 16 is the debug PCR and 17-22 belong to DRTM. */
#define PCR_MIN 8
#define PCR_MAX 15
/* signet-gate closes the boot window by extending this PCR; it must still be zero then. */
#define PCR_BOOT_WINDOW 11

static ESYS_CONTEXT *esys;
static FILE *log_file;
static unsigned measured;

#define COMPLETION_PATH "/dev/shmem/signet-measure.complete"

/* Paths the manifest excludes. The list is small and fixed; it exists for platform
 * files whose bytes are not reproducible, never for hiding our own code. */
#define MAX_SKIP 8
static const char *skip_paths[MAX_SKIP];
static unsigned skip_count;

static int is_skipped(const char *path) {
    for (unsigned i = 0; i < skip_count; i++) {
        if (strcmp(skip_paths[i], path) == 0) {
            return 1;
        }
    }
    return 0;
}

static int hash_file(const char *path, uint8_t *md) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "signet-measure: %s: %s\n", path, strerror(errno));
        return -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        fclose(f);
        fprintf(stderr, "signet-measure: %s: digest failed\n", path);
        return -1;
    }
    uint8_t buf[16384];
    size_t n;
    int digest_err = 0;
    while (!digest_err && (n = fread(buf, 1, sizeof(buf), f)) > 0) {
        digest_err = EVP_DigestUpdate(ctx, buf, n) != 1;
    }
    int err = ferror(f);
    fclose(f);
    unsigned len = 0;
    if (!digest_err) {
        digest_err = EVP_DigestFinal_ex(ctx, md, &len) != 1 || len != SHA256_LEN;
    }
    EVP_MD_CTX_free(ctx);
    if (err) {
        fprintf(stderr, "signet-measure: %s: read error\n", path);
        return -1;
    }
    if (digest_err) {
        fprintf(stderr, "signet-measure: %s: digest failed\n", path);
        return -1;
    }
    return 0;
}

static int measure_file(unsigned pcr, const char *path) {
    if (is_skipped(path)) {
        fprintf(stderr, "signet-measure: excluded %s\n", path);
        return 0;
    }
    uint8_t md[SHA256_LEN];
    if (hash_file(path, md) != 0) {
        return -1;
    }
    static const char prefix[] = "signet-file-v1";
    uint8_t extend_md[SHA256_LEN];
    unsigned len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, prefix, sizeof(prefix)) != 1 ||
        EVP_DigestUpdate(ctx, path, strlen(path) + 1) != 1 ||
        EVP_DigestUpdate(ctx, md, sizeof(md)) != 1 ||
        EVP_DigestFinal_ex(ctx, extend_md, &len) != 1 || len != SHA256_LEN) {
        EVP_MD_CTX_free(ctx);
        fprintf(stderr, "signet-measure: digest for %s failed\n", path);
        return -1;
    }
    EVP_MD_CTX_free(ctx);
    TPML_DIGEST_VALUES digests = {.count = 1};
    digests.digests[0].hashAlg = TPM2_ALG_SHA256;
    memcpy(digests.digests[0].digest.sha256, extend_md, SHA256_LEN);
    TSS2_RC rc = Esys_PCR_Extend(esys, ESYS_TR_PCR0 + pcr, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                                 ESYS_TR_NONE, &digests);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "signet-measure: PCR_Extend %u for %s: rc 0x%x\n", pcr, path, rc);
        return -1;
    }
    int err = fprintf(log_file, "%u ", pcr) < 0;
    for (int i = 0; i < SHA256_LEN; i++) {
        err |= fprintf(log_file, "%02x", md[i]) < 0;
    }
    err |= fprintf(log_file, " %s\n", path) < 0;
    if (fflush(log_file) != 0 || ferror(log_file) || err) {
        fprintf(stderr, "signet-measure: event log write for %s failed\n", path);
        return -1;
    }
    measured++;
    return 0;
}

static int by_name(const struct dirent **a, const struct dirent **b) {
    return strcmp((*a)->d_name, (*b)->d_name);
}

static int measure_dir(unsigned pcr, const char *dir) {
    struct dirent **names;
    int n = scandir(dir, &names, NULL, by_name);
    if (n < 0) {
        fprintf(stderr, "signet-measure: %s: %s\n", dir, strerror(errno));
        return -1;
    }
    int err = 0;
    for (int i = 0; i < n; i++) {
        char path[PATH_MAX];
        struct stat st;
        if (err == 0 && (size_t)snprintf(path, sizeof(path), "%s/%s", dir, names[i]->d_name) >= sizeof(path)) {
            fprintf(stderr, "signet-measure: %s/%s: path too long\n", dir, names[i]->d_name);
            err = -1;
        }
        if (err == 0 && strcmp(names[i]->d_name, ".") != 0 && strcmp(names[i]->d_name, "..") != 0) {
            if (stat(path, &st) != 0) {
                fprintf(stderr, "signet-measure: %s: %s\n", path, strerror(errno));
                err = -1;
            } else if (S_ISREG(st.st_mode)) {
                err = measure_file(pcr, path);
            }
        }
        free(names[i]);
    }
    free(names);
    return err;
}

/* Reads only the "! <path>" lines, before anything is measured, so an exclusion written
 * after the line it applies to still works. */
static int load_exclusions(const char *manifest) {
    FILE *f = fopen(manifest, "r");
    if (f == NULL) {
        fprintf(stderr, "signet-measure: %s: %s\n", manifest, strerror(errno));
        return -1;
    }
    char line[PATH_MAX + 16];
    int err = 0;
    while (err == 0 && fgets(line, sizeof(line), f) != NULL) {
        char path[1024];
        if (line[0] != '!') {
            continue;
        }
        if (sscanf(line + 1, " %1023s", path) != 1) {
            fprintf(stderr, "signet-measure: %s: malformed exclusion\n", manifest);
            err = -1;
        } else if (skip_count == MAX_SKIP) {
            fprintf(stderr, "signet-measure: more than %d exclusions\n", MAX_SKIP);
            err = -1;
        } else if ((skip_paths[skip_count] = strdup(path)) == NULL) {
            fprintf(stderr, "signet-measure: out of memory\n");
            err = -1;
        } else {
            skip_count++;
        }
    }
    fclose(f);
    return err;
}

static int measure_manifest(const char *manifest) {
    if (load_exclusions(manifest) != 0) {
        return -1;
    }
    FILE *f = fopen(manifest, "r");
    if (f == NULL) {
        fprintf(stderr, "signet-measure: %s: %s\n", manifest, strerror(errno));
        return -1;
    }
    char line[PATH_MAX + 16];
    int err = 0;
    while (err == 0 && fgets(line, sizeof(line), f) != NULL) {
        unsigned pcr;
        char path[1024];
        if (line[0] == '#' || line[0] == '!') {
            continue;
        }
        if (line[strspn(line, " \t\r\n")] == '\0') {
            continue;
        }
        char extra;
        if (strchr(line, '\n') == NULL && !feof(f)) {
            fprintf(stderr, "signet-measure: %s: line too long\n", manifest);
            err = -1;
            break;
        }
        const char *token = line + strspn(line, " \t\r\n\v\f");
        size_t digits = strspn(token, "0123456789");
        if (digits == 0 || strchr(" \t\r\n\v\f", token[digits]) == NULL) {
            fprintf(stderr, "signet-measure: %s: malformed line: %s", manifest, line);
            err = -1;
            break;
        }
        errno = 0;
        unsigned long value = strtoul(token, NULL, 10);
        if (errno == ERANGE || value > UINT_MAX ||
            sscanf(line, "%u %1023s %c", &pcr, path, &extra) != 2) {
            fprintf(stderr, "signet-measure: %s: malformed line: %s", manifest, line);
            err = -1;
            break;
        }
        if (pcr == PCR_BOOT_WINDOW) {
            fprintf(stderr, "signet-measure: PCR %u is reserved for signet-gate\n", pcr);
            err = -1;
            break;
        }
        if (pcr < PCR_MIN || pcr > PCR_MAX) {
            fprintf(stderr, "signet-measure: PCR %u is outside %d-%d\n", pcr, PCR_MIN, PCR_MAX);
            err = -1;
            break;
        }
        struct stat st;
        if (stat(path, &st) != 0) {
            fprintf(stderr, "signet-measure: %s: %s\n", path, strerror(errno));
            err = -1;
        } else if (S_ISDIR(st.st_mode)) {
            err = measure_dir(pcr, path);
        } else {
            err = measure_file(pcr, path);
        }
    }
    fclose(f);
    return err;
}

int main(int argc, char **argv) {
    if (unlink(COMPLETION_PATH) != 0 && errno != ENOENT) {
        perror("signet-measure: remove completion marker");
        return 1;
    }
    const char *tcti_conf = SIGNET_DEVICE_TCTI;
    const char *log_path = "/dev/shmem/signet-eventlog";
    int startup = 0;
    int c;
    while ((c = getopt(argc, argv, "ST:l:")) != -1) {
        switch (c) {
        case 'S':
            startup = 1;
            break;
        case 'T':
            tcti_conf = optarg;
            break;
        case 'l':
            log_path = optarg;
            break;
        default:
            optind = argc + 1;
        }
    }
    if (optind != argc - 1) {
        fprintf(stderr, "usage: signet-measure [-S] [-T tcti] [-l log] manifest\n");
        return 2;
    }

    TSS2_TCTI_CONTEXT *tcti;
    TSS2_RC rc = Tss2_TctiLdr_Initialize(tcti_conf, &tcti);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "signet-measure: TCTI %s: rc 0x%x\n", tcti_conf, rc);
        return 1;
    }
    rc = Esys_Initialize(&esys, tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "signet-measure: Esys_Initialize: rc 0x%x\n", rc);
        return 1;
    }
    if (startup) {
        rc = Esys_Startup(esys, TPM2_SU_CLEAR);
        if (rc == TPM2_RC_INITIALIZE) {
            fprintf(stderr, "signet-measure: TPM2_Startup: already started; PCRs have not been reset\n");
        }
        if (rc != TSS2_RC_SUCCESS && rc != TPM2_RC_INITIALIZE) {
            fprintf(stderr, "signet-measure: TPM2_Startup: rc 0x%x\n", rc);
            Esys_Finalize(&esys);
            Tss2_TctiLdr_Finalize(&tcti);
            return 1;
        }
    }
    log_file = fopen(log_path, "w");
    if (log_file == NULL) {
        fprintf(stderr, "signet-measure: %s: %s\n", log_path, strerror(errno));
        return 1;
    }
    int err = fprintf(log_file, "# signet-eventlog-v2\n") < 0 ? -1 : 0;
    if (err == 0) {
        err = measure_manifest(argv[optind]);
    }
    if (fclose(log_file) != 0) {
        perror("signet-measure: event log close");
        err = -1;
    }
    Esys_Finalize(&esys);
    Tss2_TctiLdr_Finalize(&tcti);
    if (err == 0) {
        int fd = open(COMPLETION_PATH, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd == -1 || close(fd) != 0) {
            perror("signet-measure: completion marker");
            if (fd != -1) {
                unlink(COMPLETION_PATH);
            }
            err = -1;
        }
    }
    printf("signet-measure: %u files measured%s\n", measured, err ? ", stopped on error" : "");
    return err != 0;
}

/*
 * signet-measure: measures what this QNX system runs into TPM PCRs, and writes the
 * event log a remote verifier replays.
 *
 * The manifest has one "<pcr> <path>" per line; a directory stands for every regular
 * file in it, in name order. A line "! <path>" excludes exactly that path, for a file the
 * platform cannot serve deterministically (see measure.list). For each file: SHA-256 of
 * its bytes, TPM2_PCR_Extend into <pcr>, then one log line "<pcr> <sha256 hex> <path>".
 * The log is written after the extend, so the log never claims more than the PCRs hold.
 * Any unreadable file stops the run: the PCRs then can never match the reference, which is
 * the fail-closed outcome.
 *
 * Usage: signet-measure [-T tcti] [-l log] manifest
 */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#define SHA256_LEN 32
/* PCRs 0-7 belong to firmware; 16 is the debug PCR and 17-22 belong to DRTM. */
#define PCR_MIN 8
#define PCR_MAX 15

static ESYS_CONTEXT *esys;
static FILE *log_file;
static unsigned measured;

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
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        EVP_DigestUpdate(ctx, buf, n);
    }
    int err = ferror(f);
    fclose(f);
    unsigned len = 0;
    EVP_DigestFinal_ex(ctx, md, &len);
    EVP_MD_CTX_free(ctx);
    if (err) {
        fprintf(stderr, "signet-measure: %s: read error\n", path);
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
    TPML_DIGEST_VALUES digests = {.count = 1};
    digests.digests[0].hashAlg = TPM2_ALG_SHA256;
    memcpy(digests.digests[0].digest.sha256, md, SHA256_LEN);
    TSS2_RC rc = Esys_PCR_Extend(esys, ESYS_TR_PCR0 + pcr, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                                 ESYS_TR_NONE, &digests);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "signet-measure: PCR_Extend %u for %s: rc 0x%x\n", pcr, path, rc);
        return -1;
    }
    fprintf(log_file, "%u ", pcr);
    for (int i = 0; i < SHA256_LEN; i++) {
        fprintf(log_file, "%02x", md[i]);
    }
    fprintf(log_file, " %s\n", path);
    fflush(log_file);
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
        if (err == 0 && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            err = measure_file(pcr, path);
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
        if (line[0] == '#' || line[0] == '!' || sscanf(line, "%u %1023s", &pcr, path) != 2) {
            continue;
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
    const char *tcti_conf = "tabrm";
    const char *log_path = "/dev/shmem/signet-eventlog";
    int c;
    while ((c = getopt(argc, argv, "T:l:")) != -1) {
        switch (c) {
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
        fprintf(stderr, "usage: signet-measure [-T tcti] [-l log] manifest\n");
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
    log_file = fopen(log_path, "a");
    if (log_file == NULL) {
        fprintf(stderr, "signet-measure: %s: %s\n", log_path, strerror(errno));
        return 1;
    }
    int err = measure_manifest(argv[optind]);
    fclose(log_file);
    Esys_Finalize(&esys);
    Tss2_TctiLdr_Finalize(&tcti);
    printf("signet-measure: %u files measured%s\n", measured, err ? ", stopped on error" : "");
    return err != 0;
}

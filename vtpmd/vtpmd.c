#include "host_tcti.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <libtpms/tpm_error.h>
#include <libtpms/tpm_library.h>
#include <libtpms/tpm_nvfilename.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>

#define TPM_HEADER_SIZE 10
#define TPM_COMMAND_MAX 4096
#define STATE_MAX (4 * 1024 * 1024)
#define STATE_NONCE_SIZE 12
#define STATE_TAG_SIZE 16
#define STATE_HEADER_SIZE 16
#define HOST_KEY_SIZE 32
#define BUNDLE_MAX (3 * (STATE_MAX + 5))
#ifndef CLIENT_TIMEOUT_MS
#define CLIENT_TIMEOUT_MS 5000
#endif

static const uint8_t state_magic[8] = {'S', 'G', 'V', 'T', 'P', 'S', '2', 0};
static char state_dir[PATH_MAX];
static char guest_id[65];
static uint8_t state_key[HOST_KEY_SIZE];
static volatile sig_atomic_t stopping;
static ESYS_CONTEXT *host_esys;
static struct host_tcti host_transport;
static ESYS_TR epoch_handle = ESYS_TR_NONE;
static uint64_t state_epoch;
static int storage_failed;
static const char *startup_failure;
struct state_slot {
    uint8_t *data;
    uint32_t length;
    int present;
};
static struct state_slot slots[3];

#define BIND_LABEL "signet-vtpm-bind-v2"
#define MAX_HOST_PCRS 24
static uint32_t host_pcr_policy[MAX_HOST_PCRS];
static size_t host_pcr_count;

static int write_file(const char *path, const uint8_t *buffer, size_t length);
static int advance_epoch(void);
static int valid_guest_id(const char *id);

static int parse_pcr_list(const char *text) {
    host_pcr_count = 0;
    if (text == NULL || *text == '\0') {
        return -1;
    }
    const char *cursor = text;
    while (*cursor != '\0') {
        if (host_pcr_count >= MAX_HOST_PCRS) {
            return -1;
        }
        if (*cursor < '0' || *cursor > '9') {
            return -1;
        }
        char *end = NULL;
        errno = 0;
        unsigned long value = strtoul(cursor, &end, 10);
        if (errno != 0 || end == cursor || value > 23 || (*end != '\0' && *end != ',')) {
            return -1;
        }
        for (size_t i = 0; i < host_pcr_count; i++) {
            if (host_pcr_policy[i] == (uint32_t)value) {
                return -1;
            }
        }
        host_pcr_policy[host_pcr_count++] = (uint32_t)value;
        if (*end == '\0') {
            break;
        }
        if (end[1] == '\0') {
            return -1;
        }
        cursor = end + 1;
    }
    return host_pcr_count > 0 ? 0 : -1;
}

static void fill_pcr_selection(TPML_PCR_SELECTION *pcrs) {
    memset(pcrs, 0, sizeof(*pcrs));
    if (host_pcr_count == 0) {
        return;
    }
    pcrs->count = 1;
    pcrs->pcrSelections[0].hash = TPM2_ALG_SHA256;
    pcrs->pcrSelections[0].sizeofSelect = 3;
    for (size_t i = 0; i < host_pcr_count; i++) {
        uint32_t pcr = host_pcr_policy[i];
        if (pcr < 24) {
            pcrs->pcrSelections[0].pcrSelect[pcr >> 3] |= (uint8_t)(1u << (pcr & 7));
        }
    }
}

static TSS2_RC build_policy_digest(ESYS_CONTEXT *esys, TPML_PCR_SELECTION *pcrs,
                                   TPM2B_DIGEST *digest) {
    if (host_pcr_count == 0) {
        *digest = (TPM2B_DIGEST){0};
        return TSS2_RC_SUCCESS;
    }
    TSS2_RC rc;
    ESYS_TR trial = ESYS_TR_NONE;
    TPM2B_DIGEST *policy = NULL;
    TPMT_SYM_DEF symmetric = {.algorithm = TPM2_ALG_NULL};
    /* NULL nonceCaller: ESYS supplies a hash-sized nonce (the TPM rejects an empty one). */
    rc = Esys_StartAuthSession(esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               ESYS_TR_NONE, ESYS_TR_NONE, NULL,
                               TPM2_SE_TRIAL, &symmetric, TPM2_ALG_SHA256, &trial);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_PolicyPCR(esys, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            NULL, pcrs);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_PolicyGetDigest(esys, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                  &policy);
    }
    if (rc == TSS2_RC_SUCCESS && policy != NULL) {
        *digest = *policy;
    }
    Esys_Free(policy);
    if (trial != ESYS_TR_NONE) {
        Esys_FlushContext(esys, trial);
    }
    return rc;
}

static TSS2_RC start_policy_session(ESYS_CONTEXT *esys, ESYS_TR parent,
                                    TPML_PCR_SELECTION *pcrs, ESYS_TR *session) {
    *session = ESYS_TR_NONE;
    TSS2_RC rc;
    /* Same AES-128-CFB parameter encryption as the salted HMAC session: the
     * unsealed state key must never cross the host TPM transport in plaintext. */
    TPMT_SYM_DEF symmetric = {.algorithm = TPM2_ALG_AES,
        .keyBits = {.aes = 128}, .mode = {.aes = TPM2_ALG_CFB}};
    /* NULL nonceCaller: ESYS supplies a hash-sized nonce (the TPM rejects an empty one). */
    rc = Esys_StartAuthSession(esys, parent, ESYS_TR_NONE, ESYS_TR_NONE,
                               ESYS_TR_NONE, ESYS_TR_NONE, NULL,
                               TPM2_SE_POLICY, &symmetric, TPM2_ALG_SHA256, session);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_TRSess_SetAttributes(esys, *session,
                                       TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION,
                                       0xff);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_PolicyPCR(esys, *session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            NULL, pcrs);
    }
    if (rc != TSS2_RC_SUCCESS && *session != ESYS_TR_NONE) {
        Esys_FlushContext(esys, *session);
        *session = ESYS_TR_NONE;
    }
    return rc;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int decode_hex(const char *text, uint8_t *out, size_t max) {
    size_t length = strlen(text);
    if (length == 0 || length % 2 != 0 || length / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < length / 2; i++) {
        int high = hex_nibble(text[2 * i]);
        int low = hex_nibble(text[2 * i + 1]);
        if (high < 0 || low < 0) {
            return -1;
        }
        out[i] = (uint8_t)((high << 4) | low);
    }
    return (int)(length / 2);
}

static int sha256_file(const char *path, uint8_t out[32]) {
    uint8_t buffer[8192];
    FILE *stream = fopen(path, "rb");
    if (stream == NULL) {
        return -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        fclose(stream);
        return -1;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    size_t got;
    while (ok && (got = fread(buffer, 1, sizeof(buffer), stream)) > 0) {
        ok = EVP_DigestUpdate(ctx, buffer, got) == 1;
    }
    if (ok && ferror(stream) == 0 && EVP_DigestFinal_ex(ctx, digest, &length) == 1) {
        memcpy(out, digest, 32);
    } else {
        ok = 0;
    }
    EVP_MD_CTX_free(ctx);
    fclose(stream);
    return ok ? 0 : -1;
}

static int compute_bind_digest(const char *nonce_hex, const char *guest, const char *ak_name_hex,
                               const char *quote_path, uint8_t out[32]) {
    uint8_t nonce[32];
    uint8_t ak_name[34];
    int nonce_len = decode_hex(nonce_hex, nonce, sizeof(nonce));
    int name_len = decode_hex(ak_name_hex, ak_name, sizeof(ak_name));
    /* Fixed 32-byte nonce, and a 34-byte SHA-256 TPM name (hashAlg 0x000B + digest). */
    if (nonce_len != 32 || name_len != 34 || ak_name[0] != 0x00 || ak_name[1] != 0x0b ||
        !valid_guest_id(guest)) {
        return -1;
    }
    size_t guest_len = strlen(guest);
    if (guest_len > UINT16_MAX) {
        return -1;
    }
    uint8_t quote_hash[32];
    if (sha256_file(quote_path, quote_hash) != 0) {
        return -1;
    }
    uint8_t guest_len_be[2] = {(uint8_t)(guest_len >> 8), (uint8_t)(guest_len & 0xff)};
    uint8_t name_len_be[2] = {(uint8_t)(name_len >> 8), (uint8_t)(name_len & 0xff)};
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return -1;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    ok = ok && EVP_DigestUpdate(ctx, BIND_LABEL, strlen(BIND_LABEL) + 1) == 1;
    ok = ok && EVP_DigestUpdate(ctx, nonce, 32) == 1;
    ok = ok && EVP_DigestUpdate(ctx, guest_len_be, sizeof(guest_len_be)) == 1;
    ok = ok && EVP_DigestUpdate(ctx, guest, guest_len) == 1;
    ok = ok && EVP_DigestUpdate(ctx, name_len_be, sizeof(name_len_be)) == 1;
    ok = ok && EVP_DigestUpdate(ctx, ak_name, 34) == 1;
    ok = ok && EVP_DigestUpdate(ctx, quote_hash, sizeof(quote_hash)) == 1;
    ok = ok && EVP_DigestFinal_ex(ctx, digest, &length) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || length < 32) {
        return -1;
    }
    memcpy(out, digest, 32);
    return 0;
}

/* SHA256("signet-vtpm-bind-v2\0" || nonce(32) || u16(len guest_id) || guest_id ||
 *        u16(len ak_name) || ak_name(34) || sha256(quote.msg)). */
static int bind_quote(const char *nonce_hex, const char *guest, const char *ak_name_hex,
                      const char *quote_path) {
    uint8_t digest[32];
    if (compute_bind_digest(nonce_hex, guest, ak_name_hex, quote_path, digest) != 0) {
        return -1;
    }
    for (unsigned int i = 0; i < 32; i++) {
        printf("%02x", digest[i]);
    }
    printf("\n");
    return 0;
}

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void stop_signal(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

static int defer_stop_signals(sigset_t *previous) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGINT);
    sigaddset(&blocked, SIGTERM);
    return sigprocmask(SIG_BLOCK, &blocked, previous);
}

static const char *state_filename(const char *name) {
    if (strcmp(name, TPM_PERMANENT_ALL_NAME) == 0) {
        return "permanent.bin";
    }
    if (strcmp(name, TPM_VOLATILESTATE_NAME) == 0) {
        return "volatile.bin";
    }
    if (strcmp(name, TPM_SAVESTATE_NAME) == 0) {
        return "save.bin";
    }
    return NULL;
}

static int state_path(char *path, size_t size, const char *name, const char *suffix) {
    const char *filename = state_filename(name);
    if (filename == NULL) {
        return -1;
    }
    int n = snprintf(path, size, "%s/%s%s", state_dir, filename, suffix);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

static int write_all(int fd, const uint8_t *data, size_t size) {
    size_t written = 0;
    while (written < size) {
        ssize_t n = write(fd, data + written, size - written);
        if (n > 0) {
            written += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int read_all(int fd, uint8_t *data, size_t size) {
    size_t read_size = 0;
    while (read_size < size) {
        ssize_t n = read(fd, data + read_size, size - read_size);
        if (n > 0) {
            read_size += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static void put64(uint8_t *p, uint64_t value) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t get64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | p[i];
    }
    return value;
}

static int state_aad(EVP_CIPHER_CTX *ctx, int encrypt, const uint8_t *header) {
    int amount = 0;
    int (*update)(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int) =
        encrypt ? EVP_EncryptUpdate : EVP_DecryptUpdate;
    return update(ctx, NULL, &amount, (const uint8_t *)guest_id, (int)strlen(guest_id) + 1) == 1 &&
        update(ctx, NULL, &amount, header, STATE_HEADER_SIZE) == 1 ? 0 : -1;
}

static int slot_index(const char *name) {
    const char *names[] = {TPM_PERMANENT_ALL_NAME, TPM_VOLATILESTATE_NAME, TPM_SAVESTATE_NAME};
    for (int i = 0; i < 3; i++) {
        if (strcmp(name, names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static void clear_slots(void) {
    for (int i = 0; i < 3; i++) {
        OPENSSL_clear_free(slots[i].data, slots[i].length);
        memset(&slots[i], 0, sizeof(slots[i]));
    }
}

static int save_bundle(void) {
    size_t length = 15;
    for (int i = 0; i < 3; i++) {
        length += slots[i].length;
    }
    uint8_t *plain = malloc(length);
    size_t blob_size = STATE_HEADER_SIZE + STATE_NONCE_SIZE + length + STATE_TAG_SIZE;
    uint8_t *blob = malloc(blob_size);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (plain == NULL || blob == NULL || ctx == NULL) {
        free(plain);
        free(blob);
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    size_t offset = 0;
    for (int i = 0; i < 3; i++) {
        plain[offset++] = (uint8_t)slots[i].present;
        uint32_t n = slots[i].length;
        plain[offset++] = (uint8_t)(n >> 24);
        plain[offset++] = (uint8_t)(n >> 16);
        plain[offset++] = (uint8_t)(n >> 8);
        plain[offset++] = (uint8_t)n;
        if (n != 0) {
            memcpy(plain + offset, slots[i].data, n);
            offset += n;
        }
    }
    memcpy(blob, state_magic, sizeof(state_magic));
    put64(blob + 8, state_epoch);
    uint8_t *nonce = blob + STATE_HEADER_SIZE;
    uint8_t *ciphertext = nonce + STATE_NONCE_SIZE;
    uint8_t *tag = ciphertext + length;
    int amount = 0;
    int total = 0;
    int ok = RAND_bytes(nonce, STATE_NONCE_SIZE - 8) == 1;
    put64(nonce + STATE_NONCE_SIZE - 8, state_epoch);
    ok = ok &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, STATE_NONCE_SIZE, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, state_key, nonce) == 1 && state_aad(ctx, 1, blob) == 0 &&
        EVP_EncryptUpdate(ctx, ciphertext, &amount, plain, (int)length) == 1;
    total = amount;
    ok = ok && EVP_EncryptFinal_ex(ctx, ciphertext + total, &amount) == 1;
    total += amount;
    ok = ok && (size_t)total == length &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, STATE_TAG_SIZE, tag) == 1;
    char path[PATH_MAX];
    if (ok) {
        ok = state_path(path, sizeof(path), TPM_PERMANENT_ALL_NAME, "") == 0 &&
            write_file(path, blob, blob_size) == 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_clear_free(plain, length);
    OPENSSL_clear_free(blob, blob_size);
    return ok ? 0 : -1;
}

static int load_bundle(void) {
    startup_failure = "state I/O failed";
    char path[PATH_MAX];
    if (state_path(path, sizeof(path), TPM_PERMANENT_ALL_NAME, "") != 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) {
        if (errno == ENOENT) {
            startup_failure = "state missing";
        }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 ||
        st.st_size < (off_t)(STATE_HEADER_SIZE + STATE_NONCE_SIZE + STATE_TAG_SIZE + 15) ||
        st.st_size > (off_t)(STATE_HEADER_SIZE + STATE_NONCE_SIZE + STATE_TAG_SIZE + BUNDLE_MAX)) {
        startup_failure = "state file validation failed";
        close(fd);
        return -1;
    }
    size_t blob_size = (size_t)st.st_size;
    size_t length = blob_size - STATE_HEADER_SIZE - STATE_NONCE_SIZE - STATE_TAG_SIZE;
    uint8_t *blob = malloc(blob_size);
    uint8_t *plain = malloc(length);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (blob == NULL || plain == NULL || ctx == NULL) {
        startup_failure = "state allocation failed";
        close(fd);
        free(blob);
        free(plain);
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    int amount = 0;
    int total = 0;
    uint8_t *nonce = blob + STATE_HEADER_SIZE;
    uint8_t *ciphertext = nonce + STATE_NONCE_SIZE;
    uint8_t *tag = ciphertext + length;
    int ok = read_all(fd, blob, blob_size) == 0;
    close(fd);
    if (ok) {
        startup_failure = "state format validation failed";
        ok = memcmp(blob, state_magic, sizeof(state_magic)) == 0;
    }
    if (ok) {
        startup_failure = "state epoch mismatch";
        ok = get64(blob + 8) == state_epoch;
    }
    if (ok) {
        startup_failure = "state crypto setup failed";
        ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, STATE_NONCE_SIZE, NULL) == 1 &&
            EVP_DecryptInit_ex(ctx, NULL, NULL, state_key, nonce) == 1 &&
            state_aad(ctx, 0, blob) == 0 &&
            EVP_DecryptUpdate(ctx, plain, &amount, ciphertext, (int)length) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, STATE_TAG_SIZE, tag) == 1;
    }
    total = amount;
    if (ok) {
        startup_failure = "state authentication failed";
        ok = EVP_DecryptFinal_ex(ctx, plain + total, &amount) == 1;
        if (ok) {
            startup_failure = "state format validation failed";
        }
    }
    total += amount;
    ok = ok && (size_t)total == length;
    size_t offset = 0;
    for (int i = 0; ok && i < 3; i++) {
        if (length - offset < 5) {
            ok = 0;
            break;
        }
        uint8_t present = plain[offset++];
        uint32_t n = be32(plain + offset);
        offset += 4;
        if (present > 1 || n > STATE_MAX || n > length - offset || (!present && n != 0)) {
            ok = 0;
            break;
        }
        slots[i].present = present;
        slots[i].length = n;
        if (n != 0) {
            slots[i].data = malloc(n);
            if (slots[i].data == NULL) {
                startup_failure = "state allocation failed";
                ok = 0;
                break;
            }
            memcpy(slots[i].data, plain + offset, n);
            offset += n;
        }
    }
    ok = ok && offset == length;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_clear_free(plain, length);
    OPENSSL_clear_free(blob, blob_size);
    if (!ok) {
        clear_slots();
    }
    return ok ? 0 : -1;
}

static TPM_RESULT load_state(unsigned char **data, uint32_t *length, uint32_t tpm_number,
                              const char *name) {
    (void)tpm_number;
    int i = slot_index(name);
    if (i < 0 || storage_failed) {
        return TPM_FAIL;
    }
    if (!slots[i].present) {
        return TPM_RETRY;
    }
    *data = malloc(slots[i].length == 0 ? 1 : slots[i].length);
    if (*data == NULL) {
        return TPM_FAIL;
    }
    if (slots[i].length != 0) {
        memcpy(*data, slots[i].data, slots[i].length);
    }
    *length = slots[i].length;
    return TPM_SUCCESS;
}

static TPM_RESULT persist_slots(void) {
    sigset_t previous;
    if (storage_failed || defer_stop_signals(&previous) != 0) {
        storage_failed = 1;
        return TPM_FAIL;
    }
    /* A handled shutdown must wait for the irreversible epoch and its bundle. */
    if (advance_epoch() != 0 || save_bundle() != 0) {
        storage_failed = 1;
    }
    if (sigprocmask(SIG_SETMASK, &previous, NULL) != 0) {
        storage_failed = 1;
    }
    return storage_failed ? TPM_FAIL : TPM_SUCCESS;
}

static TPM_RESULT store_state(const unsigned char *data, uint32_t length, uint32_t tpm_number,
                              const char *name) {
    (void)tpm_number;
    int i = slot_index(name);
    if (i < 0 || length > STATE_MAX || storage_failed) {
        return TPM_FAIL;
    }
    uint8_t *copy = malloc(length == 0 ? 1 : length);
    if (copy == NULL) {
        return TPM_FAIL;
    }
    if (length != 0) {
        memcpy(copy, data, length);
    }
    OPENSSL_clear_free(slots[i].data, slots[i].length);
    slots[i].data = copy;
    slots[i].length = length;
    slots[i].present = 1;
    return persist_slots();
}

static TPM_RESULT delete_state(uint32_t tpm_number, const char *name, TPM_BOOL must_exist) {
    (void)tpm_number;
    int i = slot_index(name);
    if (i < 0 || storage_failed || (must_exist && !slots[i].present)) {
        return TPM_FAIL;
    }
    if (!slots[i].present) {
        return TPM_SUCCESS;
    }
    OPENSSL_clear_free(slots[i].data, slots[i].length);
    memset(&slots[i], 0, sizeof(slots[i]));
    return persist_slots();
}

static TPM_RESULT nvram_init(void) {
    return storage_failed ? TPM_FAIL : TPM_SUCCESS;
}

static int read_file(const char *path, uint8_t *buffer, size_t capacity, size_t *length) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_size < 0 || (uintmax_t)st.st_size > capacity) {
        close(fd);
        return -1;
    }
    size_t size = (size_t)st.st_size;
    int result = read_all(fd, buffer, size);
    close(fd);
    if (result == 0) {
        *length = size;
    }
    return result;
}

static int write_file(const char *path, const uint8_t *buffer, size_t length) {
    char temporary[PATH_MAX];
    int n = snprintf(temporary, sizeof(temporary), "%s.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(temporary)) {
        return -1;
    }
    int fd = mkstemp(temporary);
    if (fd == -1) {
        return -1;
    }
    int snapshot_sync = 0;
#ifdef __QNXNTO__
    struct statvfs filesystem;
    if (fstatvfs(fd, &filesystem) != 0) {
        close(fd);
        unlink(temporary);
        return -1;
    }
    snapshot_sync = strcmp(filesystem.f_basetype, "qnx6") == 0;
#endif
    int result = fchmod(fd, 0600);
    if (result == 0) {
        result = write_all(fd, buffer, length);
    }
    if (result == 0 && !snapshot_sync) {
        do {
            result = fsync(fd);
        } while (result == -1 && errno == EINTR);
    }
    if (result == 0) {
        result = rename(temporary, path);
    }
    if (result == 0) {
        /* Commit the QNX6 data and rename in one filesystem snapshot. */
        do {
            result = fsync(fd);
        } while (result == -1 && errno == EINTR);
    }
    if (close(fd) == -1) {
        result = -1;
    }
    if (result == 0 && !snapshot_sync) {
        char directory[PATH_MAX];
        memcpy(directory, path, strlen(path) + 1);
        char *slash = strrchr(directory, '/');
        if (slash != NULL) {
            *slash = '\0';
        } else {
            memcpy(directory, ".", 2);
        }
        int dirfd = open(directory[0] == '\0' ? "/" : directory, O_RDONLY | O_DIRECTORY);
        if (dirfd == -1) {
            result = -1;
        } else {
            do {
                result = fsync(dirfd);
            } while (result == -1 && errno == EINTR);
            if (close(dirfd) == -1) {
                result = -1;
            }
        }
    }
    if (result != 0) {
        unlink(temporary);
    }
    return result;
}

static TSS2_RC encrypted_session(ESYS_CONTEXT *esys, ESYS_TR parent, TPMA_SESSION attributes,
                                 ESYS_TR *session) {
    TPMT_SYM_DEF symmetric = {.algorithm = TPM2_ALG_AES,
        .keyBits = {.aes = 128}, .mode = {.aes = TPM2_ALG_CFB}};
    TSS2_RC rc = Esys_StartAuthSession(esys, parent, ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, ESYS_TR_NONE, NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256, session);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_TRSess_SetAttributes(esys, *session, attributes | TPMA_SESSION_CONTINUESESSION,
                                       0xff);
    }
    return rc;
}

static TSS2_RC create_sealed_key(ESYS_CONTEXT *esys, ESYS_TR parent, const char *path) {
    TSS2_RC rc;
    ESYS_TR session = ESYS_TR_NONE;
    TPM2B_PRIVATE *private_key = NULL;
    TPM2B_PUBLIC *public_key = NULL;
    TPM2B_SENSITIVE_CREATE sensitive = {0};
    TPM2B_DATA outside_info = {0};
    TPML_PCR_SELECTION pcrs = {0};
    uint8_t blob[sizeof(TPM2B_PRIVATE) + sizeof(TPM2B_PUBLIC) + 16];
    size_t offset = 0;
    /* Generate locally: the only command carrying the key is encrypted Create. */
    if (RAND_bytes(sensitive.sensitive.data.buffer, HOST_KEY_SIZE) != 1) {
        rc = TSS2_TCTI_RC_GENERAL_FAILURE;
        goto done;
    }
    sensitive.sensitive.data.size = HOST_KEY_SIZE;
    TPM2B_PUBLIC key_template = {0};
    key_template.publicArea.type = TPM2_ALG_KEYEDHASH;
    key_template.publicArea.nameAlg = TPM2_ALG_SHA256;
    key_template.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA;
    key_template.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;
    fill_pcr_selection(&pcrs);
    if (host_pcr_count > 0) {
        rc = build_policy_digest(esys, &pcrs, &key_template.publicArea.authPolicy);
        if (rc != TSS2_RC_SUCCESS) {
            goto done;
        }
        /* Policy only: with userWithAuth set, an empty-password session would unseal
         * the key without satisfying the PCR policy. */
        key_template.publicArea.objectAttributes &= ~TPMA_OBJECT_USERWITHAUTH;
    }
    rc = encrypted_session(esys, parent, TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT, &session);
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_Create(esys, parent, session, ESYS_TR_NONE, ESYS_TR_NONE, &sensitive,
            &key_template, &outside_info, &pcrs, &private_key, &public_key, NULL, NULL, NULL);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PRIVATE_Marshal(private_key, blob, sizeof(blob), &offset);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PUBLIC_Marshal(public_key, blob, sizeof(blob), &offset);
    }
    if (rc == TSS2_RC_SUCCESS && write_file(path, blob, offset) != 0) {
        rc = TSS2_TCTI_RC_GENERAL_FAILURE;
    }
done:
    OPENSSL_cleanse(&sensitive, sizeof(sensitive));
    OPENSSL_cleanse(blob, sizeof(blob));
    Esys_Free(private_key);
    Esys_Free(public_key);
    if (session != ESYS_TR_NONE) {
        Esys_FlushContext(esys, session);
    }
    return rc;
}

static int unseal_state_key(int provision) {
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/host-key.bin", state_dir) >= (int)sizeof(path)) {
        return -1;
    }
    TSS2_RC rc;
    ESYS_TR parent = ESYS_TR_NONE;
    ESYS_TR object = ESYS_TR_NONE;
    ESYS_TR session = ESYS_TR_NONE;
    TPM2B_SENSITIVE_DATA *unsealed = NULL;
    TPM2B_SENSITIVE_CREATE empty = {0};
    TPM2B_DATA outside_info = {0};
    TPML_PCR_SELECTION pcrs = {0};
    TPM2B_PUBLIC parent_template = {0};
    uint8_t blob[sizeof(TPM2B_PRIVATE) + sizeof(TPM2B_PUBLIC) + 16];
    TPM2B_PRIVATE private_key = {0};
    TPM2B_PUBLIC public_key = {0};
    parent_template.publicArea.type = TPM2_ALG_RSA;
    parent_template.publicArea.nameAlg = TPM2_ALG_SHA256;
    parent_template.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_DECRYPT;
    parent_template.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_AES;
    parent_template.publicArea.parameters.rsaDetail.symmetric.keyBits.aes = 128;
    parent_template.publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    parent_template.publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
    parent_template.publicArea.parameters.rsaDetail.keyBits = 2048;
    rc = Esys_CreatePrimary(host_esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE,
        ESYS_TR_NONE, &empty, &parent_template, &outside_info, &pcrs, &parent, NULL, NULL, NULL, NULL);
    if (rc == TSS2_RC_SUCCESS && provision) {
        rc = create_sealed_key(host_esys, parent, path);
    }
    size_t size = 0;
    size_t offset = 0;
    if (rc == TSS2_RC_SUCCESS && read_file(path, blob, sizeof(blob), &size) != 0) {
        rc = TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PRIVATE_Unmarshal(blob, size, &offset, &private_key);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(blob, size, &offset, &public_key);
    }
    if (rc == TSS2_RC_SUCCESS && offset != size) {
        rc = TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_Load(host_esys, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                       &private_key, &public_key, &object);
    }
    if (rc == TSS2_RC_SUCCESS && host_pcr_count > 0) {
        TPML_PCR_SELECTION policy_pcrs = {0};
        fill_pcr_selection(&policy_pcrs);
        rc = start_policy_session(host_esys, parent, &policy_pcrs, &session);
    } else if (rc == TSS2_RC_SUCCESS) {
        rc = encrypted_session(host_esys, parent, TPMA_SESSION_ENCRYPT, &session);
    }
    if (rc == TSS2_RC_SUCCESS) {
        rc = Esys_Unseal(host_esys, object, session, ESYS_TR_NONE, ESYS_TR_NONE, &unsealed);
    }
    if (rc == TSS2_RC_SUCCESS && unsealed != NULL && unsealed->size == HOST_KEY_SIZE) {
        memcpy(state_key, unsealed->buffer, HOST_KEY_SIZE);
    } else if (rc == TSS2_RC_SUCCESS) {
        rc = TSS2_TCTI_RC_GENERAL_FAILURE;
    }
    if (unsealed != NULL) {
        OPENSSL_cleanse(unsealed->buffer, sizeof(unsealed->buffer));
    }
    Esys_Free(unsealed);
    if (session != ESYS_TR_NONE) {
        Esys_FlushContext(host_esys, session);
    }
    if (object != ESYS_TR_NONE) {
        Esys_FlushContext(host_esys, object);
    }
    if (parent != ESYS_TR_NONE) {
        Esys_FlushContext(host_esys, parent);
    }
    OPENSSL_cleanse(blob, sizeof(blob));
    OPENSSL_cleanse(&private_key, sizeof(private_key));
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "vtpmd: host key unseal failed rc=0x%x\n", (unsigned)rc);
    }
    return rc == TSS2_RC_SUCCESS ? 0 : -1;
}

static int read_epoch(void) {
    TPM2B_MAX_NV_BUFFER *data = NULL;
    TSS2_RC rc = Esys_NV_Read(host_esys, ESYS_TR_RH_OWNER, epoch_handle, ESYS_TR_PASSWORD,
        ESYS_TR_NONE, ESYS_TR_NONE, 8, 0, &data);
    int ok = rc == TSS2_RC_SUCCESS && data != NULL && data->size == 8;
    if (ok) {
        state_epoch = get64(data->buffer);
    }
    Esys_Free(data);
    return ok ? 0 : -1;
}

static int advance_epoch(void) {
    uint64_t previous = state_epoch;
    if (previous == UINT64_MAX || read_epoch() != 0 || state_epoch != previous) {
        return -1;
    }
    TSS2_RC rc = Esys_NV_Increment(host_esys, ESYS_TR_RH_OWNER, epoch_handle, ESYS_TR_PASSWORD,
                                  ESYS_TR_NONE, ESYS_TR_NONE);
    if (rc != TSS2_RC_SUCCESS || read_epoch() != 0 || state_epoch != previous + 1) {
        return -1;
    }
    return 0;
}

static int open_host(const char *endpoint, uint32_t nv_index, int provision) {
    startup_failure = "host TPM connection failed";
    if (host_tcti_init(&host_transport, endpoint) != TSS2_RC_SUCCESS) {
        return -1;
    }
    TSS2_RC rc = Esys_Initialize(&host_esys, (TSS2_TCTI_CONTEXT *)&host_transport.common, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        return -1;
    }
    startup_failure = "host TPM epoch validation failed";
    if (provision) {
        char key_path[PATH_MAX];
        char bundle_path[PATH_MAX];
        if (snprintf(key_path, sizeof(key_path), "%s/host-key.bin", state_dir) >= (int)sizeof(key_path) ||
            state_path(bundle_path, sizeof(bundle_path), TPM_PERMANENT_ALL_NAME, "") != 0 ||
            access(key_path, F_OK) == 0 || access(bundle_path, F_OK) == 0) {
            return -1;
        }
        TPM2B_AUTH auth = {0};
        TPM2B_NV_PUBLIC public = {0};
        public.nvPublic.nvIndex = nv_index;
        public.nvPublic.nameAlg = TPM2_ALG_SHA256;
        public.nvPublic.attributes = TPMA_NV_OWNERREAD | TPMA_NV_OWNERWRITE |
            ((TPMA_NV)TPM2_NT_COUNTER << TPMA_NV_TPM2_NT_SHIFT) | TPMA_NV_NO_DA;
        public.nvPublic.dataSize = 8;
        sigset_t previous;
        if (defer_stop_signals(&previous) != 0) {
            return -1;
        }
        rc = Esys_NV_DefineSpace(host_esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                                 ESYS_TR_NONE, &auth, &public, &epoch_handle);
        if (rc == TSS2_RC_SUCCESS) {
            rc = Esys_NV_Increment(host_esys, ESYS_TR_RH_OWNER, epoch_handle, ESYS_TR_PASSWORD,
                                   ESYS_TR_NONE, ESYS_TR_NONE);
        }
        int failed = rc != TSS2_RC_SUCCESS || read_epoch() != 0 || unseal_state_key(1) != 0 ||
            save_bundle() != 0;
        if (sigprocmask(SIG_SETMASK, &previous, NULL) != 0) {
            failed = 1;
        }
        if (failed) {
            return -1;
        }
    } else {
        rc = Esys_TR_FromTPMPublic(host_esys, nv_index, ESYS_TR_NONE, ESYS_TR_NONE,
                                   ESYS_TR_NONE, &epoch_handle);
        TPM2B_NV_PUBLIC *public = NULL;
        if (rc == TSS2_RC_SUCCESS) {
            rc = Esys_NV_ReadPublic(host_esys, epoch_handle, ESYS_TR_NONE, ESYS_TR_NONE,
                                    ESYS_TR_NONE, &public, NULL);
        }
        TPMA_NV expected = TPMA_NV_OWNERREAD | TPMA_NV_OWNERWRITE |
            ((TPMA_NV)TPM2_NT_COUNTER << TPMA_NV_TPM2_NT_SHIFT) | TPMA_NV_NO_DA | TPMA_NV_WRITTEN;
        int valid = rc == TSS2_RC_SUCCESS && public != NULL && public->nvPublic.nvIndex == nv_index &&
            public->nvPublic.dataSize == 8 && public->nvPublic.nameAlg == TPM2_ALG_SHA256 &&
            public->nvPublic.attributes == expected && public->nvPublic.authPolicy.size == 0;
        Esys_Free(public);
        if (!valid || read_epoch() != 0) {
            return -1;
        }
        startup_failure = "host key validation failed";
        if (unseal_state_key(0) != 0 || load_bundle() != 0) {
            return -1;
        }
    }
    return 0;
}

static void close_host(void) {
    if (host_esys != NULL) {
        if (epoch_handle != ESYS_TR_NONE) {
            Esys_TR_Close(host_esys, &epoch_handle);
        }
        Esys_Finalize(&host_esys);
    }
    if (host_transport.common.magic != 0) {
        host_transport.common.finalize((TSS2_TCTI_CONTEXT *)&host_transport.common);
    }
    clear_slots();
    OPENSSL_cleanse(state_key, sizeof(state_key));
}

static int valid_guest_id(const char *id) {
    size_t n = strlen(id);
    if (n == 0 || n >= sizeof(guest_id)) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (!((id[i] >= 'a' && id[i] <= 'z') || (id[i] >= '0' && id[i] <= '9') ||
              id[i] == '-')) {
            return 0;
        }
    }
    return 1;
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_client(int fd, short events, int64_t deadline) {
    struct pollfd pfd = {.fd = fd, .events = events};
    while (!stopping) {
        int64_t now = monotonic_ms();
        if (now < 0 || now >= deadline) {
            return -1;
        }
        /* Also bound the signal-before-poll race. */
        int timeout = deadline - now > 100 ? 100 : (int)(deadline - now);
        int n = poll(&pfd, 1, timeout);
        if (n > 0) {
            return pfd.revents & (POLLERR | POLLNVAL) ? -1 : 0;
        }
        if (n < 0 && errno != EINTR) {
            return -1;
        }
    }
    return -1;
}

static int client_transfer(int fd, uint8_t *data, size_t size, int sending, int64_t deadline,
                            int clean_eof) {
    size_t done = 0;
    while (done < size) {
        if (wait_client(fd, sending ? POLLOUT : POLLIN, deadline) != 0) {
            return -1;
        }
        ssize_t n = sending ? send(fd, data + done, size - done, MSG_NOSIGNAL)
                            : recv(fd, data + done, size - done, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            return !sending && clean_eof && done == 0 ? 1 : -1;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        } else if (stopping) {
            return -1;
        }
    }
    return 0;
}

static int run_client(int fd, unsigned char **response, uint32_t *response_size,
                      uint32_t *response_capacity) {
    for (;;) {
        uint8_t header[TPM_HEADER_SIZE];
        int64_t now = monotonic_ms();
        if (now < 0 || stopping || storage_failed) {
            return -1;
        }
        int64_t deadline = now + CLIENT_TIMEOUT_MS;
        int header_result = client_transfer(fd, header, sizeof(header), 0, deadline, 1);
        if (header_result == 1) {
            return 0;
        }
        if (header_result != 0) {
            if (stopping) {
                return 0;
            }
            return -1;
        }
        uint32_t command_size = be32(header + 2);
        if (command_size < TPM_HEADER_SIZE || command_size > TPM_COMMAND_MAX ||
            header[0] != 0x80 || (header[1] != 1 && header[1] != 2)) {
            return -1;
        }
        uint8_t command[TPM_COMMAND_MAX];
        memcpy(command, header, TPM_HEADER_SIZE);
        if (client_transfer(fd, command + TPM_HEADER_SIZE, command_size - TPM_HEADER_SIZE,
                            0, deadline, 0) != 0) {
            OPENSSL_cleanse(command, sizeof(command));
            return -1;
        }
        TPM_RESULT result = TPMLIB_Process(response, response_size, response_capacity,
                                           command, command_size);
        int failed = storage_failed || result != TPM_SUCCESS || *response == NULL || *response_size < TPM_HEADER_SIZE ||
            *response_size > TPM_COMMAND_MAX;
        now = monotonic_ms();
        deadline = now + CLIENT_TIMEOUT_MS;
        failed = failed || now < 0;
        if (!failed && client_transfer(fd, *response, *response_size, 1, deadline, 0) != 0) {
            failed = 1;
        }
        OPENSSL_cleanse(command, sizeof(command));
        if (*response != NULL) {
            OPENSSL_cleanse(*response, *response_capacity);
        }
        if (failed) {
            fprintf(stderr, "vtpmd: TPM command failed: 0x%x\n", result);
            return -1;
        }
        *response_size = 0;
    }
}

static int serve(const char *socket_path) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(socket_path) >= sizeof(address.sun_path)) {
        return -1;
    }
    memcpy(address.sun_path, socket_path, strlen(socket_path) + 1);
#ifdef __QNXNTO__
    address.sun_len = sizeof(address);
#endif
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener == -1) {
        return -1;
    }
    int result = -1;
    /* The state-directory lock excludes another owner of this socket. */
    struct stat st;
    if (lstat(socket_path, &st) == 0 && (!S_ISSOCK(st.st_mode) || unlink(socket_path) != 0)) {
        close(listener);
        return -1;
    }
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(listener);
        return -1;
    }
    if (chmod(socket_path, 0600) != 0 || listen(listener, 4) != 0 ||
        fcntl(listener, F_SETFL, O_NONBLOCK) != 0) {
        close(listener);
        unlink(socket_path);
        return -1;
    }
    unsigned char *response = NULL;
    uint32_t response_size = 0;
    uint32_t response_capacity = 0;
    printf("vtpmd: guest=%s host-tpm-sealed state, listening on %s\n", guest_id, socket_path);
    fflush(stdout);
    while (!stopping && !storage_failed) {
        struct pollfd pfd = {.fd = listener, .events = POLLIN};
        int n = poll(&pfd, 1, 100);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            goto done;
        }
        if (n == 0) {
            continue;
        }
        int fd = accept(listener, NULL, NULL);
        if (fd == -1) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            goto done;
        }
        if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
            close(fd);
            goto done;
        }
        if (run_client(fd, &response, &response_size, &response_capacity) != 0 && !stopping) {
            fprintf(stderr, "vtpmd: backend connection ended after a TPM protocol error\n");
        }
        close(fd);
    }
    result = storage_failed ? -1 : 0;
done:
    OPENSSL_clear_free(response, response_capacity);
    close(listener);
    unlink(socket_path);
    return result;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--bind-quote") == 0) {
        if (argc != 6) {
            fputs("usage: vtpmd --bind-quote <nonce-hex> <guest-id> <ak-name-hex> <quote-file>\n",
                  stderr);
            return 2;
        }
        return bind_quote(argv[2], argv[3], argv[4], argv[5]) == 0 ? 0 : 1;
    }
    const char *host_tpm = NULL;
    const char *socket_path = NULL;
    const char *directory = NULL;
    const char *pid_file = NULL;
    uint32_t nv_index = 0;
    int provision = 0;
    const char *usage = "usage: vtpmd --host-tpm device:/dev/tpm0|tcp:IPv4:port --state-dir path "
        "--guest-id id --socket path --nv-index index --pid-file path "
        "[--provision yes] [--host-pcr-policy 8,9,10]\n";
    if ((argc - 1) % 2 != 0) {
        fputs(usage, stderr);
        return 2;
    }
    for (int i = 1; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--host-tpm") == 0) {
            host_tpm = argv[i + 1];
        } else if (strcmp(argv[i], "--state-dir") == 0) {
            directory = argv[i + 1];
        } else if (strcmp(argv[i], "--guest-id") == 0) {
            if (!valid_guest_id(argv[i + 1])) {
                fprintf(stderr, "vtpmd: invalid guest ID\n");
                return 2;
            }
            memcpy(guest_id, argv[i + 1], strlen(argv[i + 1]) + 1);
        } else if (strcmp(argv[i], "--socket") == 0) {
            socket_path = argv[i + 1];
        } else if (strcmp(argv[i], "--nv-index") == 0) {
            char *end = NULL;
            errno = 0;
            unsigned long value = strtoul(argv[i + 1], &end, 0);
            if (errno != 0 || end == argv[i + 1] || *end != '\0' ||
                value < 0x01000000UL || value > 0x01ffffffUL) {
                fputs(usage, stderr);
                return 2;
            }
            nv_index = (uint32_t)value;
        } else if (strcmp(argv[i], "--provision") == 0 && strcmp(argv[i + 1], "yes") == 0) {
            provision = 1;
        } else if (strcmp(argv[i], "--host-pcr-policy") == 0) {
            if (parse_pcr_list(argv[i + 1]) != 0) {
                fprintf(stderr, "vtpmd: invalid host PCR policy %s\n", argv[i + 1]);
                return 2;
            }
        } else if (strcmp(argv[i], "--pid-file") == 0) {
            pid_file = argv[i + 1];
        } else {
            fprintf(stderr, "vtpmd: unknown option %s\n", argv[i]);
            return 2;
        }
    }
    if (host_tpm == NULL || socket_path == NULL || directory == NULL || pid_file == NULL ||
        nv_index == 0 || guest_id[0] == '\0' || strlen(pid_file) >= PATH_MAX ||
        strlen(directory) >= sizeof(state_dir)) {
        fputs(usage, stderr);
        return 2;
    }
    memcpy(state_dir, directory, strlen(directory) + 1);
    size_t dir_length = strlen(state_dir);
    if (socket_path[0] != '/' || strncmp(socket_path, state_dir, dir_length) != 0 ||
        socket_path[dir_length] != '/' || strchr(socket_path + dir_length + 1, '/') != NULL ||
        socket_path[dir_length + 1] == '\0') {
        fprintf(stderr, "vtpmd: socket must be directly inside the state directory\n");
        return 2;
    }
    if (mkdir(state_dir, 0700) != 0 && errno != EEXIST) {
        perror("vtpmd: mkdir state directory");
        return 1;
    }
    struct stat directory_info;
    if (lstat(state_dir, &directory_info) != 0 || !S_ISDIR(directory_info.st_mode) ||
        directory_info.st_uid != geteuid() || (directory_info.st_mode & 0777) != 0700) {
        fprintf(stderr, "vtpmd: state directory must be owned by this user with mode 0700\n");
        return 1;
    }
    char pid_parent[PATH_MAX];
    memcpy(pid_parent, pid_file, strlen(pid_file) + 1);
    char *pid_name = strrchr(pid_parent, '/');
    const char *pid_basename = pid_name == NULL ? pid_file : pid_name + 1;
    if (pid_name != NULL) {
        *pid_name = '\0';
    } else {
        memcpy(pid_parent, ".", 2);
    }
    struct stat pid_directory;
    if (pid_basename[0] == '\0' ||
        stat(pid_parent[0] == '\0' ? "/" : pid_parent, &pid_directory) != 0 ||
        (pid_directory.st_dev == directory_info.st_dev && pid_directory.st_ino == directory_info.st_ino &&
         (strcmp(pid_basename, "writer.lock") == 0 || strcmp(pid_basename, "host-key.bin") == 0 ||
          strcmp(pid_basename, "permanent.bin") == 0 ||
          strcmp(pid_basename, socket_path + dir_length + 1) == 0))) {
        fprintf(stderr, "vtpmd: PID file must not replace state, lock or socket files\n");
        return 2;
    }
    char lock_path[PATH_MAX];
    int n = snprintf(lock_path, sizeof(lock_path), "%s/writer.lock", state_dir);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) {
        return 1;
    }
    int lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (lock_fd == -1 || fcntl(lock_fd, F_SETLK, &lock) != 0) {
        fprintf(stderr, "vtpmd: state directory already has a writer or cannot be locked\n");
        if (lock_fd != -1) {
            close(lock_fd);
        }
        return 1;
    }
    struct sigaction action = {0};
    action.sa_handler = stop_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) == -1 || sigaction(SIGTERM, &action, NULL) == -1) {
        close(lock_fd);
        return 1;
    }
    int result = 1;
    int initialized = 0;
    int have_pid = 0;
    if (open_host(host_tpm, nv_index, provision) != 0) {
        fprintf(stderr, "vtpmd: %s\n", startup_failure);
        goto done;
    }
    if (TPMLIB_ChooseTPMVersion(TPMLIB_TPM_VERSION_2) != TPM_SUCCESS) {
        fprintf(stderr, "vtpmd: could not select TPM 2.0\n");
        goto done;
    }
    struct libtpms_callbacks callbacks = {
        .sizeOfStruct = sizeof(callbacks),
        .tpm_nvram_init = nvram_init,
        .tpm_nvram_loaddata = load_state,
        .tpm_nvram_storedata = store_state,
        .tpm_nvram_deletename = delete_state,
    };
    if (TPMLIB_RegisterCallbacks(&callbacks) != TPM_SUCCESS || TPMLIB_MainInit() != TPM_SUCCESS) {
        fprintf(stderr, "vtpmd: TPM 2.0 initialization or sealed-state validation failed\n");
        goto done;
    }
    initialized = 1;
    char pid_text[32];
    int pid_length = snprintf(pid_text, sizeof(pid_text), "%ld\n", (long)getpid());
    if (pid_length <= 0 || (size_t)pid_length >= sizeof(pid_text) ||
        write_file(pid_file, (const uint8_t *)pid_text, (size_t)pid_length) != 0) {
        fprintf(stderr, "vtpmd: could not write PID file\n");
        goto done;
    }
    have_pid = 1;
    result = serve(socket_path) == 0 ? 0 : 1;
done:
    if (initialized) {
        TPMLIB_Terminate();
    }
    if (storage_failed) {
        result = 1;
    }
    if (have_pid) {
        unlink(pid_file);
    }
    close_host();
    close(lock_fd);
    return result;
}

#define main vtpmd_main
#define CLIENT_TIMEOUT_MS 100
#include "vtpmd.c"
#undef main

#include <assert.h>
#include <sys/wait.h>

static int fail_random;
static uint64_t fake_epoch;
static uint64_t fake_increment;
static int increment_calls;
static int trace_sync;
static int renamed_file;
static int post_rename_syncs;
static int directory_syncs;
static int interrupt_writes;
static int interrupt_reads;
static int interrupt_sync;
static int signal_after_increment;
static int deferred_signal;
static int fail_readback;
static int ambiguous_increment;
static int native_epoch;
static int define_calls;
static int undefine_calls;
static int signal_after_define;
static int ambiguous_define;
static int fail_decrypt_setup;
static int fail_allocation;
void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size) {
    if (fail_allocation > 0 && --fail_allocation == 0) {
        return NULL;
    }
    return __real_malloc(size);
}

int __real_EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl,
                            const unsigned char *key, const unsigned char *iv);
int __wrap_EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl,
                            const unsigned char *key, const unsigned char *iv) {
    return fail_decrypt_setup ? 0 : __real_EVP_DecryptInit_ex(ctx, cipher, impl, key, iv);
}

TSS2_RC __real_Esys_NV_DefineSpace(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR s1,
    ESYS_TR s2, ESYS_TR s3, const TPM2B_AUTH *password, const TPM2B_NV_PUBLIC *public,
    ESYS_TR *handle);
TSS2_RC __wrap_Esys_NV_DefineSpace(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR s1,
    ESYS_TR s2, ESYS_TR s3, const TPM2B_AUTH *password, const TPM2B_NV_PUBLIC *public,
    ESYS_TR *handle) {
    define_calls++;
    TSS2_RC rc = __real_Esys_NV_DefineSpace(esys, auth, s1, s2, s3, password, public, handle);
    if (rc == TSS2_RC_SUCCESS && signal_after_define != 0) {
        deferred_signal = signal_after_define;
        signal_after_define = 0;
        assert(raise(deferred_signal) == 0);
        assert(stopping == 0);
        if (ambiguous_define) {
            return TSS2_TCTI_RC_IO_ERROR;
        }
    }
    return rc;
}

TSS2_RC __real_Esys_NV_UndefineSpace(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR handle,
    ESYS_TR s1, ESYS_TR s2, ESYS_TR s3);
TSS2_RC __wrap_Esys_NV_UndefineSpace(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR handle,
    ESYS_TR s1, ESYS_TR s2, ESYS_TR s3) {
    undefine_calls++;
    return __real_Esys_NV_UndefineSpace(esys, auth, handle, s1, s2, s3);
}
ssize_t __real_write(int fd, const void *buffer, size_t size);
ssize_t __real_read(int fd, void *buffer, size_t size);
int __real_rename(const char *old_path, const char *new_path);
int __real_fsync(int fd);

ssize_t __wrap_write(int fd, const void *buffer, size_t size) {
    if (interrupt_writes > 0) {
        if (--interrupt_writes > 0) {
            return __real_write(fd, buffer, 1);
        }
        stop_signal(SIGTERM);
        errno = EINTR;
        return -1;
    }
    return __real_write(fd, buffer, size);
}

ssize_t __wrap_read(int fd, void *buffer, size_t size) {
    if (interrupt_reads > 0) {
        if (--interrupt_reads > 0) {
            return __real_read(fd, buffer, 1);
        }
        stop_signal(SIGTERM);
        errno = EINTR;
        return -1;
    }
    return __real_read(fd, buffer, size);
}

int __wrap_rename(const char *old_path, const char *new_path) {
    int result = __real_rename(old_path, new_path);
    if (trace_sync && result == 0) {
        renamed_file = 1;
    }
    return result;
}

int __wrap_fsync(int fd) {
    if (deferred_signal != 0) {
        sigset_t mask, pending;
        assert(sigprocmask(SIG_BLOCK, NULL, &mask) == 0);
        assert(sigpending(&pending) == 0);
        assert(sigismember(&mask, SIGTERM) == 1 && sigismember(&mask, SIGINT) == 1);
        assert(sigismember(&pending, deferred_signal) == 1 && stopping == 0);
    }
    if (trace_sync) {
        struct stat st;
        assert(fstat(fd, &st) == 0);
        int stage = S_ISDIR(st.st_mode) ? 3 : renamed_file ? 2 : 1;
        if (interrupt_sync == stage) {
            interrupt_sync = 0;
            stop_signal(SIGTERM);
            errno = EINTR;
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            directory_syncs++;
            if (trace_sync == 3) {
                errno = EINVAL;
                return -1;
            }
        } else if (renamed_file) {
            post_rename_syncs++;
            if (trace_sync == 2) {
                errno = EIO;
                return -1;
            }
        }
    }
    return __real_fsync(fd);
}

static void test_post_rename_sync(void) {
    char directory[] = "/tmp/signet-sync-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof(path), "%s/state.bin", directory) > 0);
    trace_sync = 1;
    renamed_file = post_rename_syncs = directory_syncs = 0;
    assert(write_file(path, (const uint8_t *)"state", 5) == 0);
    assert(post_rename_syncs == 1 && directory_syncs == 1);
    trace_sync = 2;
    renamed_file = post_rename_syncs = directory_syncs = 0;
    assert(write_file(path, (const uint8_t *)"newer-state", 11) == -1);
    assert(post_rename_syncs == 1 && directory_syncs == 0);
    trace_sync = 3;
    renamed_file = post_rename_syncs = directory_syncs = 0;
    assert(write_file(path, (const uint8_t *)"latest-state", 12) == -1);
    assert(post_rename_syncs == 1 && directory_syncs == 1);
    trace_sync = 0;
    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
}

static void test_sync_eintr(void) {
    char directory[] = "/tmp/signet-sync-eintr-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof(path), "%s/state.bin", directory) > 0);
    trace_sync = 1;
    for (int stage = 1; stage <= 3; stage++) {
        renamed_file = post_rename_syncs = directory_syncs = 0;
        interrupt_sync = stage;
        assert(write_file(path, (const uint8_t *)"state", 5) == 0);
        assert(interrupt_sync == 0 && stopping == 1);
        assert(post_rename_syncs == 1 && directory_syncs == 1);
        stopping = 0;
    }
    trace_sync = 0;
    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
}
int __real_RAND_bytes(unsigned char *buffer, int count);
int __wrap_RAND_bytes(unsigned char *buffer, int count) {
    return fail_random ? 0 : __real_RAND_bytes(buffer, count);
}

TSS2_RC __real_Esys_NV_Read(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR index,
                            ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, UINT16 size, UINT16 offset,
                            TPM2B_MAX_NV_BUFFER **data);
TSS2_RC __wrap_Esys_NV_Read(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR index,
                            ESYS_TR s1, ESYS_TR s2, ESYS_TR s3, UINT16 size, UINT16 offset,
                            TPM2B_MAX_NV_BUFFER **data) {
    if (native_epoch) {
        return __real_Esys_NV_Read(esys, auth, index, s1, s2, s3, size, offset, data);
    }
    assert(size == 8 && offset == 0);
    if (increment_calls > 0 && signal_after_increment != 0) {
        deferred_signal = signal_after_increment;
        signal_after_increment = 0;
        assert(raise(deferred_signal) == 0);
        if (stopping) {
            return TSS2_TCTI_RC_IO_ERROR;
        }
    }
    if (increment_calls > 0 && fail_readback) {
        return TSS2_TCTI_RC_IO_ERROR;
    }
    *data = calloc(1, sizeof(**data));
    assert(*data != NULL);
    (*data)->size = 8;
    put64((*data)->buffer, fake_epoch);
    return TSS2_RC_SUCCESS;
}

TSS2_RC __real_Esys_NV_Increment(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR index,
                                 ESYS_TR s1, ESYS_TR s2, ESYS_TR s3);
TSS2_RC __wrap_Esys_NV_Increment(ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR index,
                                 ESYS_TR s1, ESYS_TR s2, ESYS_TR s3) {
    if (native_epoch) {
        increment_calls++;
        return __real_Esys_NV_Increment(esys, auth, index, s1, s2, s3);
    }
    fake_epoch += fake_increment;
    increment_calls++;
    return ambiguous_increment ? TSS2_TCTI_RC_IO_ERROR : TSS2_RC_SUCCESS;
}

static void test_epoch_order(void) {
    state_epoch = 10;
    fake_epoch = 11;
    fake_increment = 1;
    increment_calls = 0;
    assert(advance_epoch() == -1 && increment_calls == 0);
    state_epoch = fake_epoch = 10;
    assert(advance_epoch() == 0 && state_epoch == 11 && increment_calls == 1);
    state_epoch = fake_epoch = 10;
    fake_increment = 2;
    assert(advance_epoch() == -1 && increment_calls == 2);
    state_epoch = fake_epoch = UINT64_MAX;
    assert(advance_epoch() == -1 && increment_calls == 2);
    storage_failed = 1;
    assert(persist_slots() == TPM_FAIL && increment_calls == 2);
    storage_failed = 0;
}

static void test_bundle(void) {
    char directory[] = "/tmp/signet-state-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    memcpy(state_dir, directory, strlen(directory) + 1);
    memcpy(guest_id, "guest-a", 8);
    assert(RAND_bytes(state_key, sizeof(state_key)) == 1);
    state_epoch = 17;
    slots[0].data = (uint8_t *)strdup("permanent-state");
    slots[0].length = 15;
    slots[0].present = 1;
    slots[2].present = 1;
    assert(save_bundle() == 0);
    clear_slots();
    assert(load_bundle() == 0);
    assert(slots[0].present && slots[0].length == 15);
    assert(memcmp(slots[0].data, "permanent-state", 15) == 0);
    assert(!slots[1].present && slots[2].present && slots[2].length == 0);
    clear_slots();
    char path[PATH_MAX];
    assert(state_path(path, sizeof(path), TPM_PERMANENT_ALL_NAME, "") == 0);
    uint8_t original[256];
    size_t size = 0;
    assert(read_file(path, original, sizeof(original), &size) == 0);
    const size_t offsets[] = {0, 8, STATE_HEADER_SIZE, STATE_HEADER_SIZE + STATE_NONCE_SIZE,
                              size - 1};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        uint8_t modified[256];
        memcpy(modified, original, size);
        modified[offsets[i]] ^= 1;
        assert(write_file(path, modified, size) == 0);
        assert(load_bundle() == -1);
        assert(!slots[0].present && slots[0].data == NULL);
    }
    assert(write_file(path, original, size) == 0);
    fail_decrypt_setup = 1;
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state crypto setup failed") == 0);
    fail_decrypt_setup = 0;
    fail_allocation = 3;
    assert(load_bundle() == -1);
    assert(fail_allocation == 0);
    assert(strcmp(startup_failure, "state allocation failed") == 0);
    assert(!slots[0].present && slots[0].data == NULL);
    uint8_t malformed[256];
    memcpy(malformed, original, size);
    malformed[0] ^= 1;
    assert(write_file(path, malformed, size) == 0);
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state format validation failed") == 0);
    slots[0].present = 2;
    assert(save_bundle() == 0);
    clear_slots();
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state format validation failed") == 0);
    assert(write_file(path, original, size) == 0);
    memcpy(guest_id, "guest-b", 8);
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state authentication failed") == 0);
    memcpy(guest_id, "guest-a", 8);
    state_epoch++;
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state epoch mismatch") == 0);
    state_epoch--;
    assert(write_file(path, original, size - 1) == 0);
    assert(load_bundle() == -1);
    assert(unlink(path) == 0);
    assert(load_bundle() == -1);
    assert(strcmp(startup_failure, "state missing") == 0);
    assert(rmdir(directory) == 0);
}

static void test_disk_eintr(void) {
    char directory[] = "/tmp/signet-eintr-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    memcpy(state_dir, directory, strlen(directory) + 1);
    memcpy(guest_id, "guest-a", 8);
    assert(RAND_bytes(state_key, sizeof(state_key)) == 1);
    state_epoch = fake_epoch = 10;
    fake_increment = 1;
    assert(store_state((const uint8_t *)"old-state", 9, 0, TPM_PERMANENT_ALL_NAME) == TPM_SUCCESS);
    interrupt_writes = 2;
    assert(store_state((const uint8_t *)"new-state", 9, 0, TPM_PERMANENT_ALL_NAME) == TPM_SUCCESS);
    assert(interrupt_writes == 0 && stopping == 1 && storage_failed == 0);
    assert(state_epoch == 12 && fake_epoch == state_epoch);
    clear_slots();
    interrupt_reads = 2;
    assert(load_bundle() == 0);
    assert(interrupt_reads == 0 && stopping == 1);
    assert(slots[0].present && slots[0].length == 9);
    assert(memcmp(slots[0].data, "new-state", 9) == 0);
    clear_slots();
    stopping = 0;
    char path[PATH_MAX];
    assert(state_path(path, sizeof(path), TPM_PERMANENT_ALL_NAME, "") == 0);
    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
}

static void test_framing(void) {
    const uint8_t headers[][10] = {
        {0x80, 1, 0, 0, 0, 9},
        {0x80, 1, 0, 0, 0x10, 1},
        {0x80, 3, 0, 0, 0, 10},
        {0x00, 1, 0, 0, 0, 10},
    };
    for (size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); i++) {
        int pair[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        assert(write_all(pair[0], headers[i], 10) == 0);
        unsigned char *response = NULL;
        uint32_t size = 0, capacity = 0;
        assert(run_client(pair[1], &response, &size, &capacity) == -1);
        assert(response == NULL);
        close(pair[0]);
        close(pair[1]);
    }
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    assert(write_all(pair[0], headers[0], 1) == 0);
    unsigned char *response = NULL;
    uint32_t size = 0, capacity = 0;
    int64_t start = monotonic_ms();
    assert(run_client(pair[1], &response, &size, &capacity) == -1);
    assert(monotonic_ms() - start < 1000);
    close(pair[0]);
    close(pair[1]);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    assert(write_all(pair[0], headers[0], 3) == 0);
    close(pair[0]);
    assert(run_client(pair[1], &response, &size, &capacity) == -1);
    close(pair[1]);
}

static void test_signal(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    stop_signal(SIGTERM);
    assert(stopping == 1 && fcntl(pair[0], F_GETFD) != -1 && fcntl(pair[1], F_GETFD) != -1);
    unsigned char *response = NULL;
    uint32_t size = 0, capacity = 0;
    assert(run_client(pair[1], &response, &size, &capacity) == -1);
    stopping = 0;
    close(pair[0]);
    close(pair[1]);
}

static void test_commit_signal(void) {
    struct sigaction action = {.sa_handler = stop_signal}, old_int, old_term;
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGINT, &action, &old_int) == 0);
    assert(sigaction(SIGTERM, &action, &old_term) == 0);
    sigset_t original;
    assert(sigprocmask(SIG_BLOCK, NULL, &original) == 0);
    const int signals[] = {SIGINT, SIGTERM};
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        char directory[] = "/tmp/signet-commit-signal-XXXXXX";
        assert(mkdtemp(directory) != NULL);
        memcpy(state_dir, directory, strlen(directory) + 1);
        state_epoch = fake_epoch = 10;
        increment_calls = 0;
        fake_increment = 1;
        sigset_t before = original, after;
        assert(sigaddset(&before, SIGUSR1) == 0);
        assert(sigaddset(&before, signals[1 - i]) == 0);
        assert(sigdelset(&before, signals[i]) == 0);
        assert(sigprocmask(SIG_SETMASK, &before, NULL) == 0);
        signal_after_increment = signals[i];
        assert(store_state((const uint8_t *)"current", 7, 0, TPM_PERMANENT_ALL_NAME) == TPM_SUCCESS);
        assert(increment_calls == 1 && state_epoch == 11 && stopping == 1);
        assert(sigprocmask(SIG_BLOCK, NULL, &after) == 0);
        for (int number = 1; number < NSIG; number++) {
            assert(sigismember(&before, number) == sigismember(&after, number));
        }
        deferred_signal = 0;
        clear_slots();
        assert(load_bundle() == 0);
        assert(slots[0].length == 7 && memcmp(slots[0].data, "current", 7) == 0);
        clear_slots();
        char path[PATH_MAX];
        assert(state_path(path, sizeof(path), TPM_PERMANENT_ALL_NAME, "") == 0);
        assert(unlink(path) == 0 && rmdir(directory) == 0);
        stopping = 0;
    }
    assert(sigprocmask(SIG_SETMASK, &original, NULL) == 0);
    assert(sigaction(SIGINT, &old_int, NULL) == 0);
    assert(sigaction(SIGTERM, &old_term, NULL) == 0);
}

static void test_commit_failure(void) {
    sigset_t before, after;
    assert(sigprocmask(SIG_BLOCK, NULL, &before) == 0);
    for (int failure = 0; failure < 3; failure++) {
        char directory[] = "/tmp/signet-commit-failure-XXXXXX";
        assert(mkdtemp(directory) != NULL);
        memcpy(state_dir, directory, strlen(directory) + 1);
        state_epoch = fake_epoch = 10;
        increment_calls = 0;
        fake_increment = 1;
        fail_readback = failure == 0;
        ambiguous_increment = failure == 1;
        fail_random = failure == 2;
        assert(persist_slots() == TPM_FAIL && storage_failed == 1 && increment_calls == 1);
        assert(persist_slots() == TPM_FAIL && increment_calls == 1);
        assert(sigprocmask(SIG_BLOCK, NULL, &after) == 0);
        for (int number = 1; number < NSIG; number++) {
            assert(sigismember(&before, number) == sigismember(&after, number));
        }
        fail_readback = ambiguous_increment = fail_random = storage_failed = 0;
        assert(rmdir(directory) == 0);
    }
}

static void test_key_random_failure(void) {
    char directory[] = "/tmp/signet-key-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof(path), "%s/key.bin", directory) > 0);
    fail_random = 1;
    assert(create_sealed_key(NULL, ESYS_TR_NONE, path) != TSS2_RC_SUCCESS);
    fail_random = 0;
    assert(access(path, F_OK) == -1 && errno == ENOENT);
    assert(rmdir(directory) == 0);
}

static int test_provision_signal(char **argv) {
    native_epoch = 1;
    memcpy(state_dir, argv[3], strlen(argv[3]) + 1);
    memcpy(guest_id, "guest-a", 8);
    uint32_t index = (uint32_t)strtoul(argv[4], NULL, 0);
    signal_after_define = atoi(argv[5]);
    int failure = atoi(argv[6]);
    ambiguous_define = failure == 1;
    fail_random = failure == 2;
    struct sigaction action = {.sa_handler = stop_signal};
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGINT, &action, NULL) == 0);
    assert(sigaction(SIGTERM, &action, NULL) == 0);
    sigset_t before, after;
    assert(sigprocmask(SIG_BLOCK, NULL, &before) == 0);
    assert(sigaddset(&before, SIGUSR1) == 0);
    assert(sigaddset(&before, signal_after_define == SIGINT ? SIGTERM : SIGINT) == 0);
    assert(sigdelset(&before, signal_after_define) == 0);
    assert(sigprocmask(SIG_SETMASK, &before, NULL) == 0);
    int result = open_host(argv[2], index, 1);
    assert(result == (failure == 0 ? 0 : -1));
    assert(define_calls == 1 && undefine_calls == 0 &&
        increment_calls == (failure == 1 ? 0 : 1));
    assert(stopping == 1);
    assert(sigprocmask(SIG_BLOCK, NULL, &after) == 0);
    for (int number = 1; number < NSIG; number++) {
        assert(sigismember(&before, number) == sigismember(&after, number));
    }
    deferred_signal = fail_random = 0;
    close_host();
    stopping = 0;
    if (failure == 0) {
        assert(open_host(argv[2], index, 0) == 0);
        assert(state_epoch != 0 && define_calls == 1 && increment_calls == 1);
    } else {
        assert(open_host(argv[2], index, 0) == -1);
        assert(define_calls == 1);
    }
    close_host();
    puts("native definition-boundary signal, exact mask and reload checks passed");
    return 0;
}

static void test_pcr_policy_parsing(void) {
    assert(parse_pcr_list("8,9,10") == 0 && host_pcr_count == 3);
    assert(host_pcr_policy[0] == 8 && host_pcr_policy[1] == 9 && host_pcr_policy[2] == 10);
    TPML_PCR_SELECTION pcrs;
    fill_pcr_selection(&pcrs);
    assert(pcrs.count == 1 && pcrs.pcrSelections[0].hash == TPM2_ALG_SHA256);
    assert(pcrs.pcrSelections[0].sizeofSelect == 3);
    assert(pcrs.pcrSelections[0].pcrSelect[1] == 0x07);  /* PCRs 8, 9, 10 */
    assert(pcrs.pcrSelections[0].pcrSelect[0] == 0 && pcrs.pcrSelections[0].pcrSelect[2] == 0);
    assert(parse_pcr_list("24") == -1);    /* PCR does not exist */
    assert(parse_pcr_list("abc") == -1);   /* not a number */
    assert(parse_pcr_list("") == -1);      /* empty */
    assert(parse_pcr_list("8,") == -1);    /* trailing comma */
    assert(parse_pcr_list("8,,9") == -1);  /* empty element */
    host_pcr_count = 0;
}

#define NAME_A "000b1111111111111111111111111111111111111111111111111111111111111111"
#define NONCE_0 "0000000000000000000000000000000000000000000000000000000000000000"
#define NONCE_F "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

static void hex_digest(const uint8_t digest[32], char hex[65]) {
    for (int i = 0; i < 32; i++) {
        assert(snprintf(hex + 2 * i, 3, "%02x", digest[i]) == 2);
    }
}

static void test_bind_digest(void) {
    char directory[] = "/tmp/signet-bind-test-XXXXXX";
    assert(mkdtemp(directory) != NULL);
    char quote[PATH_MAX];
    assert(snprintf(quote, sizeof(quote), "%s/quote.msg", directory) > 0);
    assert(write_file(quote, (const uint8_t *)"quote", 5) == 0);
    uint8_t digest[32];
    char hex[65];
    assert(compute_bind_digest(NONCE_0, "guest-a", NAME_A, quote, digest) == 0);
    /* The same vector the evidence verifier computes (host/verify_evidence.py). */
    static const char expected[] = "d893e6122a80cf4b76a23f7e1516f3c6ea3303c1502bd912e01de70272907efe";
    hex_digest(digest, hex);
    assert(strcmp(hex, expected) == 0);
    /* A different nonce must change the binding digest. */
    uint8_t other[32];
    assert(compute_bind_digest(NONCE_F, "guest-a", NAME_A, quote, other) == 0);
    hex_digest(other, hex);
    assert(strcmp(hex, "9ebe6e0af82c1dc917460d155fb15e0f17b3a891098157dc087e05ad859ba221") == 0);
    assert(memcmp(digest, other, 32) != 0);
    /* Moving a byte from the guest id into the name field changes the digest (the
     * lengths are part of the hashed bytes), and the shifted name is not accepted. */
    assert(compute_bind_digest(NONCE_0, "guest-", NAME_A, quote, other) == 0);
    hex_digest(other, hex);
    assert(strcmp(hex, "3b9512258c15849df1210e657b36a4f39f894879982fef0346993ac0489e96b8") == 0);
    assert(memcmp(digest, other, 32) != 0);
    assert(compute_bind_digest(NONCE_0, "guest-", "61" NAME_A, quote, other) == -1);
    /* A name that is not a 34-byte SHA-256 TPM name is rejected: short, long, wrong
     * algorithm prefix, not hex. */
    assert(compute_bind_digest(NONCE_0, "guest-a",
        "1111111111111111111111111111111111111111111111111111111111111111", quote, other) == -1);
    assert(compute_bind_digest(NONCE_0, "guest-a", NAME_A "11", quote, other) == -1);
    assert(compute_bind_digest(NONCE_0, "guest-a",
        "0004" "1111111111111111111111111111111111111111111111111111111111111111", quote, other) == -1);
    assert(compute_bind_digest(NONCE_0, "guest-a", "000bzz", quote, other) == -1);
    /* The nonce is exactly 32 bytes. */
    assert(compute_bind_digest("00", "guest-a", NAME_A, quote, other) == -1);
    assert(compute_bind_digest(NONCE_0 "00", "guest-a", NAME_A, quote, other) == -1);
    /* An invalid guest id must be rejected. */
    assert(compute_bind_digest(NONCE_0, "bad guest", NAME_A, quote, other) == -1);
    assert(compute_bind_digest(NONCE_0, "Guest-A", NAME_A, quote, other) == -1);
    assert(compute_bind_digest(NONCE_0, "", NAME_A, quote, other) == -1);
    /* A missing quote file is an error, not a digest of nothing. */
    assert(compute_bind_digest(NONCE_0, "guest-a", NAME_A, "/nonexistent/quote", other) == -1);
    assert(unlink(quote) == 0);
    assert(rmdir(directory) == 0);
}

int main(int argc, char **argv) {
    if (argc == 7 && strcmp(argv[1], "--provision-signal") == 0) {
        return test_provision_signal(argv);
    }
    test_bundle();
    test_framing();
    test_signal();
    test_key_random_failure();
    test_epoch_order();
    test_post_rename_sync();
    test_disk_eintr();
    test_sync_eintr();
    test_commit_signal();
    test_commit_failure();
    test_pcr_policy_parsing();
    test_bind_digest();
    puts("vtpmd state authentication, freshness, framing, shutdown and random failure checks passed");
    return 0;
}

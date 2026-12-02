import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
MEASURE = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define SHA256_LEN 32
#define ESYS_TR_PCR0 0
#define ESYS_TR_PASSWORD 0
#define ESYS_TR_NONE 0
#define TPM2_ALG_SHA256 11
#define TSS2_RC_SUCCESS 0
#define COMPLETION_PATH "completion"
#define SIGNET_DEVICE_TCTI "device:/dev/tpm0"
typedef unsigned TSS2_RC;
typedef void TSS2_TCTI_CONTEXT;
typedef struct { unsigned count; struct { int hashAlg; union { uint8_t sha256[32]; } digest; } digests[1]; } TPML_DIGEST_VALUES;
static void *esys;
static FILE *log_file;
static unsigned measured;
static int scenario, finalized, submitted;
static int log_writes, log_flushes, log_closes, marker_opens, marker_closes;
static const char *expected;
static int is_skipped(const char *path) { (void)path; return scenario == 6; }
static int hash_file(const char *path, uint8_t *digest) {
    assert(strcmp(path, "/measured") == 0);
    if (scenario == 7) return -1;
    memset(digest, 42, 32); return 0;
}
static TSS2_RC Esys_PCR_Extend(void *ctx, unsigned pcr, int a, int b, int c,
                              const TPML_DIGEST_VALUES *digest) {
    assert(ctx == esys && pcr == 8 && a == 0 && b == 0 && c == 0);
    assert(digest->count == 1 && digest->digests[0].digest.sha256[0] == 42);
    submitted++; return scenario == 5 ? 42 : TSS2_RC_SUCCESS;
}
static int test_fprintf(FILE *stream, const char *format, ...) {
    if (stream == log_file) {
        log_writes++;
        if ((scenario == 9 && log_writes == 1) ||
            (scenario == 10 && log_writes == 17) ||
            (scenario == 11 && log_writes == 34)) {
            errno = ENOSPC; return -1;
        }
    }
    va_list args; va_start(args, format);
    int rc = vfprintf(stream, format, args); va_end(args); return rc;
}
static int test_fflush(FILE *stream) {
    assert(stream == log_file); log_flushes++;
    if (scenario == 12) { errno = ENOSPC; return EOF; }
    return fflush(stream);
}
static inline int test_ferror(FILE *stream) {
    assert(stream == log_file); return scenario == 13 || ferror(stream);
}
static int test_fclose(FILE *stream) {
    if (stream == log_file) {
        log_closes++; int rc = fclose(stream);
        if (scenario == 14) { errno = ENOSPC; return EOF; }
        return rc;
    }
    return fclose(stream);
}
static int test_open(const char *path, int flags, ...) {
    assert(strcmp(path, COMPLETION_PATH) == 0);
    assert(flags == (O_WRONLY | O_CREAT | O_EXCL)); marker_opens++;
    if (scenario == 15 || scenario == 17) {
        FILE *other = fopen(path, "w"); assert(other != NULL);
        assert(fputs("other invocation", other) >= 0 && fclose(other) == 0);
        errno = scenario == 15 ? EACCES : EEXIST; return -1;
    }
    return open(path, flags, 0600);
}
static int test_close(int fd) {
    marker_closes++; int rc = close(fd);
    if (scenario == 16) { errno = EIO; return -1; }
    return rc;
}
#define fprintf test_fprintf
#define fflush test_fflush
#define ferror test_ferror
#define fclose test_fclose
#define open test_open
#define close test_close
/* MEASURE_FUNCTION */
static int measure_manifest(const char *manifest) {
    assert(strcmp(manifest, "manifest") == 0);
    assert(access(COMPLETION_PATH, F_OK) == -1);
    return scenario == 2 ? -1 : measure_file(8, "/measured");
}
static TSS2_RC Tss2_TctiLdr_Initialize(const char *config, void **context) {
    assert(strcmp(config, expected) == 0); *context = NULL;
    return scenario == 3 ? 42 : 0;
}
static TSS2_RC Esys_Initialize(void **context, void *tcti, void *abi) {
    assert(context == &esys && tcti == NULL && abi == NULL);
    return scenario == 4 ? 42 : 0;
}
static void Esys_Finalize(void **context) {
    assert(context == &esys && finalized == 0 && access(COMPLETION_PATH, F_OK) == -1);
    finalized++;
}
static void Tss2_TctiLdr_Finalize(void **context) {
    assert(*context == NULL && finalized == 1); finalized++;
}
/* MEASURE_MAIN */
#undef fprintf
#undef fflush
#undef ferror
#undef fclose
#undef open
#undef close
int main(int argc, char **argv) {
    assert(argc == 2); scenario = atoi(argv[1]);
    expected = scenario == 1 ? "tabrm:/dev/custom-broker" : SIGNET_DEVICE_TCTI;
    FILE *stale = fopen(COMPLETION_PATH, "w"); assert(stale != NULL); fclose(stale);
    char *normal[] = {"measure", "-l", "eventlog", "manifest", NULL};
    char *broker[] = {"measure", "-T", "tabrm:/dev/custom-broker", "-l", "eventlog", "manifest", NULL};
    char *invalid[] = {"measure", NULL};
    int rc = scenario == 8 ? measure_main(1, invalid) :
        scenario == 1 ? measure_main(6, broker) : measure_main(4, normal);
    assert(rc == (scenario == 8 ? 2 : scenario >= 2 && scenario != 6 ? 1 : 0));
    assert((access(COMPLETION_PATH, F_OK) == 0) == (rc == 0 || scenario == 15 || scenario == 17));
    if (scenario != 3 && scenario != 4 && scenario != 8) assert(finalized == 2);
    if (scenario == 0 || scenario == 1) assert(submitted == 1 && measured == 1);
    if (scenario == 5) assert(submitted == 1 && measured == 0);
    if (scenario == 6 || scenario == 7) assert(submitted == 0 && measured == 0);
    if (scenario >= 9 && scenario <= 13) {
        assert(submitted == 1 && measured == 0 && log_closes == 1 && marker_opens == 0);
        assert(marker_closes == 0);
    }
    if (scenario == 12 || scenario == 13) assert(log_flushes == 1);
    if (scenario >= 14) assert(submitted == 1 && measured == 1 && log_closes == 1);
    if (scenario == 14) assert(marker_opens == 0 && marker_closes == 0);
    if (scenario == 15 || scenario == 17) {
        assert(marker_opens == 1 && marker_closes == 0);
        char contents[32] = {0}; FILE *other = fopen(COMPLETION_PATH, "r");
        assert(other != NULL && fread(contents, 1, sizeof(contents), other) == 16);
        assert(strcmp(contents, "other invocation") == 0 && fclose(other) == 0);
    }
    if (scenario == 16) assert(marker_opens == 1 && marker_closes == 1);
    if (rc == 0) {
        assert(marker_opens == 1 && marker_closes == 1 && log_closes == 1);
        FILE *marker = fopen(COMPLETION_PATH, "r"); assert(marker != NULL);
        assert(fgetc(marker) == EOF && fclose(marker) == 0);
    }
    return 0;
}
"""
BROKER = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#define TSS2_RC_SUCCESS 0
typedef unsigned TSS2_RC;
typedef struct { const char *name; } TSS2_TCTI_INFO;
struct _server_info { int pid; };
static int scenario, opened, killed, polled, spawned, sleeps;
static const char *expected_path;
static TSS2_RC Tss2_TctiLdr_GetInfo(const char *module, TSS2_TCTI_INFO **info) {
    static TSS2_TCTI_INFO value;
    assert(strcmp(module, scenario == 1 ? "libtss2-tcti-tabrm.so.0" :
                  scenario == 2 ? "device" : "tabrm") == 0);
    if (scenario == 3) return 42;
    value.name = scenario == 2 ? "device" : "tcti_tabrm"; *info = &value; return 0;
}
static void Tss2_TctiLdr_FreeInfo(TSS2_TCTI_INFO **info) { *info = NULL; }
static int test_open(const char *path, int flags, ...) {
    if (scenario == 17 && strcmp(path, "/dev/null") == 0) {
        assert(flags == O_RDWR); return open(path, flags);
    }
    assert(strcmp(path, expected_path) == 0);
    assert(flags == (O_RDONLY | O_CLOEXEC)); opened++;
    if (scenario == 4 || (scenario == 12 && spawned)) { errno = EACCES; return -1; }
    if (scenario == 13 && spawned && sleeps == 0) { errno = ENOENT; return -1; }
    return 10;
}
static int test_close(int fd) {
    if (scenario == 17 && fd != 10) return close(fd);
    assert(fd == 10); return 0;
}
static int ConnectServerInfo(int pid, int fd, struct _server_info *server) {
    assert(pid == 0 && fd == 10);
    if (scenario == 5) return -1;
    server->pid = scenario == 6 ? 1 : spawned && (scenario != 14 || sleeps > 0) ? 88 : 77;
    return 0;
}
static int test_kill(pid_t pid, int signal) {
    assert(pid == 77);
    if (signal == SIGKILL) {
        killed++; if (scenario == 7) { errno = EPERM; return -1; } return 0;
    }
    assert(signal == 0 && killed == 1); polled++;
    if (scenario == 15 && polled < 2) return 0;
    errno = scenario == 8 ? EPERM : ESRCH; return -1;
}
static pid_t test_fork(void) {
    spawned++; if (scenario == 9) { errno = EAGAIN; return -1; }
    return scenario == 17 ? 0 : 88;
}
static int test_execlp(const char *file, const char *arg, ...) {
    assert(getenv("SIGNET_TPM_HANDLES") == NULL);
    assert(strcmp(file, "tabrm") == 0 && strcmp(arg, "tabrm") == 0);
    va_list args; va_start(args, arg);
    assert(strcmp(va_arg(args, const char *), "-C") == 0);
    assert(strcmp(va_arg(args, const char *), "/system/etc/tabrm.cfg") == 0);
    assert(va_arg(args, char *) == NULL); va_end(args);
    _exit(0);
}
static pid_t test_waitpid(pid_t pid, int *status, int options) {
    assert(pid == 88 && status != NULL && options == WNOHANG);
    if (scenario == 10) { *status = 1 << 8; return pid; }
    if (scenario == 16) { *status = 0; return pid; }
    if (scenario == 11) { errno = ECHILD; return -1; }
    return 0;
}
static int test_usleep(unsigned delay) { assert(delay == 10000); sleeps++; return 0; }
#define open test_open
#define close test_close
#define kill test_kill
#define fork test_fork
#define execlp test_execlp
#define waitpid test_waitpid
#define usleep test_usleep
/* BROKER_SOURCE */
int main(int argc, char **argv) {
    assert(argc == 2); scenario = atoi(argv[1]);
    expected_path = "/dev/tpmrm0";
    const char *config = scenario == 1 ? "libtss2-tcti-tabrm.so.0:/dev/tpmrm0" :
                         scenario == 18 ? "tabrm:/dev/custom-broker" :
                         scenario == 2 ? "device:/dev/tpm0" : "tabrm";
    if (scenario == 17) assert(setenv("SIGNET_TPM_HANDLES", "/gate/handles", 1) == 0);
    int rc = signet_broker_restart(config);
    assert(rc == (scenario == 2 ? 1 : (scenario >= 3 && scenario <= 12) || scenario == 16 || scenario == 18 ? -1 : 0));
    if (scenario == 2 || scenario == 3 || scenario == 18) assert(opened == 0 && killed == 0 && spawned == 0);
    if (rc == 0 && scenario != 2) assert(killed == 1 && spawned == 1 && opened >= 2);
    if (scenario == 13 || scenario == 14 || scenario == 15) assert(sleeps == 1);
    return 0;
}
"""


class DirectMeasureAndBrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = pathlib.Path(cls.directory.name)
        source = (REPO / "src/measure/signet-measure.c").read_text()
        measure = source[source.index("static int measure_file(") : source.index("static int by_name(")]
        main = source[source.index("int main(") :].replace("int main(", "static int measure_main(", 1)
        broker = (REPO / "src/measure/signet-broker.c").read_text()
        broker = "\n".join(line for line in broker.splitlines() if not line.startswith("#include"))
        cls.binaries = {}
        for name, code in {
            "measure": MEASURE.replace("/* MEASURE_FUNCTION */", measure).replace("/* MEASURE_MAIN */", main),
            "broker": BROKER.replace("/* BROKER_SOURCE */", broker),
        }.items():
            path = root / (name + ".c")
            path.write_text(code)
            binary = root / name
            result = subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(path), "-o", str(binary)], capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(result.stdout + result.stderr)
            cls.binaries[name] = binary

    def run_scenario(self, name, scenario):
        with tempfile.TemporaryDirectory() as working:
            result = subprocess.run([str(self.binaries[name]), str(scenario)], cwd=working, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stderr

    def test_measure_direct_default_and_explicit_broker(self):
        for scenario in (0, 1):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_measure_failures_remove_stale_completion(self):
        for scenario in (2, 3, 4, 5, 7, 8):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_exclusion_does_not_submit_or_log(self):
        self.run_scenario("measure", 6)

    def test_eventlog_record_write_failures_do_not_count_or_complete(self):
        for scenario in (9, 10, 11):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_eventlog_flush_and_stream_failures_do_not_count_or_complete(self):
        for scenario in (12, 13):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_eventlog_close_failure_does_not_complete(self):
        self.run_scenario("measure", 14)

    def test_completion_open_failure_preserves_other_invocation_marker(self):
        for scenario in (15, 17):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_completion_close_failure_removes_owned_marker(self):
        self.run_scenario("measure", 16)

    def test_restart_follows_connected_pid_and_loaded_alias(self):
        for scenario in (0, 1):
            with self.subTest(scenario=scenario):
                self.run_scenario("broker", scenario)

    def test_direct_module_does_not_open_or_kill_broker(self):
        self.run_scenario("broker", 2)

    def test_restart_failures_are_fail_closed(self):
        for scenario in (*range(3, 13), 16, 18):
            with self.subTest(scenario=scenario):
                self.run_scenario("broker", scenario)

    def test_restart_waits_for_old_pid_exit_and_new_connected_server(self):
        for scenario in (13, 14, 15):
            with self.subTest(scenario=scenario):
                self.run_scenario("broker", scenario)

    def test_restart_executes_installed_broker_with_explicit_configuration(self):
        self.run_scenario("broker", 17)


if __name__ == "__main__":
    unittest.main()

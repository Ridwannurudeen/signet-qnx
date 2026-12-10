import pathlib
import hashlib
import os
import subprocess
import tempfile
import unittest

from test_image_broker_inventory import PCR_TOKENS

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
#include <openssl/evp.h>
#define SHA256_LEN 32
#define ESYS_TR_PCR0 0
#define ESYS_TR_PASSWORD 0
#define ESYS_TR_NONE 0
#define TPM2_ALG_SHA256 11
#define TPM2_SU_CLEAR 0
#define TPM2_RC_INITIALIZE 0x100
#define TSS2_RC_SUCCESS 0
#define COMPLETION_PATH "completion"
#define SIGNET_DEVICE_TCTI "device:/dev/tpm0"
typedef unsigned TSS2_RC;
typedef void TSS2_TCTI_CONTEXT;
typedef struct { unsigned count; struct { int hashAlg; union { uint8_t sha256[32]; } digest; } digests[1]; } TPML_DIGEST_VALUES;
static void *esys;
static FILE *log_file;
static unsigned measured;
static int scenario, finalized, submitted, started;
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
    assert(started == (scenario >= 19));
    static const unsigned char want[32] = {
        0xbc, 0x8c, 0xa5, 0xfc, 0xf3, 0x71, 0xd7, 0xad,
        0xdf, 0xc7, 0x4b, 0x47, 0xfd, 0xc4, 0xa0, 0xc3,
        0x56, 0x3c, 0xd5, 0xf3, 0x19, 0xf1, 0xfe, 0x29,
        0x16, 0x89, 0xc5, 0x38, 0xb4, 0x2c, 0x02, 0x02
    };
    assert(digest->count == 1 && memcmp(digest->digests[0].digest.sha256, want, 32) == 0);
    submitted++; return scenario == 5 ? 42 : TSS2_RC_SUCCESS;
}
static int test_fprintf(FILE *stream, const char *format, ...) {
    if (stream == log_file) {
        log_writes++;
        if ((scenario == 9 && log_writes == 2) ||
            (scenario == 10 && log_writes == 18) ||
            (scenario == 11 && log_writes == 35) ||
            (scenario == 18 && log_writes == 1)) {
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
static TSS2_RC Esys_Startup(void *ctx, int startup) {
    assert(ctx == esys && startup == TPM2_SU_CLEAR && scenario >= 19);
    assert(!started && !submitted && !log_writes && !marker_opens);
    started++;
    return scenario == 20 ? TPM2_RC_INITIALIZE : scenario == 21 ? 42 : TSS2_RC_SUCCESS;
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
    char *start[] = {"measure", "-S", "-l", "eventlog", "manifest", NULL};
    int rc = scenario == 8 ? measure_main(1, invalid) :
        scenario == 1 ? measure_main(6, broker) :
        scenario >= 19 ? measure_main(5, start) : measure_main(4, normal);
    int succeeds = scenario == 0 || scenario == 1 || scenario == 6 || scenario == 19 || scenario == 20;
    assert(rc == (scenario == 8 ? 2 : succeeds ? 0 : 1));
    assert(started == (scenario >= 19));
    if (scenario == 19 || scenario == 20) assert(submitted == 1 && measured == 1);
    if (scenario == 21) {
        assert(!submitted && !log_writes && !marker_opens);
        assert(access("eventlog", F_OK) == -1);
    }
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
    if (scenario >= 14 && scenario <= 17) assert(submitted == 1 && measured == 1 && log_closes == 1);
    if (scenario == 18) assert(submitted == 0 && measured == 0 && log_closes == 1 && marker_opens == 0);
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
        FILE *events = fopen("eventlog", "r"); assert(events != NULL);
        char header[64]; assert(fgets(header, sizeof(header), events) != NULL);
        assert(strcmp(header, "# signet-eventlog-v2\n") == 0);
        if (scenario != 6) {
            char record[128]; assert(fgets(record, sizeof(record), events) != NULL);
            assert(strcmp(record, "8 2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a /measured\n") == 0);
        }
        assert(fgetc(events) == EOF && fclose(events) == 0);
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
        headers = root / "openssl"
        headers.mkdir()
        headers.joinpath("evp.h").write_text(r"""
#ifndef TEST_EVP_H
#define TEST_EVP_H
#include <assert.h>
#include <stdlib.h>
#include <string.h>
typedef struct { unsigned step; } EVP_MD_CTX;
static inline EVP_MD_CTX *EVP_MD_CTX_new(void) { return calloc(1, sizeof(EVP_MD_CTX)); }
static inline void EVP_MD_CTX_free(EVP_MD_CTX *ctx) { free(ctx); }
static inline const void *EVP_sha256(void) { return NULL; }
static inline int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const void *md, void *engine) {
    (void)md; (void)engine; assert(ctx->step == 0); return 1;
}
static inline int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t n) {
    if (ctx->step == 0) assert(n == 15 && memcmp(data, "signet-file-v1\0", n) == 0);
    else if (ctx->step == 1) assert(n == 10 && memcmp(data, "/measured\0", n) == 0);
    else { assert(ctx->step == 2 && n == 32); for (size_t i = 0; i < n; i++) assert(((const unsigned char *)data)[i] == 42); }
    ctx->step++; return 1;
}
static inline int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *out, unsigned *n) {
    static const unsigned char digest[] = {0xbc,0x8c,0xa5,0xfc,0xf3,0x71,0xd7,0xad,0xdf,0xc7,0x4b,0x47,0xfd,0xc4,0xa0,0xc3,0x56,0x3c,0xd5,0xf3,0x19,0xf1,0xfe,0x29,0x16,0x89,0xc5,0x38,0xb4,0x2c,0x02,0x02};
    assert(ctx->step == 3); memcpy(out, digest, 32); *n = 32; return 1;
}
static inline int EVP_Digest(const void *data, size_t n, unsigned char *out, unsigned *len, const void *md, void *engine) {
    (void)data; (void)md; (void)engine; assert(n == 32);
    memset(out, 42, 32); *len = 32; return 1;
}
#endif
""")
        headers.joinpath("crypto.h").write_text(r"""
#include <stddef.h>
static inline void OPENSSL_cleanse(void *data, size_t n) {
    volatile unsigned char *p = data;
    while (n--) *p++ = 0;
}
""")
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
            result = subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(root), str(path), "-o", str(binary)], capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(result.stdout + result.stderr)
            cls.binaries[name] = binary

        controller = root / "controller.c"
        controller.write_text(
            '#include <assert.h>\n#include <fcntl.h>\n'
            '#include <errno.h>\n#include <unistd.h>\n'
            'static ssize_t short_read(int fd, void *data, size_t n) {\n'
            '    static int interrupted;\n'
            '    if (!interrupted++) { errno = EINTR; return -1; }\n'
            '    return read(fd, data, n > 5 ? 5 : n);\n}\n'
            '#define read short_read\n'
            '#define main controller_main\n'
            '#include "' + str(REPO / "src/controller/signet-controller.c") + '"\n'
            '#undef main\n'
            'int main(int argc, char **argv) {\n'
            '    int fd = argc == 3 && strcmp(argv[1], "--key-fd") == 0 ? atoi(argv[2]) : -1;\n'
            '    int result = controller_main(argc, argv);\n'
            '    if (fd >= 0 && result != 2) {\n'
            '        errno = 0; assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);\n'
            '    }\n'
            '    return result;\n}\n'
        )
        binary = root / "controller"
        result = subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(root), str(controller), "-o", str(binary)], capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        cls.binaries["controller"] = binary

    def run_scenario(self, name, scenario):
        with tempfile.TemporaryDirectory() as working:
            result = subprocess.run([str(self.binaries[name]), str(scenario)], cwd=working, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stderr

    def test_measure_direct_default_and_explicit_broker(self):
        self.assertEqual(hashlib.sha256(b"signet-file-v1\x00/measured\x00" + bytes([42]) * 32).hexdigest(), "bc8ca5fcf371d7addfc74b47fdc4a0c3563cd5f319f1fe291689c538b42c0202")
        for scenario in (0, 1):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_measure_failures_remove_stale_completion(self):
        for scenario in (2, 3, 4, 5, 7, 8):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_exclusion_does_not_submit_or_log(self):
        self.run_scenario("measure", 6)

    def test_manifest_accepts_pcrs_8_to_15_except_the_gate_pcr(self):
        source = (REPO / "src/measure/signet-measure.c").read_text()
        defines = "\n".join(line for line in source.splitlines()
                            if line.startswith("#define PCR_") or line.startswith("#define MAX_SKIP"))
        manifest = source[source.index("static int load_exclusions("):source.index("int main(")]
        program = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
""" + defines + r"""
static const char *skip_paths[MAX_SKIP];
static unsigned skip_count;
static unsigned seen[16], files;
static int measure_file(unsigned pcr, const char *path) {
    for (unsigned i = 0; i < skip_count; i++) {
        if (strcmp(skip_paths[i], path) == 0) return 0;
    }
    seen[pcr]++; files++; return 0;
}
static int measure_dir(unsigned pcr, const char *path) { (void)pcr; (void)path; return 0; }
""" + manifest + r"""
int main(int argc, char **argv) {
    (void)argc;
    int rc = measure_manifest(argv[1]);
    printf("%d %u %u\n", rc, files, seen[11]);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source_file = root / "manifest.c"
            source_file.write_text(program)
            binary = root / "manifest"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(source_file), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            target = root / "file"
            target.write_text("x")
            result = subprocess.run([str(binary), "/dev/null"],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split(), ["0", "0", "0"])
            for pcr, accepted in (*PCR_TOKENS, (8, True), (10, True), (15, True),
                                  ("010", True), ("10.0", False), ("10e0", False),
                                  ("+10", False), (7, False), (11, False), (16, False)):
                with self.subTest(pcr=pcr):
                    (root / "list").write_text(f"{pcr} {target}\n")
                    result = subprocess.run([str(binary), str(root / "list")],
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    status, files, gate = result.stdout.split()
                    self.assertEqual(status == "0", accepted, result.stderr)
                    self.assertEqual(files, "1" if accepted else "0")
                    self.assertEqual(gate, "0")
                    if pcr == 11:
                        self.assertIn("PCR 11 is reserved for signet-gate", result.stderr)
            for label, text, accepted, count in (
                ("blank, comment and whitespace lines", f"\n# note\n  \t\n8 {target}\n", True, "1"),
                ("CRLF measurement", f"8 {target}\r\n", True, "1"),
                ("C whitespace measurement", f"\t8\v{target}\f\r\n", True, "1"),
                ("CRLF exclusion", f"8 {target}\n!\t{target}\r\n", True, "0"),
                ("C whitespace exclusion", f"8 {target}\n!\v{target}\f\r\n", True, "0"),
                ("trailing field", f"8 {target} extra\n", False, "0"),
                ("path without a PCR", f"{target}\n", False, "0"),
                ("PCR without a path", "8\n", False, "0"),
                ("non-numeric PCR", f"x {target}\n", False, "0"),
                ("malformed line after a valid one", f"8 {target}\nbroken\n", False, "1"),
                ("path longer than the field", "8 /" + "a" * 1100 + "\n", False, "0"),
            ):
                with self.subTest(manifest=label):
                    (root / "list").write_text(text)
                    result = subprocess.run([str(binary), str(root / "list")],
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    status, files, _ = result.stdout.split()
                    self.assertEqual(status == "0", accepted, result.stderr)
                    self.assertEqual(files, count)
                    if not accepted:
                        self.assertIn("signet-measure:", result.stderr)

    def test_directory_measurement_fails_on_unreadable_entries(self):
        source = (REPO / "src/measure/signet-measure.c").read_text()
        directory_code = source[source.index("static int by_name("):source.index("/* Reads only the")]
        program = r"""
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
static unsigned files;
static int measure_file(unsigned pcr, const char *path) { (void)pcr; (void)path; files++; return 0; }
""" + directory_code + r"""
int main(int argc, char **argv) {
    (void)argc;
    int rc = measure_dir(8, argv[1]);
    printf("%d %u\n", rc, files);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source_file = root / "dir.c"
            source_file.write_text(program)
            binary = root / "dir"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(source_file), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            measured = root / "measured"
            measured.mkdir()
            (measured / "a").write_text("x")
            (measured / "sub").mkdir()
            result = subprocess.run([str(binary), str(measured)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.stdout.split(), ["0", "1"], result.stderr)
            (measured / "dangling").symlink_to(root / "missing")
            result = subprocess.run([str(binary), str(measured)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.stdout.split()[0], "-1", result.stderr)
            self.assertIn("dangling", result.stderr)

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

    def test_eventlog_header_failure_does_not_submit_or_complete(self):
        self.run_scenario("measure", 18)

    def test_opt_in_vtpm_startup_precedes_measurement_and_fails_closed(self):
        for scenario in (19, 20, 21):
            with self.subTest(scenario=scenario):
                stderr = self.run_scenario("measure", scenario)
                if scenario == 20:
                    self.assertIn("already started; PCRs have not been reset", stderr)

    def test_completion_open_failure_preserves_other_invocation_marker(self):
        for scenario in (15, 17):
            with self.subTest(scenario=scenario):
                self.run_scenario("measure", scenario)

    def test_completion_close_failure_removes_owned_marker(self):
        self.run_scenario("measure", 16)

    def test_controller_pipe_requires_exact_key_and_closes_descriptor(self):
        for size in (0, 1, 31, 32, 33, 128):
            with self.subTest(size=size):
                read_fd, write_fd = os.pipe()
                try:
                    key = bytes(range(size))
                    os.write(write_fd, key)
                    os.close(write_fd)
                    write_fd = -1
                    result = subprocess.run([str(self.binaries["controller"]), "--key-fd", str(read_fd)], pass_fds=(read_fd,), capture_output=True, text=True, timeout=5)
                finally:
                    os.close(read_fd)
                    if write_fd != -1:
                        os.close(write_fd)
                self.assertEqual(result.returncode, 0 if size == 32 else 1, result.stderr)
                if size == 32:
                    self.assertIn("key fingerprint " + "2a" * 8, result.stdout)
                else:
                    self.assertNotIn("armed", result.stdout)

    def test_controller_retains_file_mode_and_rejects_invalid_descriptors(self):
        with tempfile.TemporaryDirectory() as directory:
            key = pathlib.Path(directory) / "key"
            key.write_bytes(bytes(32))
            result = subprocess.run([str(self.binaries["controller"]), str(key)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
        for value in ("", "-1", "+1", " 1", "1x", "2147483648"):
            with self.subTest(value=value):
                result = subprocess.run([str(self.binaries["controller"]), "--key-fd", value], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stderr)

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

import os
from pathlib import Path
from signal import SIGKILL
import subprocess
import tempfile
import time
import unittest


REPO = Path(__file__).resolve().parents[1]
BROKER = r"""
#include <fcntl.h>
static int test_killed;
static int test_kill(pid_t pid, int signal) {
    if (getenv("TEST_UNKILLABLE")) return 0;
    int result = kill(pid, signal);
    test_killed = 1;
    return result;
}
static pid_t test_waitpid(pid_t pid, int *status, int options) {
    if (test_killed && getenv("TEST_REAP_STALL")) {
        waitpid(pid, status, WNOHANG);
        if (options == 0) {
            sleep(20);
        }
        if (getenv("TEST_REAP_EINTR")) {
            errno = EINTR;
            return -1;
        }
        return 0;
    }
    return waitpid(pid, status, options);
}
static int test_setpgid(pid_t pid, pid_t group) {
    if (pid > 0 && getenv("TEST_CANCEL_LAUNCH")) {
        kill(getpid(), SIGTERM);
    }
    if (pid > 0 && getenv("TEST_GROUP_FAIL")) {
        errno = EPERM;
        return -1;
    }
    return setpgid(pid, group);
}
#define kill test_kill
#define waitpid test_waitpid
#define setpgid test_setpgid
static int signet_broker_restart(const char *config) {
    FILE *log = fopen(getenv("TEST_BROKER_LOG"), "a");
    fprintf(log, "restart %s\n", config);
    fclose(log);
    if (strcmp(config, "device:/dev/tpm0") == 0) return 1;
    if (getenv("TEST_RESTART_STALL")) {
        sleep(20);
    }
    if (getenv("TEST_RESTART_FAIL_CHILD")) {
        pid_t child = fork();
        if (child == 0) {
            usleep(500000);
            FILE *sentinel = fopen(getenv("TEST_RESTART_SENTINEL"), "w");
            fprintf(sentinel, "escaped\n");
            fclose(sentinel);
            _exit(0);
        }
        if (child == -1) return -1;
        return -1;
    }
    return getenv("TEST_RESTART_FAIL") ? -1 : 0;
}
#define SIGNET_DEVICE_TCTI "device:/dev/tpm0"
"""
RESTART_PLATFORM = r"""
#include <fcntl.h>
#include <sys/stat.h>
#define SIGNET_DEVICE_TCTI "device:/dev/tpm0"
#define TSS2_RC_SUCCESS 0
typedef unsigned TSS2_RC;
typedef struct { const char *name; } TSS2_TCTI_INFO;
struct _server_info { int pid; };
static int opens;
static TSS2_RC Tss2_TctiLdr_GetInfo(const char *module, TSS2_TCTI_INFO **info) {
    static TSS2_TCTI_INFO value = {"tcti_tabrm"};
    (void)module; *info = &value; return 0;
}
static void Tss2_TctiLdr_FreeInfo(TSS2_TCTI_INFO **info) { *info = NULL; }
static int ConnectServerInfo(int pid, int fd, struct _server_info *server) {
    (void)pid; (void)fd; server->pid = 12345; return 0;
}
static int platform_open(const char *path, int flags, ...) {
    if (strcmp(path, "/dev/tpmrm0") == 0) {
        if (opens++ == 0) return open("/dev/null", flags);
        while (access(getenv("TEST_RESTART_PID"), F_OK) != 0) usleep(1000);
        errno = EACCES; return -1;
    }
    return open(path, flags);
}
static int platform_kill(pid_t pid, int signal) {
    if (pid == 12345) {
        if (signal == 0) { errno = ESRCH; return -1; }
        return 0;
    }
    return kill(pid, signal);
}
#define open platform_open
#define kill platform_kill
int signet_broker_restart(const char *config);
"""


class TpmWatchdogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        source = (REPO / "src/broker/signet-tpm.c").read_text()
        source = source.replace('"/data/signet/', '"' + str(cls.root / "state") + '/')
        source = source.replace('#include "../measure/signet-broker.h"', BROKER)
        source = source.replace("#define TOOL_TIMEOUT 30", "#define TOOL_TIMEOUT 1")
        path = cls.root / "watchdog.c"
        path.write_text(source)
        cls.binary = cls.root / "signet-tpm"
        subprocess.run(
            ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(path),
             "-o", str(cls.binary)], check=True, capture_output=True, text=True
        )
        broker = (REPO / "src/measure/signet-broker.c").read_text()
        broker = "\n".join(line for line in broker.splitlines()
                           if not line.startswith("#include"))
        combined = (REPO / "src/broker/signet-tpm.c").read_text()
        combined = combined.replace('#include "../measure/signet-broker.h"', RESTART_PLATFORM)
        combined = combined.replace("#define TOOL_TIMEOUT 30", "#define TOOL_TIMEOUT 1")
        path.write_text(combined + broker)
        cls.restart_binary = cls.root / "signet-restart"
        subprocess.run(
            ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(path),
             "-o", str(cls.restart_binary)], check=True, capture_output=True, text=True
        )

    def setUp(self):
        self.log = self.root / "broker.log"
        self.log.write_text("")
        self.env = dict(os.environ, TEST_BROKER_LOG=str(self.log))
        self.env.pop("TPM2TOOLS_TCTI", None)
        self.env.pop("SIGNET_TPM_DEADLINE", None)

    def test_commit_generation_replaces_the_directory_symlink_atomically(self):
        state = self.root / "state"
        state.mkdir(exist_ok=True)
        for generation in ("a", "b"):
            directory = state / generation
            directory.mkdir(exist_ok=True)
            (directory / "generation").write_text(generation + "\n")
        active = state / "active"
        active.unlink(missing_ok=True)
        active.symlink_to("a")
        for generation in ("b", "a", "b"):
            result = self.run_tool("--commit-generation", generation)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.readlink(active), generation)
            self.assertEqual((active / "generation").read_text(), generation + "\n")
            self.assertFalse((state / "active.new").is_symlink())
        result = self.run_tool("--commit-generation", "invalid")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(os.readlink(active), "b")

    def test_gate_direct_timeout_cleans_only_its_own_sessions_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shmem = root / "shmem"
            shmem.mkdir()
            (shmem / "signet-measure.complete").touch(mode=0o600)
            calls = root / "flushes"
            unseal_count = root / "unseal"
            tools = {
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10; else exec /bin/cat "$@"; fi\n',
                "stat": '#!/bin/sh\necho "0 600"\n',
                "tpm2_readpublic": '#!/bin/sh\nexit 0\n',
                "tpm2_startauthsession": '#!/bin/sh\necho "+ 0x03000000" >> "$SIGNET_TPM_HANDLES"\nwhile [ "$1" != -S ]; do shift; done\nprintf context > "$2"\n',
                "tpm2_policypcr": '#!/bin/sh\necho "+ 0x03000001" >> "$SIGNET_TPM_HANDLES"\n',
                "tpm2_unseal": '#!/bin/sh\nif [ ! -e "$TEST_UNSEAL_COUNT" ]; then touch "$TEST_UNSEAL_COUNT"; sleep 20; fi\nprintf key\n',
                "tpm2_flushcontext": '#!/bin/sh\necho "$1" >> "$TEST_FLUSHES"\n[ "$TEST_FLUSH_FAIL" != 1 ]\n',
            }
            for name, contents in tools.items():
                path = root / name
                path.write_text(contents)
                path.chmod(0o755)
            (root / "signet-tpm").symlink_to(self.binary)
            gate = root / "gate"
            gate.write_text((REPO / "image/bin/signet-gate").read_text()
                            .replace("/dev/shmem/", str(shmem) + "/")
                            .replace("/data/signet/", str(root / "data") + "/"))
            env = dict(self.env, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       TEST_UNSEAL_COUNT=str(unseal_count), TEST_FLUSHES=str(calls))
            result = subprocess.run(["sh", str(gate), "/bin/true"], env=env,
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertCountEqual(calls.read_text().splitlines(),
                                  ["0x03000000", "0x03000001"])
            self.assertEqual(list((root / "data").glob("gate.*")), [])
            unseal_count.unlink()
            env["TEST_FLUSH_FAIL"] = "1"
            result = subprocess.run(["sh", str(gate), "/bin/true"], env=env,
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("TPM cleanup incomplete; recovery state", result.stderr)
            retained, = list((root / "data").glob("gate.*"))
            self.assertEqual((retained / "handles").read_text().splitlines(),
                             ["+ 0x03000000", "+ 0x03000001"])
            self.assertTrue((retained / "session").is_file())
            self.assertEqual(retained.stat().st_mode & 0o777, 0o700)
            self.assertEqual((retained / "handles").stat().st_mode & 0o777, 0o600)
            self.assertFalse((shmem / "signet-key").exists())

    def run_tool(self, *args):
        return subprocess.run([str(self.binary), *args], env=self.env,
                              capture_output=True, text=True, timeout=5)

    def test_late_unseal_cannot_recreate_key_after_gate_returns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shmem = root / "shmem"
            shmem.mkdir()
            (shmem / "signet-measure.complete").touch(mode=0o600)
            release, done, pidfile = (root / name for name in ("release", "done", "pid"))
            tools = {
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10; else exec /bin/cat "$@"; fi\n',
                "stat": '#!/bin/sh\necho "0 600"\n',
                "tpm2_readpublic": '#!/bin/sh\nexit 0\n',
                "tpm2_startauthsession": '#!/bin/sh\necho "+ 0x03000000" >> "$SIGNET_TPM_HANDLES"\nwhile [ "$1" != -S ]; do shift; done\nprintf context > "$2"\n',
                "tpm2_policypcr": '#!/bin/sh\nexit 0\n',
                "tpm2_flushcontext": '#!/bin/sh\nexit 1\n',
                "tpm2_unseal": '#!/bin/sh\necho $$ > "$TEST_TOOL_PID"\nwhile [ ! -e "$TEST_RELEASE" ]; do sleep .01; done\nprintf secret\necho $? > "$TEST_DONE"\n',
            }
            for name, contents in tools.items():
                path = root / name
                path.write_text(contents)
                path.chmod(0o755)
            (root / "signet-tpm").symlink_to(self.binary)
            gate = root / "gate"
            gate.write_text((REPO / "image/bin/signet-gate").read_text()
                            .replace("/dev/shmem/", str(shmem) + "/")
                            .replace("/data/signet/", str(root / "data") + "/"))
            env = dict(self.env, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       TEST_UNKILLABLE="1", TEST_RELEASE=str(release), TEST_DONE=str(done),
                       TEST_TOOL_PID=str(pidfile))
            try:
                result = subprocess.run(["sh", str(gate), "/bin/true"], env=env,
                                        capture_output=True, text=True, timeout=8)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("key unsealed; starting /bin/true", result.stdout)
                self.assertFalse((shmem / "signet-key").exists())
                output = os.readlink(f"/proc/{pidfile.read_text().strip()}/fd/1")
                self.assertEqual(Path(output).parent, shmem)
                self.assertTrue(output.endswith(" (deleted)"), output)
                release.touch()
                deadline = time.monotonic() + 3
                while not done.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(done.exists())
                self.assertEqual(done.read_text().strip(), "0")
                self.assertFalse((shmem / "signet-key").exists())
                retained, = list((root / "data").glob("gate.*"))
                self.assertTrue((retained / "handles").exists())
                self.assertEqual(list(retained.glob("secret*")), [])
            finally:
                if pidfile.exists() and not done.exists():
                    os.killpg(int(pidfile.read_text()), SIGKILL)

    def test_success_preserves_arguments_without_broker_introspection(self):
        self.env["TPM2TOOLS_TCTI"] = "libtss2-tcti-tabrm.so.0"
        result = self.run_tool("/usr/bin/printf", "%s", "literal ; $(nothing)")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "literal ; $(nothing)")
        self.assertEqual(self.log.read_text(), "")

    def test_exit_status_is_preserved(self):
        result = self.run_tool("/bin/sh", "-c", "exit 23")
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(self.log.read_text(), "")

    def test_gate_deadline_is_shared_by_separate_tools(self):
        result = self.run_tool("--gate-deadline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.env["SIGNET_TPM_DEADLINE"] = result.stdout.strip()
        self.assertGreater(int(result.stdout), int(time.monotonic() * 1000))
        self.env["SIGNET_TPM_DEADLINE"] = str(int(time.monotonic() * 1000) + 250)
        started = time.monotonic()
        first = self.run_tool("/bin/sleep", "20")
        second = self.run_tool("/bin/sleep", "20")
        self.assertEqual(first.returncode, 124, first.stderr)
        self.assertEqual(second.returncode, 124, second.stderr)
        self.assertIn("gate deadline expired; tool not started", second.stderr)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_invalid_shared_deadline_never_launches_tool(self):
        for deadline in ("", "no", "-1", "+1", "18446744073709551616"):
            with self.subTest(deadline=deadline):
                self.env["SIGNET_TPM_DEADLINE"] = deadline
                result = self.run_tool("/bin/echo", "launched")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("deadline", result.stderr)

    def test_gate_returns_when_timed_out_child_keeps_diagnostics_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shmem = root / "shmem"
            shmem.mkdir()
            (shmem / "signet-measure.complete").touch(mode=0o600)
            pidfile = root / "tool.pid"
            for name, contents in {
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10; else exec /bin/cat "$@"; fi\n',
                "stat": '#!/bin/sh\necho "0 600"\n',
                "tpm2_readpublic": '#!/bin/sh\necho $$ >> "$TEST_TOOL_PID"\nsleep 20\n',
            }.items():
                path = root / name
                path.write_text(contents)
                path.chmod(0o755)
            (root / "signet-tpm").symlink_to(self.binary)
            gate = root / "gate"
            gate.write_text((REPO / "image/bin/signet-gate").read_text()
                            .replace("/dev/shmem/", str(shmem) + "/")
                            .replace("/data/signet/", str(root / "data") + "/"))
            env = dict(self.env, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       TEST_UNKILLABLE="1", TEST_TOOL_PID=str(pidfile))
            output = root / "output"
            with output.open("w") as stream:
                process = subprocess.Popen(["sh", str(gate), "/bin/true"], env=env,
                                           stdout=stream, stderr=stream)
                try:
                    self.assertEqual(process.wait(timeout=8), 1)
                    self.assertIn("TPM call failed", output.read_text())
                    self.assertFalse((shmem / "signet-key").exists())
                finally:
                    if pidfile.exists():
                        for pid in pidfile.read_text().splitlines():
                            os.killpg(int(pid), SIGKILL)
                    if process.poll() is None:
                        process.kill()
                        process.wait()

    def test_restart_preserves_broker_alias_configuration(self):
        self.env["TPM2TOOLS_TCTI"] = "libtss2-tcti-tabrm.so.0:/dev/custom-broker"
        result = self.run_tool("--restart-broker")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text(), "restart libtss2-tcti-tabrm.so.0:/dev/custom-broker\n")

    def test_restart_failure_is_fail_closed(self):
        self.env["TPM2TOOLS_TCTI"] = "tabrm"
        self.env["TEST_RESTART_FAIL"] = "1"
        result = self.run_tool("--restart-broker")
        self.assertNotEqual(result.returncode, 0)

    def test_restart_failure_terminates_launched_broker(self):
        self.env["TPM2TOOLS_TCTI"] = "tabrm"
        sentinel = self.root / "escaped-broker"
        sentinel.unlink(missing_ok=True)
        self.env["TEST_RESTART_FAIL_CHILD"] = "1"
        self.env["TEST_RESTART_SENTINEL"] = str(sentinel)
        result = self.run_tool("--restart-broker")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(sentinel.exists(), result.stderr)

    def test_actual_restart_readiness_error_terminates_foreground_broker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pidfile = root / "pid"
            sentinel = root / "escaped"
            broker = root / "tabrm"
            broker.write_text('#!/bin/sh\nprintf "%s" "$$" > "$TEST_RESTART_PID"\n'
                              'sleep 0.5\nprintf escaped > "$TEST_RESTART_SENTINEL"\n')
            broker.chmod(0o755)
            env = dict(self.env, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       TPM2TOOLS_TCTI="tabrm", TEST_RESTART_PID=str(pidfile),
                       TEST_RESTART_SENTINEL=str(sentinel))
            result = subprocess.run([str(self.restart_binary), "--restart-broker"],
                                    env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("broker readiness", result.stderr)
            self.assertTrue(pidfile.exists(), result.stderr)
            time.sleep(0.7)
            self.assertFalse(sentinel.exists(), result.stderr)

    def test_timeout_kills_descendant_holding_output_open(self):
        result = self.run_tool("/bin/sh", "-c", "sleep 20 & wait")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("/bin/sh", result.stderr)
        self.assertIn("watchdog expired", result.stderr)

    def test_restart_preparation_and_readiness_are_under_watchdog(self):
        self.env["TPM2TOOLS_TCTI"] = "tabrm"
        self.env["TEST_RESTART_STALL"] = "1"
        result = self.run_tool("--restart-broker")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("watchdog expired", result.stderr)

    def test_outer_timeout_cancels_nested_tool_group(self):
        for signal in ("TERM", "HUP", "INT"):
            with self.subTest(signal=signal):
                sentinel = self.root / "escaped-tool"
                sentinel.unlink(missing_ok=True)
                result = subprocess.run(
                    ["timeout", "-k", "1", "-s", signal, "0.2",
                     str(self.binary), "/bin/sh", "-c",
                     'trap "" TERM HUP INT; printf ready; sleep 0.5; '
                     'printf survived > "$1"', "sh", str(sentinel)],
                    env=self.env, capture_output=True, text=True, timeout=5
                )
                self.assertEqual(result.returncode, 124, result.stderr)
                self.assertEqual(result.stdout, "ready")
                self.assertFalse(sentinel.exists(), result.stderr)
                self.assertIn("cancelled by signal", result.stderr)

    def test_cancellation_during_group_handoff_kills_tool(self):
        self.env["TEST_CANCEL_LAUNCH"] = "1"
        sentinel = self.root / "launch-tool"
        sentinel.unlink(missing_ok=True)
        result = self.run_tool(
            "/bin/sh", "-c", 'sleep 0.5; printf survived > "$1"',
            "sh", str(sentinel)
        )
        self.assertEqual(result.returncode, 143, result.stderr)
        self.assertFalse(sentinel.exists(), result.stderr)
        self.assertIn("cancelled by signal", result.stderr)

    def test_timeout_bounds_reaping_after_kill(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.env["TEST_REAP_STALL"] = "1"
                if interrupted:
                    self.env["TEST_REAP_EINTR"] = "1"
                result = self.run_tool("/bin/sleep", "20")
                self.assertEqual(result.returncode, 124, result.stderr)
                self.assertIn("termination wait expired", result.stderr)

    def test_group_setup_failure_bounds_reaping_after_kill(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.env["TEST_GROUP_FAIL"] = "1"
                self.env["TEST_REAP_STALL"] = "1"
                if interrupted:
                    self.env["TEST_REAP_EINTR"] = "1"
                result = self.run_tool("/bin/true")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("process group", result.stderr)
                self.assertIn("termination wait expired", result.stderr)

    def test_default_configuration_is_direct_device(self):
        result = self.run_tool("/bin/sh", "-c", 'printf %s "$TPM2TOOLS_TCTI"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "device:/dev/tpm0")
        result = self.run_tool("--restart-broker")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.log.read_text(), "restart device:/dev/tpm0\n")

    def test_restart_rejects_extra_arguments(self):
        result = self.run_tool("--restart-broker", "unexpected")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.log.read_text(), "")

    def test_signal_exit_is_failure(self):
        result = self.run_tool("/bin/sh", "-c", "kill -TERM $$")
        self.assertEqual(result.returncode, 143, result.stderr)

    def test_missing_tool_reports_execution_error(self):
        result = self.run_tool("/missing/signet-tool")
        self.assertEqual(result.returncode, 127)
        self.assertIn("/missing/signet-tool", result.stderr)

    def test_usage_requires_tool(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


class DriverDeadlineTests(unittest.TestCase):
    def test_tis_and_crb_bound_the_whole_exchange_below_tool_watchdog(self):
        platform = r"""
static uint64_t ticks;
static uint32_t registers[1024];
uint64_t tpm_now_ms(void) { return ticks++; }
uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
volatile uint8_t *tpm_map(uint64_t phys, size_t len) {
    (void)phys; (void)len; return NULL;
}
void tpm_pause(void) {
PAUSE
}
int main(void) {
    struct tpm device = {.regs = (volatile uint8_t *)registers};
    uint8_t command[TPM_HEADER_SIZE] = {0}, response[TPM_BUFSIZE];
    size_t size = 0;
    int rc = TRANSMIT(&device, command, sizeof(command), response, sizeof(response), &size);
    if (rc != ETIMEDOUT || size != 0 || ticks > TPM_COMMAND_TIMEOUT_MS + 10) return 1;
    ticks = 0;
    device.deadline = 10;
    registers[REGISTER / 4] = 0;
    rc = WAIT;
    return rc != ETIMEDOUT || ticks > 15;
}
"""
        cases = {
            "tis": {
                "PAUSE": "registers[TIS_ACCESS / 4] |= ACCESS_VALID | ACCESS_ACTIVE;\n"
                         "if (!(registers[TIS_STS / 4] & STS_GO))\n"
                         "    registers[TIS_STS / 4] = (16 << 8) | STS_VALID | STS_COMMAND_READY;",
                "TRANSMIT": "tis_transmit", "REGISTER": "TIS_STS",
                "WAIT": "wait_sts(&device, STS_DATA_AVAIL, 1000)",
            },
            "crb": {
                "PAUSE": "registers[CRB_LOC_STS / 4] = LOC_STS_GRANTED;\n"
                         "registers[CRB_CTRL_REQ / 4] = 0;",
                "TRANSMIT": "crb_transmit", "REGISTER": "CRB_CTRL_START",
                "WAIT": "wait_reg(&device, CRB_CTRL_START, 1, 1, 1000)",
            },
        }
        for interface, replacements in cases.items():
            with self.subTest(interface=interface), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                body = platform
                for key, value in replacements.items():
                    body = body.replace(key, value)
                if interface == "crb":
                    body = body.replace(".regs = (volatile uint8_t *)registers",
                                        ".regs = (volatile uint8_t *)registers, "
                                        ".cmd_buf = (volatile uint8_t *)registers, "
                                        ".cmd_size = sizeof(registers)")
                source = root / "driver.c"
                source.write_text('#include "' + str(REPO / "src/devc-tpm" / f"{interface}.c")
                                  + '"\n' + body)
                binary = root / "driver"
                subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                                str(source), "-o", str(binary)], check=True,
                               capture_output=True, text=True)
                result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()

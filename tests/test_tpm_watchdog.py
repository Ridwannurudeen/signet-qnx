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
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10,11; else exec /bin/cat "$@"; fi\n',
                "stat": '#!/bin/sh\necho "0 600"\n',
                "tpm2_readpublic": '#!/bin/sh\nexit 0\n',
                "tpm2_startauthsession": '#!/bin/sh\necho "+ 0x03000000" >> "$SIGNET_TPM_HANDLES"\nwhile [ "$1" != -S ]; do shift; done\nprintf context > "$2"\n',
                "tpm2_policypcr": '#!/bin/sh\necho "+ 0x03000001" >> "$SIGNET_TPM_HANDLES"\n',
                "tpm2_unseal": '#!/bin/sh\nif [ ! -e "$TEST_UNSEAL_COUNT" ]; then touch "$TEST_UNSEAL_COUNT"; sleep 20; fi\nprintf 0123456789abcdef0123456789abcdef\n',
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
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10,11; else exec /bin/cat "$@"; fi\n',
                "stat": '#!/bin/sh\necho "0 600"\n',
                "tpm2_readpublic": '#!/bin/sh\nexit 0\n',
                "tpm2_startauthsession": '#!/bin/sh\necho "+ 0x03000000" >> "$SIGNET_TPM_HANDLES"\nwhile [ "$1" != -S ]; do shift; done\nprintf context > "$2"\n',
                "tpm2_policypcr": '#!/bin/sh\nexit 0\n',
                "tpm2_flushcontext": '#!/bin/sh\nexit 1\n',
                "tpm2_unseal": '#!/bin/sh\necho $$ > "$TEST_TOOL_PID"\nwhile [ ! -e "$TEST_RELEASE" ]; do sleep .01; done\nprintf 0123456789abcdef0123456789abcdef\necho $? > "$TEST_DONE"\n',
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
                "cat": '#!/bin/sh\nif [ "$1" = /system/etc/signet/pcrs ]; then echo sha256:8,9,10,11; else exec /bin/cat "$@"; fi\n',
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
    def test_ability_drop_rejects_both_error_conventions(self):
        source = (REPO / "src/devc-tpm/main.c").read_text()
        block = source[source.index("    unsigned deny ="):
                       source.index('    printf("devc-tpm: %s interface')]
        platform = r"""
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#define EOK 0
#define PROCMGR_AOP_DENY 0x100
#define PROCMGR_AOP_LOCK 0x200
#define PROCMGR_ADN_ROOT 0x400
#define PROCMGR_ADN_NONROOT 0x800
#define PROCMGR_AID_MEM_PHYS 1
#define PROCMGR_AID_IO 2
#define PROCMGR_AID_PATHSPACE 3
#define PROCMGR_AID_EOL 4
#define PROCMGR_AID_INTERRUPT 5
static int result, interrupt_result, interrupt_calls;
static unsigned interrupt_op;
static struct { int irq; } tpm;
static int procmgr_ability(int pid, unsigned ability, ...) {
    unsigned flags = PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK |
                     PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT;
    va_list args;
    va_start(args, ability);
    assert(pid == 0);
    errno = EACCES;
    if ((ability & 0xff) == PROCMGR_AID_INTERRUPT) {
        assert(va_arg(args, int) == PROCMGR_AID_EOL);
        va_end(args);
        interrupt_calls++;
        interrupt_op = ability & ~0xffU;
        return interrupt_result;
    }
    assert(ability == (flags | PROCMGR_AID_MEM_PHYS));
    assert(va_arg(args, unsigned) == (flags | PROCMGR_AID_IO));
    assert(va_arg(args, unsigned) == (flags | PROCMGR_AID_PATHSPACE));
    assert(va_arg(args, int) == PROCMGR_AID_EOL);
    va_end(args);
    return result;
}
static int drop(void) {
"""
        body = r"""
    return 0;
}
int main(void) {
    const unsigned deny = PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK |
                          PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT;
    const unsigned lock_only = PROCMGR_AOP_LOCK | PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT;
    result = EOK;
    interrupt_result = EOK;
    tpm.irq = -1;
    assert(drop() == 0 && interrupt_calls == 1 && interrupt_op == deny);
    tpm.irq = 5;
    assert(drop() == 0 && interrupt_calls == 2 && interrupt_op == lock_only);
    tpm.irq = -1;
    result = EPERM;
    assert(drop() == 1 && interrupt_calls == 2);
    result = -1;
    assert(drop() == 1 && interrupt_calls == 2);
    result = EOK;
    interrupt_result = EPERM;
    assert(drop() == 1 && interrupt_calls == 3);
    interrupt_result = -1;
    assert(drop() == 1 && interrupt_calls == 4);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "abilities.c"
            path.write_text(platform + block + body)
            binary = root / "abilities"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(path), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr.count("procmgr_ability:"), 4)

    def test_unblock_checks_kernel_state_before_replying(self):
        source = (REPO / "src/devc-tpm/main.c").read_text()
        callbacks = source[source.index("static int client_cancelled("):
                           source.index("static int tpm_write(")]
        platform = r"""
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#define _NTO_MI_UNBLOCK_REQ 0x100
#define _RESMGR_DEFAULT -1
#define _RESMGR_NOREPLY -2
typedef struct { int rcvid; } resmgr_context_t;
typedef struct { int unused; } io_pulse_t;
typedef struct { struct { void *attr; } hdr; } RESMGR_OCB_T;
struct _msg_info { unsigned flags; };
static int valid = 1, internal = _RESMGR_DEFAULT;
static unsigned flags;
static int MsgInfo(int rcvid, struct _msg_info *info) {
    assert(rcvid == 42);
    info->flags = flags;
    return valid ? 0 : -1;
}
static int iofunc_unblock(resmgr_context_t *ctp, void *attr) {
    (void)ctp; (void)attr; return internal;
}
"""
        body = r"""
int main(void) {
    resmgr_context_t ctp = {.rcvid = 42};
    io_pulse_t msg = {0};
    RESMGR_OCB_T ocb = {0};
    assert(!client_cancelled(&ctp));
    assert(tpm_unblock(&ctp, &msg, &ocb) == _RESMGR_NOREPLY);
    assert(tpm_unblock(&ctp, &msg, NULL) == _RESMGR_NOREPLY);
    flags = _NTO_MI_UNBLOCK_REQ;
    assert(client_cancelled(&ctp));
    assert(tpm_unblock(&ctp, &msg, &ocb) == EINTR);
    assert(tpm_unblock(&ctp, &msg, NULL) == EINTR);
    valid = 0;
    assert(client_cancelled(&ctp));
    assert(tpm_unblock(&ctp, &msg, &ocb) == _RESMGR_NOREPLY);
    internal = _RESMGR_NOREPLY;
    assert(tpm_unblock(&ctp, &msg, &ocb) == _RESMGR_NOREPLY);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "unblock.c"
            path.write_text(platform + callbacks + body)
            binary = root / "unblock"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(path), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_crb_cancel_and_subsequent_command_do_not_overlap(self):
        platform = r"""
#include <assert.h>
static uint32_t page[1024];
static uint8_t command_page[TPM_BUFSIZE], response_page[TPM_BUFSIZE];
static int cancelled, finish;
static uint64_t ticks;
uint64_t tpm_now_ms(void) { return ticks++; }
uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
volatile uint8_t *tpm_map(uint64_t phys, size_t len) {
    (void)phys; (void)len; return NULL;
}
void tpm_pause(void) {
    page[CRB_CTRL_REQ / 4] = 0;
    if (page[CRB_CTRL_START / 4] & 1) {
        if (finish) page[CRB_CTRL_START / 4] = 0;
        else cancelled = 1;
    }
}
static int cancellation(void *arg) { (void)arg; return cancelled; }
int main(void) {
    struct tpm t = {.regs = (volatile uint8_t *)page, .cmd_buf = command_page,
                    .rsp_buf = response_page, .cmd_size = sizeof(command_page),
                    .rsp_size = sizeof(response_page), .cancelled = cancellation};
    page[CRB_LOC_STS / 4] = LOC_STS_GRANTED;
    uint8_t cmd[TPM_HEADER_SIZE] = {0}, rsp[TPM_BUFSIZE];
    size_t len = 55;
    assert(crb_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EINTR);
    assert(len == 0 && page[CRB_CTRL_CANCEL / 4] == 1);
    assert(page[CRB_LOC_CTRL / 4] == LOC_CTRL_RELINQUISH);
    cancelled = 0;
    assert(crb_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EBUSY);
    assert(len == 0 && page[CRB_CTRL_CANCEL / 4] == 1);
    page[CRB_CTRL_START / 4] = 0;
    response_page[5] = TPM_HEADER_SIZE;
    finish = 1;
    assert(crb_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == 0);
    assert(len == TPM_HEADER_SIZE && page[CRB_CTRL_CANCEL / 4] == 0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "crb.c"
            path.write_text('#include "' + str(REPO / "src/devc-tpm/crb.c") +
                            '"\n' + platform)
            binary = root / "crb"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(path), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_crb_cancel_waits_for_the_abort_and_clears_cancel(self):
        platform = r"""
#include <assert.h>
static uint32_t page[1024];
static uint8_t command_page[TPM_BUFSIZE], response_page[TPM_BUFSIZE];
static int cancelled, finish, settle, pauses_after_cancel;
static uint64_t ticks;
uint64_t tpm_now_ms(void) { return ticks++; }
uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
volatile uint8_t *tpm_map(uint64_t phys, size_t len) {
    (void)phys; (void)len; return NULL;
}
/* The TPM takes `settle` polls to abort after Cancel is set; the client leaves first. */
void tpm_pause(void) {
    page[CRB_CTRL_REQ / 4] = 0;
    if (!(page[CRB_CTRL_START / 4] & 1)) return;
    if (finish) { page[CRB_CTRL_START / 4] = 0; return; }
    if (!cancelled) { cancelled = 1; return; }
    if (page[CRB_CTRL_CANCEL / 4] == 1) {
        pauses_after_cancel++;
        if (--settle <= 0) page[CRB_CTRL_START / 4] = 0;
    }
}
static int cancellation(void *arg) { (void)arg; return cancelled; }
int main(void) {
    struct tpm t = {.regs = (volatile uint8_t *)page, .cmd_buf = command_page,
                    .rsp_buf = response_page, .cmd_size = sizeof(command_page),
                    .rsp_size = sizeof(response_page), .cancelled = cancellation};
    page[CRB_LOC_STS / 4] = LOC_STS_GRANTED;
    uint8_t cmd[TPM_HEADER_SIZE] = {0}, rsp[TPM_BUFSIZE];
    size_t len = 55;
    settle = 3;
    assert(crb_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EINTR);
    assert(len == 0);
    /* Start cleared before the function returned, and only then was Cancel cleared. */
    assert(pauses_after_cancel == 3);
    assert(!(page[CRB_CTRL_START / 4] & 1) && page[CRB_CTRL_CANCEL / 4] == 0);
    assert(page[CRB_CTRL_REQ / 4] == CTRL_REQ_GO_IDLE);
    assert(page[CRB_LOC_CTRL / 4] == LOC_CTRL_RELINQUISH);
    /* The recovery command from the same client runs instead of meeting EBUSY. */
    cancelled = 0;
    finish = 1;
    response_page[5] = TPM_HEADER_SIZE;
    assert(crb_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == 0);
    assert(len == TPM_HEADER_SIZE && page[CRB_CTRL_CANCEL / 4] == 0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "crb.c"
            path.write_text('#include "' + str(REPO / "src/devc-tpm/crb.c") +
                            '"\n' + platform)
            binary = root / "crb"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(path), "-o", str(binary)], check=True,
                           capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_tis_mock_register_page(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "tis-driver"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            str(REPO / "tests/test_tis_driver.c"), "-o", str(binary)],
                           check=True, capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("TIS register tests passed", result.stdout)

    def test_irq_probe_activation_and_polling_fallback(self):
        header = r"""
#include <stdint.h>
#include <time.h>
#define _NTO_INTR_FLAGS_NO_UNMASK 1
#define _NTO_INTR_WAIT_FLAGS_UNMASK 2
#define _NTO_TIMEOUT_INTR 4
int InterruptAttachThread(int intr, unsigned flags);
int InterruptDetach(int id);
int InterruptWait(int flags, const uint64_t *timeout);
int TimerTimeout(clockid_t id, uint32_t flags, const void *event,
                 const uint64_t *ns, uint64_t *old);
"""
        platform = r"""
#include <assert.h>
static uint32_t page[1024];
static int attach_error, wait_error, timer_error, detached, waited, attached, stuck_expect;
static uint32_t int_bits = INT_DATA_AVAIL;
static uint64_t ticks;
uint64_t tpm_now_ms(void) { return ticks++; }
void tpm_pause(void) {
    assert(!attached);
    ((uint8_t *)page)[TIS_ACCESS] = ACCESS_VALID | ACCESS_ACTIVE;
}
uint32_t tpm_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
int InterruptAttachThread(int intr, unsigned flags) {
    assert(intr == 5 && flags == _NTO_INTR_FLAGS_NO_UNMASK);
    assert(!attached);
    if (attach_error) { errno = ENOSYS; return -1; }
    attached = 1;
    return 12;
}
int InterruptDetach(int id) {
    assert(id == 12 && attached);
    attached = 0;
    detached++;
    return 0;
}
int TimerTimeout(clockid_t id, uint32_t flags, const void *event,
                 const uint64_t *ns, uint64_t *old) {
    assert(id == CLOCK_MONOTONIC && flags == _NTO_TIMEOUT_INTR);
    assert(event == NULL && old == NULL && *ns > 0 && *ns <= 10000000);
    if (timer_error) { errno = EINVAL; return -1; }
    return 0;
}
int InterruptWait(int flags, const uint64_t *timeout) {
    assert(flags == _NTO_INTR_WAIT_FLAGS_UNMASK && timeout == NULL);
    assert(attached);
    waited++;
    page[TIS_STS / 4] = (16 << 8) | STS_VALID | STS_DATA_AVAIL | (stuck_expect ? STS_EXPECT : 0);
    if (wait_error) { errno = wait_error; return -1; }
    page[TIS_INT_STATUS / 4] = int_bits;
    return 0;
}
static int cancel(void *arg) { (void)arg; return 1; }
int main(void) {
    struct tpm t = {.regs = (volatile uint8_t *)page, .irq = 5, .irq_id = -1};
    page[TIS_INTF_CAPS / 4] = INT_DATA_AVAIL | INT_STS_VALID;
    page[TIS_INT_ENABLE / 4] = 0x18;
    irq_setup(&t);
    assert(t.irq_id == 12 && t.irq_tested);
    assert(((uint8_t *)page)[TIS_INT_VECTOR] == 5);
    assert(page[TIS_INT_ENABLE / 4] == (INT_GLOBAL | INT_DATA_AVAIL | INT_STS_VALID | 0x18));
    t.deadline = 100;
    assert(wait_sts(&t, STS_VALID | STS_DATA_AVAIL, 50) == 0);
    assert(t.irq_seen && waited == 1);
    t.cancelled = cancel;
    page[TIS_STS / 4] = 0;
    assert(wait_sts(&t, STS_DATA_AVAIL, 50) == EINTR && waited == 1);
    t.cancelled = NULL;
    wait_error = ETIMEDOUT;
    irq_wait(&t, ticks + 20);
    assert(t.irq_id == 12);
    t.irq_seen = 0;
    irq_wait(&t, ticks + 20);
    assert(t.irq_id == 12 && detached == 0);
    wait_error = 0;
    irq_wait(&t, ticks + 20);
    assert(t.irq_seen && t.irq_id == 12);
    irq_detach(&t);
    assert(t.irq_id == -1 && detached == 1 && !attached);
    assert(!(page[TIS_INT_ENABLE / 4] & INT_GLOBAL));
    attach_error = 1;
    irq_setup(&t);
    assert(t.irq_id == -1 && detached == 1);
    attach_error = 0;
    page[TIS_INTF_CAPS / 4] = 0;
    irq_setup(&t);
    assert(t.irq_id == -1 && detached == 2);
    page[TIS_INTF_CAPS / 4] = INT_DATA_AVAIL;
    irq_setup(&t);
    wait_error = EIO;
    irq_wait(&t, ticks + 20);
    assert(t.irq_id == -1 && detached == 3);
    irq_setup(&t);
    timer_error = 1;
    irq_wait(&t, ticks + 20);
    assert(t.irq_id == -1 && detached == 4);
    timer_error = 0;
    wait_error = 0;
    t.irq_disabled = 0;
    t.irq_seen = 0;
    uint8_t cmd[TPM_HEADER_SIZE] = {0}, rsp[TPM_BUFSIZE];
    size_t len;
    assert(tis_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EIO);
    assert(t.irq_seen && !attached && t.irq_id == -1 && detached == 5);
    t.irq_seen = 0;
    wait_error = ETIMEDOUT;
    assert(tis_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EIO);
    assert(t.irq_disabled && !attached && t.irq_id == -1 && detached == 6);

    /* A status-valid interrupt alone does not show that the data interrupt arrives. */
    t.irq_disabled = 0;
    t.irq_seen = 0;
    wait_error = 0;
    int_bits = INT_STS_VALID;
    irq_setup(&t);
    assert(t.irq_id == 12 && t.irq_enabled);
    irq_wait(&t, ticks + 20);
    assert(!t.irq_seen && t.irq_id == 12);
    int_bits = INT_DATA_AVAIL;
    irq_wait(&t, ticks + 20);
    assert(t.irq_seen);
    irq_detach(&t);
    assert(!t.irq_enabled);
    /* A command that fails before the TPM starts it does not disable interrupts. */
    t.irq_seen = 0;
    int_bits = INT_STS_VALID;
    stuck_expect = 1;
    assert(tis_transmit(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len) == EIO);
    assert(!t.irq_go && !t.irq_disabled && !t.irq_seen && !attached && t.irq_id == -1);
    stuck_expect = 0;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sys").mkdir()
            (root / "sys/neutrino.h").write_text(header)
            source = root / "irq.c"
            source.write_text('#define __QNXNTO__ 1\n#include "' +
                              str(REPO / "src/devc-tpm/tis.c") + '"\n' + platform)
            binary = root / "irq"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            "-I", str(root), str(source), "-o", str(binary)],
                           check=True, capture_output=True, text=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("IRQ 5 active", result.stderr)
            self.assertIn("probe received no interrupt; using polling", result.stderr)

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
    if (rc != ETIMEDOUT || size != 0 || ticks > TPM_COMMAND_TIMEOUT_MS + SLACK) return 1;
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
                "WAIT": "wait_sts(&device, STS_DATA_AVAIL, 1000)", "SLACK": "10",
            },
            "crb": {
                "PAUSE": "registers[CRB_LOC_STS / 4] = LOC_STS_GRANTED;\n"
                         "registers[CRB_CTRL_REQ / 4] = 0;",
                "TRANSMIT": "crb_transmit", "REGISTER": "CRB_CTRL_START",
                "WAIT": "wait_reg(&device, CRB_CTRL_START, 1, 1, 1000)",
                # The abort wait after the deadline stays well inside the tool watchdog.
                "SLACK": "TIMEOUT_CANCEL_MS + 10",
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

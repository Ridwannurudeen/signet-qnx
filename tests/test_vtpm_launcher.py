import contextlib
import errno
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import tempfile
import termios
import time
from types import SimpleNamespace
import unittest
from unittest import mock


REPO = Path(__file__).resolve().parents[1]
HELPER = REPO / "host/vtpm-process.py"
CHILD = r'''
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t stopped;
static volatile sig_atomic_t threaded;
static const char *thread_pidfile;
static void stop(int sig) { (void)sig; stopped = 1; }
static void thread_signal(int sig) { (void)sig; threaded = 1; }
static void acknowledge(pid_t pid) {
    char message[64];
    int amount = snprintf(message, sizeof(message), "%ld\n", (long)pid);
    if (write(atoi(getenv("SIGNET_TEST_ACK_FD")), message, (size_t)amount) != amount) _exit(2);
}
static void *worker(void *unused) {
    (void)unused;
    char byte;
    acknowledge(getpid());
    if (read(atoi(getenv("SIGNET_TEST_GATE_FD")), &byte, 1) != 1) _exit(2);
    if (thread_pidfile) unlink(thread_pidfile);
    _exit(0);
}
static void hold_thread(const char *pidfile) {
    pthread_t thread;
    thread_pidfile = pidfile;
    if (pthread_create(&thread, NULL, worker, NULL)) exit(2);
    pthread_exit(NULL);
}
static void record(const char *marker, const char *suffix) {
    char name[4096];
    if (!marker) return;
    if (snprintf(name, sizeof(name), "%s%s", marker, suffix) < 0) exit(2);
    FILE *file = fopen(name, "w");
    if (!file) exit(2);
    fprintf(file, "%ld\n", (long)getpid());
    fclose(file);
}
int main(int argc, char **argv) {
    const char *path = NULL, *mode = "normal", *marker = getenv("SIGNET_TEST_MARKER");
    const char *diskpath = NULL;
    for (int i = 1; i + 1 < argc; ++i) {
        if (!strcmp(argv[i], "--pid")) path = argv[i + 1] + 5;
        if (!strcmp(argv[i], "-pidfile")) path = argv[i + 1];
        if (!strcmp(argv[i], "--mode")) mode = argv[i + 1];
        if (!strcmp(argv[i], "--marker")) marker = argv[i + 1];
        if (!strcmp(argv[i], "--disk")) {
            diskpath = argv[i + 1];
        }
        if (!strcmp(argv[i], "-drive")) {
            char *disk = strdup(argv[i + 1] + 5);
            char *end = strchr(disk, ',');
            if (end) *end = 0;
            diskpath = disk;
        }
    }
    if (!path) return 2;
    if (getenv("SIGNET_TEST_SIBLING")) {
        signal(SIGTERM, stop);
        record(marker, ".sibling");
        char message[64];
        int amount = snprintf(message, sizeof(message), "%ld\n", (long)getpid());
        if (write(atoi(getenv("SIGNET_TEST_ACK_FD")), message, (size_t)amount) != amount) return 2;
        while (!stopped) usleep(10000);
        return 0;
    }
    if (!strcmp(path, "output/qemu.pid") && getenv("SIGNET_TEST_QEMU_EARLY")) mode = "early";
    if (!strcmp(mode, "early")) return 1;
    int peer = !strcmp(path, "output/qemu.pid") && getenv("SIGNET_TEST_QEMU_PEER");
    int qemu = !strncmp(mode, "qemu", 4), swtpm = !strncmp(mode, "swtpm", 5);
    int pipefd[2] = {-1, -1};
    if ((qemu || swtpm) && pipe(pipefd)) return 2;
    record(marker, ".launcher");
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid) {
        if (swtpm) {
            char byte;
            if (strncmp(mode, "swtpm-zombie", 12)) {
                int status;
                while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return 2;
                if (!WIFEXITED(status) || WEXITSTATUS(status)) return 2;
                acknowledge(pid);
            }
            if (!strcmp(mode, "swtpm-zombie-late")) signal(SIGTERM, stop);
            return read(atoi(getenv("SIGNET_TEST_PARENT_GATE_FD")), &byte, 1) == 1 ? 0 : 2;
        }
        if (!qemu) return !strcmp(mode, "partial") ? 1 : 0;
        char result;
        close(pipefd[1]);
        int ready = read(pipefd[0], &result, 1) == 1 && !result;
        if (!strcmp(mode, "qemu-validation")) {
            char release[4096];
            if (snprintf(release, sizeof(release), "%s.release", marker) < 0) return 2;
            while (access(release, F_OK)) usleep(1000);
        }
        return ready ? 0 : 1;
    }
    if (qemu || swtpm) {
        if (qemu) close(pipefd[0]);
        if (setsid() < 0) return 2;
        record(marker, ".middle");
        if (swtpm) acknowledge(getpid());
        if (!strcmp(mode, "qemu-orphan")) {
            signal(SIGTERM, stop);
            while (!stopped) usleep(10000);
        }
        pid = fork();
        if (pid < 0) return 2;
        if (pid) {
            if (swtpm) {
                char byte;
                close(pipefd[1]);
                if (read(pipefd[0], &byte, 1) != 1) return 2;
                if (!strcmp(mode, "swtpm-pending")) hold_thread(NULL);
            }
            if (!strcmp(mode, "qemu-inverse")) hold_thread(NULL);
            return 0;
        }
        stopped = 0;
        if (swtpm) {
            char byte;
            close(pipefd[0]);
            if (read(atoi(getenv("SIGNET_TEST_GATE_FD")), &byte, 1) != 1) return 2;
        }
    }
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    if (diskpath && open(diskpath, O_RDONLY) < 0) return 2;
    if (!peer) record(marker, "");
    if (!strcmp(mode, "qemu-two") || !strcmp(mode, "qemu-foreign")) {
        pid = fork();
        if (pid < 0) return 2;
        if (!pid) {
            record(marker, ".second");
            if (!strcmp(mode, "qemu-foreign")) execl("/bin/sleep", "sleep", "60", (char *)NULL);
            signal(SIGTERM, stop);
            while (!stopped) usleep(10000);
            return 0;
        }
    }
    if (!strcmp(mode, "ignore")) signal(SIGTERM, SIG_IGN);
    else signal(SIGTERM, stop);
    signal(SIGUSR1, thread_signal);
    if (getenv("SIGNET_TEST_DELAY_PID") || !strcmp(mode, "qemu-wait")) usleep(1000000);
    if (strcmp(mode, "missing")) {
        FILE *file = fopen(path, "w");
        if (!file) return 2;
        fprintf(file, "%ld\n", (long)getpid());
        fclose(file);
    }
    if ((qemu || swtpm) && strcmp(mode, "qemu-orphan")) {
        char result = 0;
        if (write(pipefd[1], &result, 1) != 1) return 2;
        close(pipefd[1]);
    }
    while (!stopped) {
        if (threaded) hold_thread(path);
        if (!strcmp(mode, "exec")) {
            char trigger[4096];
            if (snprintf(trigger, sizeof(trigger), "%s.exec", path) < 0) return 2;
            if (!access(trigger, F_OK)) execl("/bin/sleep", "sleep", "60", (char *)NULL);
        }
        usleep(10000);
    }
    if (!strcmp(mode, "unlink-wait")) {
        unlink(path);
        usleep(1000000);
        return 0;
    }
    if (peer && marker) {
        FILE *peer_file = fopen(marker, "r");
        if (peer_file) {
            long peer_pid = 0;
            if (fscanf(peer_file, "%ld", &peer_pid) == 1 && peer_pid > 0)
                kill((pid_t)peer_pid, SIGTERM);
            fclose(peer_file);
        }
    }
    if (strcmp(mode, "retain")) unlink(path);
    return !strcmp(mode, "nonzero") ? 1 : 0;
}
'''

EXIT_DRIVER = r'''
import importlib.util
from pathlib import Path
import signal
import sys
from unittest import mock

spec = importlib.util.spec_from_file_location("vtpm_process", sys.argv[1])
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
phase, point, marker, pidfile, executable, disk = sys.argv[2:]
original = None
current = None
cleanup = False
injected = False
polls = 0
real_init = helper.Process.__init__
real_check = helper.Process.check
real_stop = helper.Process.stop
real_exited = helper.Process.exited
real_stat = Path.stat
real_read = Path.read_bytes

def initialize(self, *args):
    global original
    real_init(self, *args)
    if original is None:
        original = self.pid

def depart(self):
    global injected
    injected = True
    if phase == "startup":
        Path(marker + ".release").touch()
    else:
        signal.pidfd_send_signal(self.fd, signal.SIGTERM)
    assert real_exited(self, 2), "controlled child did not depart"
    print("injected " + phase + " " + point, file=sys.stderr, flush=True)

def check(self):
    global current, polls
    active = not injected and ((phase == "startup" and self.pid == original) or cleanup)
    current = self if active else None
    polls = 0
    try:
        result = real_check(self)
    finally:
        current = None
    if phase == "cleanup" and self.pid == original:
        Path(marker + ".release").touch()
        assert real_exited(self, 2)
    return result

def stop(self):
    global cleanup
    cleanup = True
    return real_stop(self)

def stat(path, *args, **kwargs):
    if current and point == "missing-exe" and path == current.proc / "exe":
        depart(current)
    return real_stat(path, *args, **kwargs)

def read(path):
    if current and point == "empty-cmdline" and path == current.proc / "cmdline":
        depart(current)
        data = real_read(path)
        assert data == b"", data
        return data
    return real_read(path)

def exited(self, timeout=0):
    global polls
    if self is current and point == "final-poll" and not injected:
        polls += 1
        if polls == 2:
            depart(self)
    return real_exited(self, timeout)

command = [executable, "--pid", "file=" + pidfile, "--mode", "qemu-validation",
           "--marker", marker, "--disk", disk]
with mock.patch.object(helper.Process, "__init__", initialize), \
     mock.patch.object(helper.Process, "check", check), \
     mock.patch.object(helper.Process, "stop", stop), \
     mock.patch.object(helper.Process, "exited", exited), \
     mock.patch.object(Path, "stat", stat), mock.patch.object(Path, "read_bytes", read):
    result = helper.supervise(Path(pidfile), command, 2, Path(disk))
assert injected, "identity-validation interleaving was not exercised"
raise SystemExit(result)
'''

INVERSE_DRIVER = r'''
import importlib.util
import os
from pathlib import Path
import select
import signal
import sys
import time
from unittest import mock

spec = importlib.util.spec_from_file_location("vtpm_process", sys.argv[1])
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
phase, point, held, marker, pidfile, executable, disk = sys.argv[2:9]
early_diagnostic = sys.argv[9:] == ["early-diagnostic"]
held = held == "yes"
timeout = 0.5 if held else 2
gate_r, gate_w = os.pipe()
ack_r, ack_w = os.pipe()
target_pid = None
target = None
control_fd = None
sibling_fd = None
sibling = None
current = None
observed = False
false_poll = False
released = False
resolved = False
clock_armed = False
phase_start = None
first_error_time = None
pidfile_identity = None
pidfile_content = None
real_check = helper.Process.check
real_stop = helper.Process.stop
real_exited = helper.Process.exited
real_stat = Path.stat
real_read = Path.read_bytes
real_popen = helper.subprocess.Popen
real_signal = signal.pidfd_send_signal
real_print = print
real_monotonic = time.monotonic
real_select = select.select
mode = "qemu-inverse" if phase == "startup" else "qemu"
command = [executable, "--pid", "file=" + pidfile, "--mode", mode,
           "--marker", marker, "--disk", disk]
env = dict(os.environ, SIGNET_TEST_GATE_FD=str(gate_r), SIGNET_TEST_ACK_FD=str(ack_w))

def ack():
    data = b""
    deadline = time.monotonic() + 2
    while not data.endswith(b"\n"):
        assert select.select([ack_r], [], [], max(0, deadline - time.monotonic()))[0]
        data += os.read(ack_r, 1)
    return int(data)

def torn_down(pid):
    deadline = time.monotonic() + 2
    while True:
        try:
            real_stat(Path(f"/proc/{pid}/exe"))
        except FileNotFoundError:
            return
        assert time.monotonic() < deadline, "main thread did not exit"

def popen(args, *extra, **options):
    global clock_armed
    child = real_popen(args, *extra, **dict(options, env=env, pass_fds=(gate_r, ack_w)))
    if phase == "startup":
        clock_armed = True
    return child

def select_ready(readers, *args):
    global clock_armed
    result = real_select(readers, *args)
    if phase == "cleanup" and sys.stdin in readers and result[0] == [sys.stdin]:
        clock_armed = True
    return result

def monotonic():
    global clock_armed, phase_start
    now = real_monotonic()
    if clock_armed and phase_start is None:
        phase_start = now
        clock_armed = False
    return now

def check(self):
    global target_pid, target, control_fd, current, sibling_fd
    if phase == "startup" and target_pid is None:
        target_pid = ack()
        torn_down(target_pid)
        if held:
            deadline = time.monotonic() + 2
            while not Path(marker).exists() or not Path(pidfile).exists():
                assert time.monotonic() < deadline
            sibling_fd = os.pidfd_open(int(Path(marker).read_text()))
    if self.pid == target_pid and target is None:
        target = self
        control_fd = os.dup(self.fd)
    current = self if self is target else None
    try:
        return real_check(self)
    finally:
        current = None

def stop(self):
    global target_pid, target, control_fd, sibling, sibling_fd
    global pidfile_identity, pidfile_content
    if phase == "cleanup" and target is None:
        pidfile_identity = Path(pidfile).stat()
        pidfile_content = Path(pidfile).read_bytes()
        if held:
            sibling = real_popen(command, env=dict(env, SIGNET_TEST_SIBLING="yes"),
                                 pass_fds=(gate_r, ack_w))
            assert ack() == sibling.pid
            sibling_fd = os.pidfd_open(sibling.pid)
        target_pid = self.pid
        target = self
        control_fd = os.dup(self.fd)
        real_signal(self.fd, signal.SIGUSR1)
        assert ack() == self.pid
        torn_down(self.pid)
    return real_stop(self)

def stat(path, *args, **kwargs):
    global observed
    if current and path == current.proc / "exe":
        if point == "empty-cmdline":
            return current.executable  # exe identity read before main-thread teardown
        try:
            return real_stat(path, *args, **kwargs)
        except FileNotFoundError:
            observed = True
            raise
    return real_stat(path, *args, **kwargs)

def read(path):
    global observed
    data = real_read(path)
    if current and path == current.proc / "cmdline" and point == "empty-cmdline":
        assert data == b""
        observed = True
    return data

def exited(self, timeout=0):
    global false_poll, released, resolved
    result = real_exited(self, timeout)
    if self is target and observed:
        if not result:
            if not false_poll:
                real_print("post-error same pidfd false", file=sys.stderr, flush=True)
                if early_diagnostic:
                    assert held and self.pending is not None
                    print(f"vtpm-process: {self.pending}", file=sys.stderr, flush=True)
            false_poll = True
            if not held and not released:
                os.write(gate_w, b"x")
                released = True
        elif false_poll and released:
            resolved = True
    return result

def send(fd, number, *args):
    assert not (target and fd == target.fd and observed), "unresolved actor was signaled"
    return real_signal(fd, number, *args)

def output(*args, **kwargs):
    global first_error_time
    if (first_error_time is None and target and target.pending is not None
            and args == (f"vtpm-process: {target.pending}",)):
        first_error_time = real_monotonic()
    if args == ("ready",) and phase == "startup":
        assert resolved and not held, "published with unsettled ownership"
    if held and args and "daemon left pidfile after exit" in str(args[0]):
        assert select.select([control_fd], [], [], 0)[0], "unresolved actor classified as exited"
    return real_print(*args, **kwargs)

try:
    with mock.patch.object(helper.Process, "check", check), \
         mock.patch.object(helper.Process, "stop", stop), \
         mock.patch.object(helper.Process, "exited", exited), \
         mock.patch.object(Path, "stat", stat), mock.patch.object(Path, "read_bytes", read), \
         mock.patch.object(helper.subprocess, "Popen", popen), \
         mock.patch.object(helper.signal, "pidfd_send_signal", send), \
         mock.patch.object(helper.time, "monotonic", monotonic), \
         mock.patch.object(helper.select, "select", select_ready), \
         mock.patch("builtins.print", output):
        result = helper.supervise(Path(pidfile), command, timeout, Path(disk))
    assert observed and false_poll, "inverse-order boundary not exercised"
    if held:
        assert result == 1
        assert not select.select([control_fd], [], [], 0)[0]
        assert select.select([sibling_fd], [], [], 0)[0], "verified sibling was not cleaned"
        assert Path(pidfile).exists() == (phase == "cleanup"), "pidfile retention violated"
        if phase == "cleanup":
            assert os.path.samestat(pidfile_identity, Path(pidfile).stat())
            assert Path(pidfile).read_bytes() == pidfile_content
        assert phase_start is not None and first_error_time is not None
        deadline = phase_start + timeout
        assert real_monotonic() >= deadline
        real_print("helper returned after phase deadline", file=sys.stderr)
        real_print(f"first pending diagnostic minus phase deadline: {first_error_time - deadline:.9f}",
                   file=sys.stderr)
        assert first_error_time >= deadline, "first pending diagnostic preceded phase deadline"
        real_print("deadline retained actor; verified sibling exited", file=sys.stderr)
    else:
        assert result == 0 and resolved, "departure did not settle on same pidfd"
        assert not Path(pidfile).exists()
        real_print("same pidfd true after barrier release", file=sys.stderr)
finally:
    if not released:
        os.write(gate_w, b"x")
    if control_fd is not None:
        assert select.select([control_fd], [], [], 2)[0]
        os.close(control_fd)
    if sibling_fd is not None:
        if not select.select([sibling_fd], [], [], 0)[0]:
            real_signal(sibling_fd, signal.SIGTERM)
            assert select.select([sibling_fd], [], [], 2)[0]
        os.close(sibling_fd)
    if sibling is not None:
        sibling.wait(timeout=2)
    for fd in (gate_r, gate_w, ack_r, ack_w):
        os.close(fd)
'''


SWTPM_DRIVER = r'''
import contextlib
import importlib.util
import os
from pathlib import Path
import select
import signal
import sys
import time
from unittest import mock

spec = importlib.util.spec_from_file_location("vtpm_process", sys.argv[1])
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
mode, marker, pidfile, executable, disk = sys.argv[2:]
child_mode = {"swtpm-pending-retry": "swtpm-pending",
              "swtpm-rebind-admitted": "swtpm-pending",
              "swtpm-rebind-zombie": "swtpm-zombie"}.get(mode, mode)
gate_r, gate_w = os.pipe()
parent_r, parent_w = os.pipe()
ack_r, ack_w = os.pipe()
middle_pid = None
middle = None
tracked = False
released = False
parent_released = False
false_poll = False
settled = False
echild = 0
collected = False
cleanup = False
late_reap = False
original_pid = None
original = None
controls = {}
admitted = {}
closed_attempts = set()
checked = set()
waited = set()
signaled = set()
latest = {}
discarded = None
negative_checked = False
real_init = helper.Process.__init__
real_check = helper.Process.check
real_stop = helper.Process.stop
real_exited = helper.Process.exited
real_waitid = os.waitid
real_popen = helper.subprocess.Popen
real_signal = signal.pidfd_send_signal
real_print = print
real_read_text = Path.read_text
command = [executable, "--pid", "file=" + pidfile, "--mode", child_mode,
           "--marker", marker, "--disk", disk]
env = dict(os.environ, SIGNET_TEST_GATE_FD=str(gate_r), SIGNET_TEST_ACK_FD=str(ack_w),
           SIGNET_TEST_PARENT_GATE_FD=str(parent_r))

def ack():
    data = b""
    deadline = time.monotonic() + 2
    while not data.endswith(b"\n"):
        assert select.select([ack_r], [], [], max(0, deadline - time.monotonic()))[0]
        data += os.read(ack_r, 1)
    return int(data)

def popen(args, *extra, **options):
    global middle_pid, original_pid
    child = real_popen(args, *extra,
                       **dict(options, env=env, pass_fds=(gate_r, parent_r, ack_w)))
    middle_pid = ack()
    original_pid = child.pid
    return child

def raw_closed(self):
    closed_attempts.add(self)  # Registered before real_init: runs after its real os.close.

def initialize(self, stack, *args):
    global original
    previous = latest.get(args[0])
    retry_allowed = previous is None or (previous not in admitted.values() and previous in closed_attempts)
    stack.callback(raw_closed, self)
    real_init(self, stack, *args)
    controls[self] = os.dup(self.fd)
    assert (self.pid in (original_pid, middle_pid)
            or (Path(marker).exists() and int(real_read_text(Path(marker))) == self.pid)), "unexpected fixture actor"
    if self.pid not in (original_pid, middle_pid) and not real_exited(self):
        assert os.path.samestat(Path(executable).stat(), (self.proc / "exe").stat())
    assert retry_allowed, "rebound an admitted or unclosed fixture identity"
    latest[self.pid] = self
    if self.pid == original_pid:
        assert original is None, "rebound Popen's original identity"
        original = self
        admitted[self.pid] = self

def reject_admitted_rebind(self):
    global negative_checked
    assert admitted[self.pid] is self
    try:
        with contextlib.ExitStack() as stack:
            helper.Process(stack, self.pid, self.executable, self.command, None)
    except AssertionError as error:
        assert str(error) == "rebound an admitted or unclosed fixture identity", str(error)
        negative_checked = True
        real_print("observer rejected admitted rebind", file=sys.stderr)
    else:
        raise AssertionError("observer accepted a second admitted binding")

def check(self):
    global tracked, released, middle
    assert self is not discarded, "discarded provisional received an owned check"
    assert admitted.setdefault(self.pid, self) is self, "owned identity changed"
    checked.add(self)
    if self.pid == middle_pid:
        assert middle is None or middle is self, "middle admission changed"
        middle = self
    if self is middle and not tracked:
        tracked = True
        assert real_check(self) is True, "middle not verified before final readiness"
        if mode == "swtpm-rebind-admitted":
            reject_admitted_rebind(self)
        os.write(gate_w, b"r")
        if child_mode == "swtpm-pending":
            assert ack() == self.pid
            deadline = time.monotonic() + 2
            while True:
                try:
                    (self.proc / "exe").stat()
                except FileNotFoundError:
                    break
                assert time.monotonic() < deadline, "middle leader did not tear down"
        else:
            released = True
            assert real_exited(self, 2), "middle did not exit after final readiness"
    return real_check(self)

def exited(self, timeout=0):
    global false_poll, released, settled, parent_released
    result = real_exited(self, timeout)
    if self.pid == original_pid and late_reap and not parent_released:
        assert not result, "original departed before post-reap census barrier"
        os.write(parent_w, b"x")
        parent_released = True
        assert real_exited(self, 2), "original did not exit at post-reap census barrier"
        result = True
    if self is middle and self.pending is not None:
        if not result and not released:
            assert isinstance(self.pending, FileNotFoundError)
            if not false_poll:
                real_print("pending middle: genuine false post-error pidfd", file=sys.stderr)
            false_poll = True
            if mode != "swtpm-pending-retry":
                os.write(gate_w, b"x")
                released = True
        elif result and false_poll:
            settled = True
    return result

def stop(self):
    global cleanup
    cleanup = True
    return real_stop(self)

def read_status(path, *args, **kwargs):
    global released, discarded
    data = real_read_text(path, *args, **kwargs)
    if (mode == "swtpm-pending-retry" and false_poll and not released
            and path.name == "status" and str(path).startswith("/proc/")
            and Path(marker).exists() and path == Path(f"/proc/{real_read_text(Path(marker)).strip()}/status")):
        assert f"PPid:\t{middle_pid}\n" in data, "final was not sampled under held middle"
        discarded = latest[int(path.parts[2])]
        assert discarded not in admitted.values() and discarded not in checked
        os.write(gate_w, b"x")
        released = True
        assert exited(middle, 2), "held middle did not exit after final sample"
        deadline = time.monotonic() + 2
        while f"PPid:\t{os.getpid()}\n" not in real_read_text(path):
            assert time.monotonic() < deadline, "final was not adopted after middle exit"
        real_print("forced parent exit after final status sample", file=sys.stderr)
    return data

def waitid(kind, fd, options):
    global echild, parent_released, collected, late_reap
    assert kind == os.P_PIDFD and options == os.WEXITED | os.WNOHANG
    owners = [actor for actor in admitted.values() if actor.fd == fd and actor not in closed_attempts]
    assert len(owners) == 1, "waitid used an unadmitted or closed descriptor generation"
    owned = owners[0]
    assert owned is not original and owned is not discarded, "waitid stole an ineligible status"
    assert real_exited(owned), "waitid used as proof of live actor exit"
    waited.add(owned)
    if owned is not middle:
        result = real_waitid(kind, fd, options)
        if result is not None:
            assert (result.si_pid == owned.pid and result.si_code == os.CLD_EXITED
                    and result.si_status == 0), "unexpected fixture exit record"
        return result
    assert tracked and real_exited(middle), "waitid used as proof of live actor exit"
    try:
        result = real_waitid(kind, fd, options)
    except ChildProcessError:
        echild += 1
        if mode.startswith("swtpm-zombie"):
            assert (middle.proc / "stat").read_text().split()[2] == "Z"
        elif child_mode == "swtpm-zombie":
            assert (middle.proc / "stat").read_text().split()[2] == "Z"
        elif not parent_released:
            assert ack() == middle_pid, "original did not reap its own intermediate"
            assert not middle.proc.exists()
        if mode == "swtpm-zombie-late":
            if cleanup:
                final = controls[admitted[int(Path(marker).read_text())]]
                assert select.select([final], [], [], 2)[0], "verified final did not stop"
                late_reap = True
            else:
                os.kill(os.getpid(), signal.SIGTERM)
        elif not parent_released and (child_mode != "swtpm-zombie" or echild >= 3):
            os.write(parent_w, b"x")
            parent_released = True
        if mode == "swtpm-rebind-zombie" and not negative_checked:
            reject_admitted_rebind(middle)
        raise
    assert (result is not None and result.si_pid == middle_pid
            and result.si_code == os.CLD_EXITED and result.si_status == 0)
    collected = True
    return result

def send(fd, number, *args):
    owners = [actor for actor in admitted.values() if actor.fd == fd and actor not in closed_attempts]
    assert len(owners) == 1 and owners[0] is not discarded, "signal used an unadmitted descriptor"
    signaled.add(owners[0])
    return real_signal(fd, number, *args)

def output(*args, **kwargs):
    if args == ("ready",):
        assert tracked and echild and parent_released
        if child_mode == "swtpm-pending":
            assert false_poll and settled, "pending middle never settled on held pidfd"
        if child_mode == "swtpm-zombie":
            assert echild >= 3 and collected, "later-adopted zombie was not reaped"
        if mode == "swtpm-pending-retry":
            assert discarded is not None and discarded in closed_attempts
            assert discarded not in checked | waited | signaled
            final = admitted[int(real_read_text(Path(marker)))]
            assert final is not discarded and final in checked
            real_print("discarded provisional closed before unique final admission", file=sys.stderr)
        assert not middle.proc.exists()
    return real_print(*args, **kwargs)

try:
    with mock.patch.object(helper.Process, "__init__", initialize), \
         mock.patch.object(helper.Process, "check", check), \
         mock.patch.object(helper.Process, "stop", stop), \
         mock.patch.object(helper.Process, "exited", exited), \
         mock.patch.object(helper.os, "waitid", waitid), \
         mock.patch.object(helper.subprocess, "Popen", popen), \
         mock.patch.object(helper.signal, "pidfd_send_signal", send), \
         mock.patch.object(Path, "read_text", read_status), \
         mock.patch("builtins.print", output):
        result = helper.supervise(Path(pidfile), command, 2, Path(disk))
    if mode == "swtpm-zombie-late":
        assert result == 1 and cleanup and late_reap and parent_released
        assert collected, "cleanup missed the late-adopted zombie"
        assert not middle.proc.exists()
    else:
        assert result == 0, "swtpm lifecycle did not complete cleanly"
    if mode.startswith("swtpm-rebind-"):
        assert negative_checked, "admitted rebind control was not exercised"
    assert all(actor in closed_attempts for actor in controls), "raw descriptor close was not observed"
    assert not Path(pidfile).exists()
    real_print("original-parent intermediate lifecycle complete", file=sys.stderr)
finally:
    try:
        if not released:
            os.write(gate_w, b"rx")
        if not parent_released:
            os.write(parent_w, b"x")
        for actor, fd in controls.items():
            if not select.select([fd], [], [], 0)[0]:
                assert (actor.pid in (original_pid, middle_pid)
                        or (int(real_read_text(Path(marker))) == actor.pid
                            and os.path.samestat(Path(executable).stat(), (actor.proc / "exe").stat())))
                real_signal(fd, signal.SIGTERM)
            assert select.select([fd], [], [], 2)[0], "owned fixture survived cleanup"
    finally:
        for fd in controls.values():
            os.close(fd)
        for fd in (gate_r, gate_w, parent_r, parent_w, ack_r, ack_w):
            os.close(fd)
'''


@unittest.skipUnless(os.name == "posix" and hasattr(os, "pidfd_open"), "Linux pidfds required")
class VtpmLauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        source = cls.root / "child.c"
        source.write_text(CHILD)
        cls.child = cls.root / "daemon"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-pthread",
                        str(source), "-o", str(cls.child)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.pidfile = self.work / "daemon.pid"
        self.disk = self.work / "disk"
        self.disk.write_bytes(b"allocated disk")
        self.marker = self.work / "owned.pid"
        self.children = []
        self.handles = []
        self.addCleanup(self.cleanup_children)

    def cleanup_children(self):
        for marker in self.work.glob("owned.pid*"):
            try:
                pid = int(marker.read_text())
                fd = os.pidfd_open(pid)
            except ValueError:
                continue
            except OSError as error:
                if error.errno not in (errno.ESRCH, errno.EINVAL):
                    raise
                continue
            try:
                if os.path.samestat(self.child.stat(), Path(f"/proc/{pid}/exe").stat()):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
            finally:
                os.close(fd)
        for fd in self.handles:
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.close(fd)
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)

    def start(self, mode="normal", stage=0, timeout="1", disk=False):
        args = [str(self.child), "socket", "--tpm2", "--tpmstate", f"dir={self.work}",
                "--ctrl", f"type=unixio,path={self.work}/control.sock", "--pid", f"file={self.pidfile}",
                "--daemon", "--mode", mode, "--marker", str(self.marker)]
        if stage == 0:
            args += ["--server", "type=tcp,port=23250,bindaddr=127.0.0.1"]
        options = []
        if disk:
            args += ["--disk", str(self.disk)]
            options = ["--disk", str(self.disk)]
        child = subprocess.Popen(["python3", str(HELPER), "--timeout", timeout, *options,
                                  str(self.pidfile), "--", *args],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True)
        self.children.append(child)
        return child

    def ready(self, child):
        self.assertTrue(select.select([child.stdout], [], [], 5)[0], "supervisor readiness timed out")
        line = child.stdout.readline()
        self.assertEqual(line, "ready\n", child.stderr.read() if child.poll() is not None else line)
        pid = int(self.pidfile.read_text())
        fd = os.pidfd_open(pid)
        self.handles.append(fd)
        return fd

    def finish(self, child):
        child.stdin.close()
        child.stdin = None
        output, error = child.communicate(timeout=5)
        return child.returncode, output + error

    def assert_exited(self, fd):
        self.assertTrue(select.select([fd], [], [], 2)[0], "owned child was left alive")

    def test_both_topologies_stop_owned_daemon_and_remove_bound_pidfile(self):
        for stage in (0, 1):
            with self.subTest(stage=stage):
                child = self.start(stage=stage)
                fd = self.ready(child)
                code, output = self.finish(child)
                self.assertEqual(code, 0, output)
                self.assert_exited(fd)
                self.assertFalse(self.pidfile.exists())

    def test_auto_unlinked_pidfile_is_accepted(self):
        child = self.start(mode="unlink")
        fd = self.ready(child)
        self.assertEqual(self.finish(child)[0], 0)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())

    def validation_exit(self, phase):
        driver = self.work / "exit-driver.py"
        driver.write_text(EXIT_DRIVER)
        for point in ("missing-exe", "empty-cmdline", "final-poll"):
            with self.subTest(phase=phase, point=point):
                Path(str(self.marker) + ".release").unlink(missing_ok=True)
                result = subprocess.run(
                    ["python3", str(driver), str(HELPER), phase, point, str(self.marker),
                     str(self.pidfile), str(self.child), str(self.disk)],
                    capture_output=True, text=True, input="s", timeout=8)
                self.assertIn(f"injected {phase} {point}", result.stderr)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ready\n", result.stdout)
                self.assertFalse(self.pidfile.exists())
                for marker in self.work.glob("owned.pid*"):
                    if marker.name.endswith(".release"):
                        continue
                    self.assertFalse(Path(f"/proc/{marker.read_text().strip()}").exists())

    def test_startup_exit_during_procfs_validation_is_ordinary_departure(self):
        self.validation_exit("startup")

    def test_cleanup_exit_during_procfs_validation_is_ordinary_departure(self):
        self.validation_exit("cleanup")

    def inverse_validation(self, phase, held=False, early_diagnostic=False):
        driver = self.work / "inverse-driver.py"
        driver.write_text(INVERSE_DRIVER)
        for point in ("missing-exe", "empty-cmdline"):
            with self.subTest(phase=phase, point=point, held=held):
                marker = self.work / f"owned.pid-{phase}-{point}-{held}"
                pidfile = self.work / f"{phase}-{point}-{held}.pid"
                result = subprocess.run(
                    ["python3", str(driver), str(HELPER), phase, point,
                     "yes" if held else "no", str(marker), str(pidfile),
                     str(self.child), str(self.disk),
                     *(["early-diagnostic"] if early_diagnostic else [])],
                    capture_output=True, text=True, input="s", timeout=8)
                self.assertIn("post-error same pidfd false", result.stderr)
                if early_diagnostic:
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("helper returned after phase deadline", result.stderr)
                    self.assertIn("first pending diagnostic preceded phase deadline", result.stderr)
                    pidfile.unlink(missing_ok=True)
                    continue
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected = ("deadline retained actor; verified sibling exited" if held else
                            "same pidfd true after barrier release")
                self.assertIn(expected, result.stderr)
                pidfile.unlink(missing_ok=True)

    def test_startup_procfs_teardown_precedes_pidfd_readiness(self):
        self.inverse_validation("startup")

    def test_cleanup_procfs_teardown_precedes_pidfd_readiness(self):
        self.inverse_validation("cleanup")

    def test_unresolved_deadline_retains_actor_and_cleans_verified_siblings(self):
        self.inverse_validation("startup", held=True)
        self.inverse_validation("cleanup", held=True)

    def test_deadline_observer_rejects_first_early_pending_diagnostic(self):
        self.inverse_validation("startup", held=True, early_diagnostic=True)
        self.inverse_validation("cleanup", held=True, early_diagnostic=True)

    def test_live_procfs_identity_failures_are_not_ignored_or_signaled(self):
        spec = importlib.util.spec_from_file_location("vtpm_process", HELPER)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        child = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE)
        self.children.append(child)
        with contextlib.ExitStack() as stack:
            process = helper.Process(stack, child.pid, Path("/bin/cat").stat(), b"/bin/cat\0", None)
            with mock.patch.object(helper.signal, "pidfd_send_signal") as send:
                with mock.patch.object(Path, "stat", side_effect=PermissionError):
                    with self.assertRaises(PermissionError):
                        process.stop()
                with mock.patch.object(Path, "read_bytes", return_value=b"foreign\0"):
                    with self.assertRaisesRegex(ValueError, "command changed"):
                        process.stop()
                with mock.patch.object(Path, "read_bytes", return_value=b""):
                    self.assertFalse(process.stop())
                self.assertIsNotNone(process.pending)
                process = helper.Process(stack, child.pid, Path("/bin/cat").stat(), b"/bin/cat\0", None)
                with mock.patch.object(Path, "stat", side_effect=FileNotFoundError):
                    self.assertFalse(process.stop())
                self.assertIsInstance(process.pending, FileNotFoundError)
                self.assertFalse(process.exited())
                send.assert_not_called()

    def test_qemu_double_fork_reaps_exited_intermediate_and_waits_for_pipe(self):
        child = self.start(mode="qemu", disk=True)
        fd = self.ready(child)
        code, output = self.finish(child)
        self.assertEqual(code, 0, output)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())
        self.assertFalse(Path(f"/proc/{self.marker.with_suffix('.pid.middle').read_text().strip()}").exists())

    def swtpm_intermediate(self, mode):
        driver = self.work / "swtpm-driver.py"
        driver.write_text(SWTPM_DRIVER)
        result = subprocess.run(
            ["python3", str(driver), str(HELPER), mode, str(self.marker),
             str(self.pidfile), str(self.child), str(self.disk)],
            capture_output=True, text=True, input="s", timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        if mode == "swtpm-zombie-late":
            self.assertNotIn("ready\n", result.stdout)
        else:
            self.assertIn("ready\n", result.stdout)
        self.assertIn("original-parent intermediate lifecycle complete", result.stderr)
        if mode == "swtpm-pending":
            self.assertIn("pending middle: genuine false post-error pidfd", result.stderr)
        if mode == "swtpm-pending-retry":
            self.assertIn("pending middle: genuine false post-error pidfd", result.stderr)
            self.assertIn("forced parent exit after final status sample", result.stderr)
            self.assertIn("discarded provisional closed before unique final admission", result.stderr)
        if mode.startswith("swtpm-rebind-"):
            self.assertIn("observer rejected admitted rebind", result.stderr)
        self.assertFalse(self.pidfile.exists())
        for marker in self.work.glob("owned.pid*"):
            self.assertFalse(Path(f"/proc/{marker.read_text().strip()}").exists())

    def test_swtpm_original_reaps_tracked_middle_before_exit(self):
        self.swtpm_intermediate("swtpm")

    def test_swtpm_original_reaps_pending_middle_after_pidfd_settles(self):
        self.swtpm_intermediate("swtpm-pending")

    def test_nested_zombie_is_bound_once_and_reaped_after_adoption(self):
        self.swtpm_intermediate("swtpm-zombie")

    def test_cleanup_reaps_zombie_adopted_after_first_reap(self):
        self.swtpm_intermediate("swtpm-zombie-late")

    def test_native_pending_parent_exit_discards_final_then_admits_once(self):
        self.swtpm_intermediate("swtpm-pending-retry")

    def test_native_observer_rejects_rebinding_admitted_and_retained_zombie(self):
        for mode in ("swtpm-rebind-admitted", "swtpm-rebind-zombie"):
            with self.subTest(mode=mode):
                self.swtpm_intermediate(mode)

    def membership(self, scenario, record=None):
        self.pidfile.unlink(missing_ok=True)
        spec = importlib.util.spec_from_file_location("vtpm_process", HELPER)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        state = SimpleNamespace(now=0, injected=False, census=0, sampled_at=None,
                                opened=[], closed=[], checked=[], traversed=[], sent=[],
                                waited=[], ready=False, foreign=[], rejected=[], status_reads=0)
        current = {}
        handles = {}
        supervisor = os.getpid()
        raw = os.fsencode(self.child) + b"\0"
        executable = self.child.stat()
        disk = self.disk.stat()
        test = self

        class Actor:
            def __init__(self, pid, parent):
                self.pid, self.parent = pid, parent
                self.dead = self.detached = False
                self.command_read = False
                current[pid] = self

        original = Actor(101, supervisor)
        upper = Actor(606, original.pid) if scenario == "reparent-owned" else None
        middle = Actor(202, upper.pid if upper else original.pid)
        candidate = Actor(303, middle.pid)
        sibling = (Actor(404, original.pid) if scenario in
                   ("stale-child", "bad-status", "attached-zombie", "detach-sample",
                    "missing-detached", "churn", "bad-descriptor", "detached-zero",
                    "zombie-zero", "live-zero") else None)

        def depart(actor, detached=True):
            actor.dead, actor.detached = True, detached
            for child in list(current.values()):
                if child.parent == actor.pid:
                    child.parent = supervisor
            if self.pidfile.exists() and self.pidfile.read_text().strip() == str(actor.pid):
                self.pidfile.unlink()

        def foreign(pid):
            actor = Actor(pid, 99999)
            child = Actor(909, pid)
            state.foreign.extend((actor, child))
            return actor

        class Launcher:
            pid = original.pid
            returncode = None

            def poll(self):
                if self.returncode is None and scenario != "churn":
                    depart(original)
                    if not middle.dead and scenario != "persistent-hint":
                        depart(middle)
                    if upper:
                        depart(upper)
                    self.returncode = 0
                    daemon = middle if scenario == "persistent-hint" else sibling or candidate
                    test.pidfile.write_text(f"{daemon.pid}\n")
                elif scenario == "churn" and original.dead:
                    self.returncode = 0
                return self.returncode

        def bind(pid):
            for fd in state.rejected:
                self.assertIn(fd, state.closed, "unadmitted descriptor survived another bind")
            if scenario == "stale-child" and pid == candidate.pid and not state.injected:
                depart(candidate)
                foreign(pid)
                state.injected = True
            actor = current[pid]
            fd = 50000 + len(state.opened)
            handles[fd] = actor
            state.opened.append((fd, actor))
            if actor in state.foreign:
                state.rejected.append(fd)
            return fd

        real_close = os.close

        def close(fd):
            if fd in handles:
                self.assertNotIn(fd, state.closed, "descriptor closed twice")
                state.closed.append(fd)
            else:
                real_close(fd)

        class Poll:
            def register(self, fd, flags):
                self.fd = fd

            def poll(self, timeout):
                actor = handles[self.fd]
                events = [(self.fd, select.POLLIN)] if actor.dead else []
                if (scenario == "queued-parent" and actor is middle
                        and actor.command_read and not state.injected):
                    depart(middle)
                    foreign(middle.pid)
                    state.injected = True
                return events

        real_iterdir = Path.iterdir

        def iterdir(path):
            if str(path).startswith("/proc/"):
                pid = int(path.parts[2])
                actor = current.get(pid)
                if path.name == "task":
                    if pid == supervisor:
                        for fd in state.rejected:
                            self.assertIn(fd, state.closed, "unadmitted descriptor survived census refresh")
                        state.census += 1
                    else:
                        state.traversed.append(actor)
                    # Preserve a second thread's children even when its leader is dead.
                    return iter([path / "1", path / "2"])
                if path.name == "fd":
                    return iter([path / "disk"])
                raise AssertionError(f"unexpected process directory {path}")
            return real_iterdir(path)

        real_read = Path.read_text

        def read(path, *args, **kwargs):
            if str(path).startswith("/proc/self/fdinfo/"):
                actor = handles[int(path.name)]
                if scenario == "bad-descriptor" and actor is candidate:
                    if isinstance(record, Exception):
                        raise record
                    return record
                return f"Pid:\t{-1 if actor.detached else actor.pid}\n"
            if str(path).startswith("/proc/"):
                pid = int(path.parts[2])
                if path.name == "children":
                    if path.parent.name == "1":
                        return ""
                    children = [actor.pid for actor in current.values()
                                if actor.parent == pid and not actor.detached]
                    if scenario == "persistent-hint" and pid == middle.pid:
                        if not state.injected:
                            depart(candidate)
                            foreign(candidate.pid)
                            state.injected = True
                        return str(candidate.pid)
                    return " ".join(map(str, children))
                if path.name == "status":
                    actor = current[pid]
                    state.status_reads += 1
                    parent = actor.parent
                    if actor is candidate and not state.injected:
                        state.sampled_at = state.census
                        if scenario in ("adopt-sample", "parent-after-sample", "reparent-owned"):
                            depart(middle)
                            if scenario == "adopt-sample":
                                parent = actor.parent
                            elif upper:
                                actor.parent = upper.pid
                        elif scenario in ("attached-zombie", "bad-descriptor"):
                            depart(actor, detached=False)
                        elif scenario in ("detach-sample", "missing-detached"):
                            depart(actor)
                            foreign(actor.pid)
                        elif scenario in ("detached-zero", "zombie-zero"):
                            depart(actor, detached=scenario == "detached-zero")
                        if scenario != "churn":
                            state.injected = True
                        if scenario in ("parent-after-sample", "reparent-owned", "detach-sample",
                                        "missing-detached", "bad-descriptor", "detached-zero",
                                        "zombie-zero", "live-zero"):
                            state.rejected.append(state.opened[-1][0])
                    if scenario in ("detached-zero", "zombie-zero", "live-zero") and actor is candidate:
                        return "Name:\tdaemon\nState:\tZ (zombie)\nPPid:\t0\nThreads:\t1\n"
                    if scenario == "bad-status" and actor is candidate:
                        state.rejected.append(state.opened[-1][0])
                        if isinstance(record, Exception):
                            raise record
                        return record
                    if scenario == "missing-detached" and actor is candidate:
                        raise FileNotFoundError(errno.ENOENT, "detached status")
                    if scenario == "churn" and actor.pid == candidate.pid:
                        state.rejected.append(state.opened[-1][0])
                        depart(actor)
                        Actor(actor.pid, middle.pid)
                    return f"Name:\tdaemon\nPPid:\t{parent}\nThreads:\t2\n"
            return real_read(path, *args, **kwargs)

        real_stat = Path.stat
        real_bytes = Path.read_bytes

        def stat(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                actor = current[int(path.parts[2])]
                if path.name == "exe":
                    state.checked.append(actor)
                    return executable
                if path.name == "disk":
                    return disk
                raise AssertionError(f"unexpected process stat {path}")
            return real_stat(path, *args, **kwargs)

        def read_bytes(path):
            if str(path).startswith("/proc/") and path.name == "cmdline":
                current[int(path.parts[2])].command_read = True
                return raw  # Outside actors deliberately have the same executable and argv.
            return real_bytes(path)

        def waitid(kind, fd, flags):
            self.assertEqual((kind, flags), (os.P_PIDFD, os.WEXITED | os.WNOHANG))
            actor = handles[fd]
            self.assertIsNot(actor, original)
            self.assertTrue(actor.dead)
            state.waited.append(actor)
            if actor.detached or actor.parent != supervisor:
                raise ChildProcessError(errno.ECHILD, "not an attached direct child")
            actor.detached = True
            return SimpleNamespace(si_pid=actor.pid, si_code=os.CLD_EXITED)

        def send(fd, number):
            actor = handles[fd]
            self.assertEqual(number, signal.SIGTERM)
            state.sent.append(actor)
            depart(actor)

        def clock():
            state.now += 0.0001
            return state.now

        def selected(readers, *args):
            return ([helper.sys.stdin] if helper.sys.stdin in readers else []), [], []

        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.ctypes, "CDLL", return_value=SimpleNamespace(prctl=lambda *args: 0)))
            stack.enter_context(mock.patch.object(helper.subprocess, "Popen", return_value=Launcher()))
            stack.enter_context(mock.patch.object(helper.os, "pidfd_open", bind))
            stack.enter_context(mock.patch.object(helper.os, "close", close))
            stack.enter_context(mock.patch.object(helper.os, "waitid", waitid))
            stack.enter_context(mock.patch.object(helper.select, "poll", Poll))
            stack.enter_context(mock.patch.object(helper.select, "select", selected))
            stack.enter_context(mock.patch.object(helper.time, "monotonic", clock))
            stack.enter_context(mock.patch.object(helper.signal, "pidfd_send_signal", send))
            stack.enter_context(mock.patch.object(Path, "iterdir", iterdir))
            stack.enter_context(mock.patch.object(Path, "read_text", read))
            stack.enter_context(mock.patch.object(Path, "read_bytes", read_bytes))
            stack.enter_context(mock.patch.object(Path, "stat", stat))
            stack.enter_context(mock.patch.object(helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"s"))))
            stack.enter_context(contextlib.redirect_stdout(output))
            stack.enter_context(contextlib.redirect_stderr(output))
            result = helper.supervise(self.pidfile, [str(self.child)], 0.1, self.disk)
        state.ready = "ready\n" in output.getvalue()
        self.assertCountEqual(state.closed, [fd for fd, actor in state.opened])
        for actor in state.foreign:
            self.assertNotIn(actor, state.checked, "foreign actor entered owned validation")
            self.assertNotIn(actor, state.traversed, "foreign actor authorized traversal")
            self.assertNotIn(actor, state.sent, "foreign actor was signaled")
            self.assertNotIn(actor, state.waited, "foreign actor entered owned collection")
        if sibling:
            self.assertIn(sibling, state.sent, "verified sibling escaped cleanup")
        self.assertLess(state.now, 0.23, "phase deadline was enlarged")
        return result, state, candidate, output.getvalue()

    def test_stale_child_hint_cannot_admit_matching_outside_actor(self):
        result, state, candidate, output = self.membership("stale-child")
        self.assertEqual(result, 0, output)
        self.assertTrue(state.injected)
        self.assertTrue(state.ready)

    def test_detached_zero_parent_status_is_discarded_before_parent_parsing(self):
        result, state, candidate, output = self.membership("detached-zero")
        self.assertEqual(result, 0, output)
        self.assertTrue(state.ready)
        self.assertGreater(state.census, state.sampled_at)
        self.assertEqual(sum(actor is candidate for fd, actor in state.opened), 1)
        self.assertNotIn(candidate, state.checked)
        self.assertNotIn(candidate, state.waited)
        self.assertNotIn(candidate, state.sent)

    def test_live_and_attached_zombie_zero_parent_status_fail_closed(self):
        for scenario in ("live-zero", "zombie-zero"):
            with self.subTest(scenario=scenario):
                result, state, candidate, output = self.membership(scenario)
                self.assertEqual(result, 1, output)
                self.assertFalse(state.ready)
                self.assertIn("cannot establish descendant parent identity", output)
                self.assertNotIn(candidate, state.checked)
                self.assertNotIn(candidate, state.waited)
                self.assertNotIn(candidate, state.sent)

    def test_queued_parent_binding_cannot_authorize_recycled_family(self):
        result, state, candidate, output = self.membership("queued-parent")
        self.assertEqual(result, 0, output)
        self.assertTrue(state.injected)
        self.assertIn(candidate, state.sent)

    def test_membership_accepts_adoption_and_refreshes_expired_parent_edges(self):
        for scenario in ("adopt-sample", "parent-after-sample", "reparent-owned"):
            with self.subTest(scenario=scenario):
                result, state, candidate, output = self.membership(scenario)
                self.assertEqual(result, 0, output)
                self.assertTrue(state.injected)
                self.assertIn(candidate, state.sent)
                if scenario != "adopt-sample":
                    self.assertGreater(state.census, state.sampled_at)
                    self.assertGreaterEqual(sum(actor is candidate for fd, actor in state.opened), 2)

    def test_exited_membership_sample_retains_one_attached_zombie_binding(self):
        result, state, candidate, output = self.membership("attached-zombie")
        self.assertEqual(result, 0, output)
        self.assertEqual(sum(actor is candidate for fd, actor in state.opened), 1)
        self.assertIn(candidate, state.waited)
        self.assertNotIn(candidate, state.sent)

    def test_detached_membership_sample_discards_provisional_descriptor(self):
        for scenario in ("detach-sample", "missing-detached"):
            with self.subTest(scenario=scenario):
                result, state, candidate, output = self.membership(scenario)
                self.assertEqual(result, 0, output)
                self.assertTrue(state.injected)
                self.assertNotIn(candidate, state.checked)
                self.assertNotIn(candidate, state.sent)

    def test_missing_malformed_duplicate_ppid_fail_closed_and_clean_siblings(self):
        for record in ("", "Name:\tdaemon\n", "PPid:\t0\n", "PPid:\t+202\n",
                       "PPid:\t0202\n", "PPid:202\n", " PPid:\t202\n",
                       "PPid:\t202 extra\n", "PPid:\t202\nPPid:\t202\n",
                       "PPid:\t202\nPPid 202\n", "PPid:\t202\n PPid:\t202\n",
                       FileNotFoundError(errno.ENOENT, "status missing"),
                       PermissionError(errno.EACCES, "status denied")):
            with self.subTest(record=record):
                result, state, candidate, output = self.membership("bad-status", record)
                self.assertEqual(result, 1, output)
                self.assertGreater(state.status_reads, 0)
                self.assertFalse(state.ready)
                self.assertNotIn(candidate, state.checked)
                self.assertNotIn(candidate, state.sent)

    def test_persistent_foreign_hint_does_not_exhaust_phase_deadline(self):
        result, state, candidate, output = self.membership("persistent-hint")
        self.assertEqual(result, 0, output)
        self.assertTrue(state.injected)
        self.assertLess(state.now, 0.05)

    def test_uncertain_membership_descriptor_never_admits_exited_candidate(self):
        for record in ("", "Pid:\t303\nPid:\t303\n", "Pid:\t999\n",
                       "Pid:\t0\n", "Pid:\t+303\n", "Pid 303\n",
                       FileNotFoundError(errno.ENOENT, "fdinfo missing"),
                       PermissionError(errno.EACCES, "fdinfo denied")):
            with self.subTest(record=record):
                result, state, candidate, output = self.membership("bad-descriptor", record)
                self.assertEqual(result, 1, output)
                self.assertFalse(state.ready)
                self.assertNotIn(candidate, state.waited)
                self.assertNotIn(candidate, state.sent)

    def test_membership_churn_closes_provisionals_within_shared_deadline(self):
        result, state, candidate, output = self.membership("churn")
        self.assertEqual(result, 1, output)
        self.assertFalse(state.ready)
        self.assertGreaterEqual(state.now, 0.1)
        self.assertGreater(sum(actor.pid == candidate.pid for fd, actor in state.opened), 2)

    def incarnations(self, scenario, fdinfo="Pid:\t-1\n"):
        self.pidfile.unlink(missing_ok=True)
        spec = importlib.util.spec_from_file_location("vtpm_process", HELPER)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        state = SimpleNamespace(now=0, cleanup=False, pending_reads=0, jumped=False,
                                waited=[], sent=[], checked=[], bound=[], numeric=[],
                                polls=0, fdinfo_reads=0, replacement=None)
        actors = {}
        current = {}
        stop = helper.Process.stop
        test = self

        class Generation:
            def __init__(self, pid, fd, dead=False):
                self.pid, self.fd, self.dead = pid, fd, dead
                self.detached = dead
                self.disk = None
                self._pending = None
                self.waits = 0
                actors[fd] = self
                current[pid] = self

            @property
            def pending(self):
                if scenario == "pending-race" and self is final and self.disk is not None:
                    state.pending_reads += 1
                    return ValueError("original pending boundary error") if state.pending_reads <= 2 else None
                return self._pending

            @pending.setter
            def pending(self, value):
                self._pending = value

            def exited(self, timeout=0):
                return self.dead

            def check(self):
                state.checked.append(self)
                if self.dead:
                    return False
                if self is state.replacement and scenario.endswith("foreign"):
                    raise ValueError("owned process command changed")
                if state.cleanup and self is final and scenario.startswith("refused"):
                    depart(self)
                    replace(self.pid)
                    raise ValueError("owned process executable changed")
                return True

            def stop(self):
                state.cleanup = True
                return stop(self)

        original = Generation(101, 1001)
        final = Generation(303, 3001)
        old = None
        if scenario in ("reuse", "present", "none", "bad-fdinfo", "wait-error", "bad-status"):
            old = Generation(202, 2001, dead=True)
            old.detached = False  # Still attached when first discovered, before its collector runs.
        if scenario in ("reuse", "original-reuse"):
            del current[final.pid]

        def depart(actor):
            actor.dead = actor.detached = True
            if self.pidfile.exists() and self.pidfile.read_text().strip() == str(actor.pid):
                self.pidfile.unlink()  # Synthetic daemon's self-removal.

        def replace(pid):
            state.replacement = Generation(pid, 4001)
            return state.replacement

        class Launcher:
            pid = original.pid
            returncode = None

            def poll(self):
                state.polls += 1
                if self.returncode is None:
                    if scenario != "bind-race":
                        test.assertIn(original, state.bound, "original not bound before its collector")
                    depart(original)
                    self.returncode = 7 if scenario == "launcher-fails" else 0
                    if scenario == "original-reuse":
                        replace(original.pid)
                    if scenario != "reuse":
                        daemon = state.replacement or final
                        self_path = test.pidfile
                        self_path.write_text(f"{daemon.pid}\n")
                return self.returncode

        launcher = Launcher()

        def bind(stack, pid, executable, command, disk):
            if scenario == "bind-race" and pid == original.pid:
                depart(original)
                raise ProcessLookupError(errno.ESRCH, "original exited before binding")
            actor = current[pid]
            self.assertNotIn(actor, state.bound, "reopened a retained incarnation")
            state.bound.append(actor)
            return actor

        def iterdir(path):
            if str(path).startswith("/proc/") and path.name == "task":
                return iter([path / "1"])
            raise AssertionError(f"unexpected census path {path}")

        real_read = Path.read_text

        def read(path, *args, **kwargs):
            if str(path).startswith("/proc/self/fdinfo/"):
                state.fdinfo_reads += 1
                actor = actors[int(path.name)]
                self.assertTrue(actor.dead)
                if scenario == "bad-fdinfo" and actor.waits:
                    if isinstance(fdinfo, Exception):
                        raise fdinfo
                    return fdinfo
                return f"Pid:\t{actor.pid if not actor.detached else -1}\n"
            if str(path).startswith("/proc/") and path.name == "status":
                actor = current[int(path.parts[2])]
                parent = os.getpid() if actor is original or original.detached else original.pid
                return f"PPid:\t{parent}\n"
            if path.name == "children":
                parent = int(path.parts[2])
                if parent == os.getpid():
                    children = [actor.pid for actor in current.values()
                                if (actor is original and not actor.detached)
                                or (actor is not original and original.detached)]
                elif parent == original.pid and not original.detached:
                    children = [actor.pid for actor in current.values() if actor is not original]
                else:
                    children = []
                return " ".join(map(str, children))
            return real_read(path, *args, **kwargs)

        def waitid(kind, fd, flags):
            self.assertEqual((kind, flags), (os.P_PIDFD, os.WEXITED | os.WNOHANG))
            actor = actors[fd]
            self.assertIsNot(actor, original, "waitid stole Popen's original status")
            self.assertTrue(actor.dead, "ECHILD used without descriptor exit proof")
            state.waited.append(actor)
            actor.waits += 1
            if actor is old:
                if scenario == "wait-error":
                    raise OSError(errno.EIO, "descriptor wait failed")
                if scenario == "bad-status":
                    return SimpleNamespace(si_pid=999, si_code=os.CLD_EXITED)
                if scenario == "none" and actor.waits < 3:
                    return None
                if scenario == "present" and actor.waits < 3:
                    actor.detached = False
                    raise ChildProcessError(errno.ECHILD, "nested zombie")
                if scenario in ("reuse", "bad-fdinfo"):
                    actor.detached = True
                    if scenario == "reuse" and state.replacement is None:
                        daemon = replace(actor.pid)
                        self.pidfile.write_text(f"{daemon.pid}\n")
                    raise ChildProcessError(errno.ECHILD, "detached old incarnation")
            if actor is final and scenario == "final-reap" and actor.waits == 1:
                return None
            if actor is final and scenario == "final-reap" and state.replacement is None:
                replace(actor.pid)
                raise ChildProcessError(errno.ECHILD, "detached at final reap")
            actor.detached = True
            if current.get(actor.pid) is actor:
                del current[actor.pid]
            return SimpleNamespace(si_pid=actor.pid, si_code=os.CLD_EXITED)

        def numeric_wait(pid, flags):
            state.numeric.append(pid)
            raise AssertionError("numeric wait can consume a replacement incarnation's status")

        def send(fd, number):
            actor = actors[fd]
            self.assertEqual(number, signal.SIGTERM)
            self.assertFalse(actor.dead)
            self.assertFalse(actor is state.replacement and scenario.endswith("foreign"))
            state.sent.append(actor)
            depart(actor)
            if actor is final and scenario.startswith("signaled"):
                replace(actor.pid)

        def clock():
            state.now += 0.0001
            if state.pending_reads >= 2 and not state.jumped:
                state.now += 2
                state.jumped = True
            return state.now

        def selected(readers, *args):
            if helper.sys.stdin in readers:
                return [helper.sys.stdin], [], []
            return [], [], []

        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper, "Process", bind))
            stack.enter_context(mock.patch.object(helper.ctypes, "CDLL", return_value=SimpleNamespace(prctl=lambda *args: 0)))
            stack.enter_context(mock.patch.object(helper.subprocess, "Popen", return_value=launcher))
            stack.enter_context(mock.patch.object(Path, "iterdir", iterdir))
            stack.enter_context(mock.patch.object(Path, "read_text", read))
            stack.enter_context(mock.patch.object(helper.os, "waitid", waitid))
            stack.enter_context(mock.patch.object(helper.os, "waitpid", numeric_wait))
            stack.enter_context(mock.patch.object(helper.signal, "pidfd_send_signal", send))
            stack.enter_context(mock.patch.object(helper.time, "monotonic", clock))
            stack.enter_context(mock.patch.object(helper.select, "select", selected))
            stack.enter_context(mock.patch.object(helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"s"))))
            stack.enter_context(contextlib.redirect_stdout(output))
            stack.enter_context(contextlib.redirect_stderr(output))
            result = helper.supervise(self.pidfile, [str(self.child)], 1, self.disk)
        self.assertFalse(state.numeric)
        self.assertTrue(final.dead or scenario in ("reuse", "original-reuse"), output.getvalue())
        if state.replacement:
            self.assertIn(state.replacement, state.bound, "retirement hid the successor")
            self.assertIn(state.replacement, state.checked, "successor escaped identity verification")
            if scenario.endswith("foreign"):
                self.assertFalse(state.replacement.dead)
                self.assertNotIn(state.replacement, state.sent)
            else:
                self.assertTrue(state.replacement.dead, "old decision suppressed successor cleanup")
                self.assertIn(state.replacement, state.sent)
        return result, state, output.getvalue()

    def test_descriptor_collection_does_not_consume_successor_status(self):
        result, state, output = self.incarnations("reuse")
        self.assertEqual(result, 0, output)
        self.assertEqual(state.replacement.pid, 202)
        self.assertNotEqual(state.replacement.fd, 2001)

    def test_original_pid_reuse_has_its_own_collection_and_census(self):
        result, state, output = self.incarnations("original-reuse")
        self.assertEqual(result, 0, output)

    def test_signaled_and_refused_decisions_do_not_cross_incarnations(self):
        for scenario in ("signaled", "refused", "signaled-foreign", "refused-foreign"):
            with self.subTest(scenario=scenario):
                result, state, output = self.incarnations(scenario)
                self.assertEqual(result, int(scenario != "signaled"), output)

    def test_final_reap_retirement_requires_fresh_discovery(self):
        self.assertEqual(self.incarnations("final-reap")[0], 0)

    def test_none_and_present_echild_keep_one_binding_until_collection(self):
        for scenario in ("none", "present"):
            with self.subTest(scenario=scenario):
                result, state, output = self.incarnations(scenario)
                self.assertEqual(result, 0, output)
                self.assertGreaterEqual(sum(actor.fd == 2001 for actor in state.waited), 3)

    def test_uncertain_fdinfo_fails_closed_and_still_cleans_verified_siblings(self):
        for value in ("", "Pid:\t-1\nPid:\t-1\n", "Pid:\t0\n", "Pid:\t999\n",
                      "Pid:\t+202\n", "Pid:\t0202\n", "Pid:\t202 extra\n",
                      "Pid -1\n", "Pid:-1\n", "Pid:\t-1\n Pid:\t202\n",
                      "Pid:\t-1\nPid -1\n", FileNotFoundError(errno.ENOENT, "fdinfo missing"),
                      PermissionError(errno.EACCES, "fdinfo denied")):
            with self.subTest(fdinfo=value):
                result, state, output = self.incarnations("bad-fdinfo", value)
                self.assertEqual(result, 1, output)
                self.assertGreater(state.fdinfo_reads, 0)
                self.assertNotIn("ready\n", output)

    def test_wait_errors_and_unexpected_status_do_not_retire_bindings(self):
        for scenario in ("wait-error", "bad-status"):
            with self.subTest(scenario=scenario):
                result, state, output = self.incarnations(scenario)
                self.assertEqual(result, 1, output)
                self.assertNotIn("ready\n", output)

    def test_original_launcher_failure_and_bind_race_clean_descendants(self):
        for scenario in ("launcher-fails", "bind-race"):
            with self.subTest(scenario=scenario):
                result, state, output = self.incarnations(scenario)
                self.assertEqual(result, 1, output)
                self.assertGreater(state.polls, 0)
                self.assertNotIn("ready\n", output)
                self.assertIn("daemon launcher failed" if scenario == "launcher-fails"
                              else "original exited before binding", output)

    def test_readiness_deadline_raises_the_first_pending_error(self):
        result, state, output = self.incarnations("pending-race")
        self.assertEqual(result, 1, output)
        self.assertIn("original pending boundary error", output)

    def test_two_live_descendants_are_refused_and_stopped(self):
        child = self.start(mode="qemu-two", disk=True)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("exactly one owned daemon", output)
        for marker in (self.marker, Path(str(self.marker) + ".second")):
            pid = int(marker.read_text())
            self.assertFalse(Path(f"/proc/{pid}").exists(), output)

    def test_pre_ready_qemu_parent_without_disk_cancels_and_times_out_cleanly(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                self.pidfile.unlink(missing_ok=True)
                self.marker.unlink(missing_ok=True)
                child = self.start(mode="qemu-wait", timeout="0.2", disk=True)
                deadline = time.monotonic() + 2
                while not self.marker.exists():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                fd = os.pidfd_open(int(self.marker.read_text()))
                self.handles.append(fd)
                if cancel:
                    child.terminate()
                started = time.monotonic()
                code, output = self.finish(child)
                self.assertNotEqual(code, 0, output)
                self.assertLess(time.monotonic() - started, 1)
                self.assert_exited(fd)
                for marker in (Path(str(self.marker) + ".launcher"), Path(str(self.marker) + ".middle")):
                    self.assertFalse(Path(f"/proc/{marker.read_text().strip()}").exists(), output)

    def test_cleanup_discovers_descendant_forked_during_orphan_adoption(self):
        child = self.start(mode="qemu-orphan", timeout="0.5", disk=True)
        middle = Path(str(self.marker) + ".middle")
        deadline = time.monotonic() + 2
        while not middle.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        child.terminate()
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertTrue(self.marker.exists(), "intermediate did not fork during cleanup")
        for marker in (self.marker, middle, Path(str(self.marker) + ".launcher")):
            self.assertFalse(Path(f"/proc/{marker.read_text().strip()}").exists(), output)

    def test_foreign_identity_does_not_prevent_other_owned_child_cleanup(self):
        child = self.start(mode="qemu-foreign", timeout="0.5", disk=True)
        second = Path(str(self.marker) + ".second")
        deadline = time.monotonic() + 2
        while not second.exists() or not second.read_text():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        foreign = os.pidfd_open(int(second.read_text()))
        self.handles.append(foreign)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("executable changed", output)
        self.assertFalse(Path(f"/proc/{self.marker.read_text().strip()}").exists(), output)
        self.assertFalse(select.select([foreign], [], [], 0)[0], "foreign identity was signaled")

    def test_surviving_pidfile_is_retained_after_owned_exit(self):
        child = self.start(mode="retain")
        fd = self.ready(child)
        content = self.pidfile.read_bytes()
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assert_exited(fd)
        self.assertEqual(self.pidfile.read_bytes(), content)

    def test_late_replacement_after_exit_is_never_unlinked(self):
        spec = importlib.util.spec_from_file_location("vtpm_process", HELPER)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)

        class Exited:
            pid = 12345

            def exited(self):
                return True

        self.pidfile.write_text("12345\n")
        with contextlib.ExitStack() as stack:
            pidfile = helper.Pidfile(stack, self.pidfile, Exited())
            original_check = pidfile.check

            def late_replace():
                original_check()
                replacement = self.work / "late"
                replacement.write_text("foreign replacement\n")
                replacement.replace(self.pidfile)

            pidfile.check = late_replace
            with self.assertRaises(ValueError):
                pidfile.check_removed()
            self.assertEqual(self.pidfile.read_text(), "foreign replacement\n")

    def test_foreign_preexisting_pidfile_never_signals_numeric_pid(self):
        foreign = subprocess.Popen(["sleep", "60"])
        self.children.append(foreign)
        self.pidfile.write_text(f"{foreign.pid}\n")
        child = self.start()
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIsNone(foreign.poll())
        self.assertEqual(self.pidfile.read_text(), f"{foreign.pid}\n")

    def test_replaced_and_modified_pidfiles_are_retained_without_signal(self):
        for replace in (False, True):
            with self.subTest(replace=replace):
                self.pidfile.unlink(missing_ok=True)
                child = self.start()
                fd = self.ready(child)
                if replace:
                    replacement = self.work / "replacement"
                    replacement.write_text("999999\n")
                    replacement.replace(self.pidfile)
                else:
                    self.pidfile.write_text("999999\n")
                code, output = self.finish(child)
                self.assertNotEqual(code, 0, output)
                self.assertEqual(self.pidfile.read_text(), "999999\n")
                self.assertFalse(select.select([fd], [], [], 0)[0])

    def test_early_exit_and_partial_launch_fail_without_leaving_owned_child(self):
        for mode in ("early", "partial", "missing"):
            with self.subTest(mode=mode):
                self.pidfile.unlink(missing_ok=True)
                child = self.start(mode=mode, timeout="0.2")
                code, output = self.finish(child)
                self.assertNotEqual(code, 0, output)
                self.assertFalse(self.pidfile.exists(), output)
                if self.marker.exists():
                    try:
                        fd = os.pidfd_open(int(self.marker.read_text()))
                    except ProcessLookupError:
                        continue
                    try:
                        self.assert_exited(fd)
                    finally:
                        os.close(fd)

    def test_shutdown_is_bounded_and_retains_live_pidfile(self):
        child = self.start(mode="ignore", timeout="0.2")
        fd = self.ready(child)
        started = time.monotonic()
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(self.pidfile.exists())
        self.assertFalse(select.select([fd], [], [], 0)[0])

    def test_disk_binding_rejects_replacement_before_shutdown(self):
        child = self.start(disk=True)
        fd = self.ready(child)
        replacement = self.work / "replacement"
        replacement.write_bytes(b"foreign disk")
        replacement.replace(self.disk)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertTrue(self.pidfile.exists())
        self.assertFalse(select.select([fd], [], [], 0)[0])

    def test_executable_change_refuses_shutdown_and_retains_pidfile(self):
        child = self.start(mode="exec")
        fd = self.ready(child)
        pid = int(self.pidfile.read_text())
        Path(str(self.pidfile) + ".exec").touch()
        deadline = time.monotonic() + 2
        while os.path.samestat(self.child.stat(), Path(f"/proc/{pid}/exe").stat()):
            self.assertLess(time.monotonic(), deadline, "synthetic child did not exec")
            time.sleep(0.01)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("executable changed", output)
        self.assertTrue(self.pidfile.exists())
        self.assertFalse(select.select([fd], [], [], 0)[0])

    def test_daemon_early_exit_after_readiness_is_reported_and_reaped(self):
        for stage in (0, 1):
            with self.subTest(stage=stage):
                child = self.start(stage=stage)
                fd = self.ready(child)
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                self.assert_exited(fd)
                child.wait(timeout=5)
                output, error = child.communicate(timeout=5)
                self.assertNotEqual(child.returncode, 0, output + error)
                self.assertIn("owned daemon exited before shutdown", output + error)
                self.assert_exited(fd)
                self.assertFalse(self.pidfile.exists())

    def write_command(self, child, byte):
        stdin = child.stdin
        if stdin is None:
            return
        try:
            stdin.write(byte)
            stdin.flush()
        except BrokenPipeError:
            pass  # the supervisor may already have exited on the failure under test

    def test_peer_stopped_daemon_exit_then_shutdown_is_a_clean_stop(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        # In stage 2 QEMU's -tpmdev emulator teardown sends swtpm its shutdown
        # command, so cleanup() first announces "peer stopping" ("p"), the daemon
        # exits cleanly on its own, and only then "s" arrives.
        self.write_command(child, "p")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        self.assert_exited(fd)
        self.write_command(child, "s")
        code, output = self.finish(child)
        self.assertEqual(code, 0, output)
        self.assertFalse(self.pidfile.exists())

    def test_stage_two_peer_stop_then_shutdown_while_daemon_alive_is_clean(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        self.write_command(child, "s")
        code, output = self.finish(child)
        self.assertEqual(code, 0, output)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())

    def test_peer_stop_with_daemon_unlinked_pidfile_before_exit_is_clean(self):
        # A peer-stopped daemon may unlink its pidfile and then linger before it
        # exits cleanly (swtpm removes its pidfile before the process exits).
        # "s" can land inside that window: the supervisor must wait for the exit
        # within the bound instead of failing on the temporarily missing pidfile.
        child = self.start(mode="unlink-wait", stage=1, timeout="5")
        fd = self.ready(child)
        self.write_command(child, "p")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while os.path.lexists(self.pidfile):
            self.assertLess(time.monotonic(), deadline, "daemon did not unlink its pidfile")
            time.sleep(0.01)
        self.write_command(child, "s")
        code, output = self.finish(child)
        self.assertEqual(code, 0, output)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())

    def test_peer_stop_and_shutdown_in_one_write_with_stdin_open_is_clean(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        self.write_command(child, "ps")
        # Keep stdin open: only the real "s" byte must unblock the supervisor.
        # A regression to read(1) would buffer the "s" beside the "p" and hang.
        self.assertEqual(child.wait(timeout=5), 0)
        output, error = child.communicate(timeout=5)
        self.assertEqual(child.returncode, 0, output + error)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())

    def test_duplicate_peer_stopping_command_is_invalid(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        self.write_command(child, "p")
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("invalid supervisor command", output)
        self.assertFalse(self.pidfile.exists())

    def test_exit_winning_the_race_with_shutdown_is_a_failure(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        os.kill(child.pid, signal.SIGSTOP)
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        self.assert_exited(fd)
        self.write_command(child, "s")
        os.kill(child.pid, signal.SIGCONT)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("owned daemon exited before shutdown", output)
        self.assertFalse(self.pidfile.exists())

    def test_nonzero_exit_winning_the_race_with_shutdown_is_a_failure(self):
        child = self.start(mode="nonzero", stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        # The supervisor must consume "p" before the stop: otherwise the nonzero
        # exit is seen in the same wake and the pidfd branch masks the "s"
        # coincidence the test is meant to exercise.
        stdin = child.stdin
        assert stdin is not None
        while struct.unpack("i", fcntl.ioctl(stdin.fileno(), termios.FIONREAD, b"\0" * 4))[0]:
            time.sleep(0.001)
        os.kill(child.pid, signal.SIGSTOP)
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        self.assert_exited(fd)
        self.write_command(child, "s")
        os.kill(child.pid, signal.SIGCONT)
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("owned daemon did not exit cleanly", output)
        self.assertFalse(self.pidfile.exists())

    def test_peer_stopping_signal_death_is_a_failure(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        self.assert_exited(fd)
        self.write_command(child, "s")
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("owned daemon did not exit cleanly", output)
        self.assertIn("daemon left pidfile after exit", output)
        self.assertTrue(self.pidfile.exists())

    def test_peer_stopping_nonzero_exit_is_a_failure(self):
        child = self.start(mode="nonzero", stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        self.assert_exited(fd)
        child.wait(timeout=5)
        output, error = child.communicate(timeout=5)
        self.assertNotEqual(child.returncode, 0, output + error)
        self.assertIn("owned daemon did not exit cleanly", output + error)
        self.assertFalse(self.pidfile.exists())

    def test_peer_stopping_exit_then_invalid_command_is_a_failure(self):
        child = self.start(stage=1)
        fd = self.ready(child)
        self.write_command(child, "p")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        self.assert_exited(fd)
        self.write_command(child, "x")
        code, output = self.finish(child)
        self.assertNotEqual(code, 0, output)
        self.assertIn("invalid supervisor command", output)
        self.assertFalse(self.pidfile.exists())

    def test_supervisor_termination_stops_owned_daemon(self):
        child = self.start()
        fd = self.ready(child)
        child.terminate()
        child.communicate(timeout=5)
        self.assert_exited(fd)
        self.assertFalse(self.pidfile.exists())

    def test_launcher_uses_persistent_supervisors_for_both_daemons(self):
        source = (REPO / "host/demo-vtpm.sh").read_text()
        self.assertIn('coproc BACKEND', source)
        self.assertIn('coproc QEMU', source)
        self.assertIn('vtpm-process.py', source)
        self.assertNotIn('backend_pid=$(cat', source)
        self.assertNotIn('qemu_pid=$(cat', source)
        self.assertNotIn('kill "$pid"', source)

    def test_actual_bash_launch_prefix_stops_both_synthetic_topologies(self):
        source = (REPO / "host/demo-vtpm.sh").read_text().split('\nfor _ in $(seq 1 60); do')[0]
        source = source.replace('REPO=$(cd "$(dirname "$0")/.." && pwd)', f'REPO={REPO}')
        tools = self.work / "tools"
        executable = tools / "usr/bin/qemu-system-aarch64"
        executable.parent.mkdir(parents=True)
        executable.symlink_to(self.child)
        for stage, early, peer in ((0, False, False), (1, False, True), (0, True, False),
                                   (1, True, False), (0, False, True)):
            with self.subTest(stage=stage, early=early, peer=peer):
                suffix = f"{stage}-{early}-{peer}"
                vm = self.work / f"vm{suffix}"
                (vm / "output").mkdir(parents=True)
                (vm / "output/disk-qemu.vmdk").write_bytes(b"allocated disk")
                (vm / "output/serial.log").touch()
                work = self.work / f"evidence{suffix}"
                script = self.work / f"launch{suffix}.sh"
                script.write_text('ss() { :; }\n' + source + '\nexit 0\n')
                env = dict(os.environ, SIGNET_VM=str(vm), SIGNET_PORT="2235", SIGNET_WORK=str(work),
                           SIGNET_SWTPM=str(self.child), SIGNET_ARM_TOOLS=str(tools), SIGNET_STAGE2=str(stage))
                if early:
                    env["SIGNET_TEST_QEMU_EARLY"] = "1"
                if peer:
                    # The fake QEMU's SIGTERM handler signals the marker-recorded fake
                    # swtpm to exit on its own, as the -tpmdev teardown does in stage 2.
                    env["SIGNET_TEST_QEMU_PEER"] = "1"
                    env["SIGNET_TEST_MARKER"] = str(self.work / f"owned.pid-{suffix}")
                result = subprocess.run(["bash", str(script), "--run-only"], env=env,
                                        capture_output=True, text=True, timeout=10)
                if early or (peer and stage == 0):
                    # A failed run must still exit with a real positive status, not
                    # die of a signal: without `trap '' PIPE`, writing "s" to the
                    # already-exited QEMU supervisor kills the shell with SIGPIPE
                    # (Python returncode -13, i.e. shell status 141).
                    self.assertGreater(result.returncode, 0, result.stdout + result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((vm / "output/qemu.pid").exists())
                self.assertFalse(list(work.glob("tpm.*/swtpm.pid")))

    def test_sigterm_during_launcher_readiness_stops_adopted_daemon(self):
        source = (REPO / "host/demo-vtpm.sh").read_text().split('\nfor _ in $(seq 1 60); do')[0]
        source = source.replace('REPO=$(cd "$(dirname "$0")/.." && pwd)', f'REPO={REPO}')
        vm = self.work / "vm"
        (vm / "output").mkdir(parents=True)
        work = self.work / "evidence"
        script = self.work / "launch.sh"
        script.write_text('ss() { :; }\n' + source + '\nexit 0\n')
        env = dict(os.environ, SIGNET_VM=str(vm), SIGNET_PORT="2235", SIGNET_WORK=str(work),
                   SIGNET_SWTPM=str(self.child), SIGNET_STAGE2="0", SIGNET_TEST_MARKER=str(self.marker),
                   SIGNET_TEST_DELAY_PID="1")
        child = subprocess.Popen(["bash", str(script), "--run-only"], env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.children.append(child)
        shell_fd = os.pidfd_open(child.pid)
        self.handles.append(shell_fd)
        deadline = time.monotonic() + 3
        while not self.marker.exists():
            self.assertLess(time.monotonic(), deadline, "synthetic daemon did not launch")
            time.sleep(0.01)
        fd = os.pidfd_open(int(self.marker.read_text()))
        self.handles.append(fd)
        self.assertFalse(list(work.glob("tpm.*/swtpm.pid")))
        signal.pidfd_send_signal(shell_fd, signal.SIGTERM)
        output, error = child.communicate(timeout=5)
        self.assertNotEqual(child.returncode, 0, output + error)
        self.assert_exited(fd)
        self.assertFalse(list(work.glob("tpm.*/swtpm.pid")))

    def test_demo_cleanup_propagates_trial_failure_through_failing_teardown(self):
        # demo-vtpm.sh's EXIT trap must keep the trial's non-zero status
        # even when the supervisor teardown steps (cp/printf/wait) also fail, and
        # must still surface a failure when teardown breaks an otherwise clean run.
        source = (REPO / "host/demo-vtpm.sh").read_text()
        body = source.split("cleanup() {", 1)[1].split("\n}\ntrap cleanup EXIT", 1)[0]
        for failing_status in ("5", "7", "42"):
            with self.subTest(status=failing_status):
                script = "cleanup() {" + body + "\n}\n"
                script += (
                    "backend_supervisor=1\nqemu_supervisor=1\nSTAGE2=1\n"
                    "backend_input=3\nqemu_input=4\n"
                    "SIGNET_VM=/tmp\nSIGNET_WORK=/tmp\n"
                    "cp() { return 1; }\n"
                    "printf() { return 1; }\n"
                    "wait() { return 9; }\n"
                    "trap cleanup EXIT\n"
                    "exit " + failing_status + "\n"
                )
                result = subprocess.run(["bash", "-c", script], capture_output=True)
                self.assertEqual(result.returncode, int(failing_status), result.stderr.decode())
        # A clean run (status 0) whose teardown fails must become a non-zero exit.
        script = "cleanup() {" + body + "\n}\n"
        script += (
            "backend_supervisor=\nqemu_supervisor=1\nSTAGE2=0\n"
            "qemu_input=4\n"
            "SIGNET_VM=/tmp\nSIGNET_WORK=/tmp\n"
            "cp() { return 1; }\n"
            "printf() { return 1; }\n"
            "wait() { return 9; }\n"
            "trap cleanup EXIT\n"
            "exit 0\n"
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

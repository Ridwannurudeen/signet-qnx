import ast
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import select
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


REPO = Path(__file__).resolve().parents[1]
# Written in pieces so this file does not itself contain the words it forbids in public text.
INTERNAL_WORDS = ("slots?", "la" + "nes?", "le" + "ad", "post-D/E")
DOC = REPO / "markdown/signet-tpm-measured-boot/signet-tpm-measured-boot.md"
PCR9 = "verdict: FAIL, PCR 9 differs from the release reference"
PCR4 = "verdict: FAIL, the firmware PCR 4 prediction does not match the quoted PCR digest"
CONTROLLER = "== the quote from the tampered boot is rejected against the release reference"
KERNEL = "== firmware tamper: flip one procnto-smp-instr byte without rebuilding the image"


class HostPreparationTests(unittest.TestCase):
    def setUp(self):
        self.doc = DOC.read_text()
        # Native Linux temporary files are needed for real mode/inode/FIFO checks;
        # DrvFS without metadata cannot represent these ownership fixtures.
        self.directory = tempfile.TemporaryDirectory(prefix="signet-s4-fixture-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        guard = self.root / "guard"
        guard.mkdir()
        (guard / "ssh").write_text("#!/bin/sh\necho FORBIDDEN_REAL_SSH >&2\nexit 99\n")
        (guard / "ssh").chmod(0o700)
        (guard / "ssh-keyscan").write_text("#!/bin/sh\necho FORBIDDEN_REAL_SSH_KEYSCAN >&2\nexit 99\n")
        (guard / "ssh-keyscan").chmod(0o700)

    def shell(self, source, timeout=5):
        environment = dict(os.environ, PATH=str(self.root / "guard") + ":" + os.environ["PATH"])
        process = subprocess.Popen(
            ["bash", "--noprofile", "--norc", "-s"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True, env=environment,
        )
        try:
            stdout, stderr = process.communicate(source, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise
        return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)

    def function(self, name):
        match = re.search(r"^" + name + r"\(\) \{.*?^\}$", self.doc, re.M | re.S)
        self.assertIsNotNone(match, f"missing documented {name}")
        return match[0]

    def optional(self, transcript, status=0, tee_status=0, shutdown_status=0, enrollment=0,
                 write_key=True, faults=""):
        section = self.doc.split("## Optional: configured firmware measurement", 1)[1]
        block = re.search(r"```bash\n(.*?)\n```", section, re.S)[1]
        log = self.root / "input.log"
        log.write_text(transcript)
        setup = self.trust_setup(recovery=shutdown_status, enrollment=enrollment) + f"""
export FIXTURE_WRITE_HOST_KEY={int(write_key)}
test() {{ if [ "$1" = -r ]; then return 0; fi; builtin test "$@"; }}
timeout() {{ shift 2; "$@"; }}
bash() {{
  if [ "$1" = host/demo.sh ]; then cat {shlex.quote(str(log))}; return {status}; fi
  if [ "$1" = host/stop-vm.sh ]; then return 0; fi
  return 98
}}
"""
        if tee_status:
            setup += f'tee() {{ command tee "$@"; return {tee_status}; }}\n'
        return self.shell(setup + faults + "\n" + block + "\necho ACCEPTED\n")

    def test_optional_storage_failures_cannot_prevent_owned_recovery(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for leaf in ("demo.status", "enrollment.status", "shutdown.status"):
            with self.subTest(leaf=leaf):
                faults = f'tee() {{ mkdir "$ALLOCATION/{leaf}"; command tee "$@"; }}\n'
                result = self.optional(valid, faults=faults)
                calls = self.root / "artifacts/recovery.calls"
                self.assertTrue(calls.is_file(), result.stderr)
                self.assertEqual(len(calls.read_text().splitlines()), 1)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ACCEPTED", result.stdout)
                self.assertIn("evidence", result.stderr)
                self.assertNotIn("FORBIDDEN_REAL_SSH", result.stderr)
                allocation = self.root / "artifacts/uefi"
                self.assertEqual((allocation / "reporting.status").read_text(), "1\n")
                for name, value in (("demo.status", "0\n0\n"),
                                    ("enrollment.status", "0\n"), ("shutdown.status", "0\n")):
                    if name != leaf:
                        self.assertEqual((allocation / name).read_text(), value)
            self.directory.cleanup()
            self.setUp()

    def test_real_tee_capture_and_primary_failures_still_recover_once(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for demo, recovery, expected in ((0, 0, 1), (72, 73, 72)):
            with self.subTest(demo=demo, recovery=recovery):
                faults = '''tee() {
  mkdir "$ALLOCATION/demo.log" "$ALLOCATION/demo.status"
  command tee "$@"
}
'''
                result = self.optional(valid, status=demo, shutdown_status=recovery, faults=faults)
                calls = self.root / "artifacts/recovery.calls"
                self.assertTrue(calls.is_file(), result.stderr)
                self.assertEqual(len(calls.read_text().splitlines()), 1)
                self.assertEqual(result.returncode, expected, result.stderr)
                allocation = self.root / "artifacts/uefi"
                self.assertEqual((allocation / "enrollment.status").read_text(), "skipped\n")
                self.assertIn("Is a directory", result.stderr)
                self.assertIn("evidence", result.stderr)
                if recovery:
                    self.assertIn("retain", result.stderr)
                    self.assertIn("recorded recovery", result.stderr)
            self.directory.cleanup()
            self.setUp()

    def test_shutdown_artifact_faults_preserve_status_and_inherited_recovery_output(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for fault in ("mktemp", "log", "sync-status", "recovery-status"):
            for recovery in (0, 73):
                with self.subTest(fault=fault, recovery=recovery):
                    faults = f'''cat() {{
  if [ "$1" = "$ALLOCATION/shutdown.fixture" ] && [ {shlex.quote(fault)} = log ]; then return 74; fi
  command cat "$@"
}}
mktemp() {{
  case "$*" in
    *shutdown*)
      if [ {shlex.quote(fault)} = mktemp ]; then return 74; fi
      log="$ALLOCATION/shutdown.fixture"
      : > "$log"
      if [ {shlex.quote(fault)} = log ]; then
        rm "$log"
        ln -s /dev/full "$log"
      else
        mkdir "$log.{fault}"
      fi
      printf '%s\\n' "$log"
      ;;
    *) command mktemp "$@" ;;
  esac
}}
'''
                    result = self.optional(valid, shutdown_status=recovery, faults=faults)
                    calls = self.root / "artifacts/recovery.calls"
                    self.assertTrue(calls.is_file(), result.stderr)
                    self.assertEqual(len(calls.read_text().splitlines()), 1)
                    self.assertEqual(result.returncode, recovery or 1, result.stderr)
                    self.assertIn("STOP_CALLED", result.stdout)
                    self.assertIn("evidence", result.stderr)
                    self.assertNotIn("ACCEPTED", result.stdout)
                    allocation = self.root / "artifacts/uefi"
                    self.assertEqual((allocation / "shutdown.status").read_text(), f"{recovery}\n")
                    self.assertEqual((allocation / "reporting.status").read_text(), "1\n")
                    if fault != "mktemp":
                        if fault != "sync-status":
                            self.assertEqual((allocation / "shutdown.fixture.sync-status").read_text(), "0\n")
                        if fault != "recovery-status":
                            self.assertEqual((allocation / "shutdown.fixture.recovery-status").read_text(), f"{recovery}\n")
                    if recovery:
                        self.assertIn("retain", result.stderr)
                        self.assertIn("recorded recovery", result.stderr)
                self.directory.cleanup()
                self.setUp()

    def test_standalone_stop_recovers_once_when_log_creation_fails(self):
        setup = f'''set -euo pipefail
ALLOCATION={shlex.quote(str(self.root))}
LAB="$ALLOCATION"
mktemp() {{ return 74; }}
lab_guest() {{ return 7; }}
timeout() {{ echo STOP_ON_TERMINAL; echo attempt >> "$LAB/attempts"; return 73; }}
'''
        result = self.shell(setup + self.function("lab_stop") + '\nlab_stop\necho ACCEPTED\n')
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertTrue((self.root / "attempts").is_file(), result.stderr)
        self.assertEqual((self.root / "attempts").read_text(), "attempt\n")
        self.assertIn("STOP_ON_TERMINAL", result.stdout)
        self.assertIn("evidence", result.stderr)
        self.assertIn("recorded recovery", result.stderr)

    def test_combined_enrollment_shutdown_and_reporting_failure_keeps_primary(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        faults = 'tee() { mkdir "$ALLOCATION/enrollment.status"; command tee "$@"; }\n'
        result = self.optional(valid, enrollment=71, shutdown_status=73, faults=faults)
        self.assertEqual(result.returncode, 71, result.stderr)
        self.assertEqual(len((self.root / "artifacts/recovery.calls").read_text().splitlines()), 1)
        self.assertEqual(next((self.root / "artifacts/uefi").glob("*.sync-status")).read_text(), "255\n")
        self.assertEqual(next((self.root / "artifacts/uefi").glob("*.recovery-status")).read_text(), "73\n")
        self.assertIn("recorded recovery", result.stderr)

    def test_skipped_enrollment_is_not_success(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        result = self.optional(valid, status=72)
        self.assertEqual(result.returncode, 72, result.stderr)
        self.assertEqual((self.root / "artifacts/uefi/enrollment.status").read_text(), "skipped\n")
        calls = [json.loads(line) for line in (self.root / "ssh.calls").read_text().splitlines()]
        self.assertFalse(any(call[1] for call in calls))
        self.assertEqual(len((self.root / "artifacts/recovery.calls").read_text().splitlines()), 1)

    def test_fresh_recovery_runs_before_unavailable_evidence(self):
        blocks = re.findall(r"```(?:bash|text)\n(.*?)\n```", self.doc, re.S)
        recovery = next(b for b in blocks if 'RECOVERY_LOG=$(mktemp ' in b)
        for status in (0, 73):
            with self.subTest(status=status):
                setup = f'''set -euo pipefail
ALLOCATION={shlex.quote(str(self.root))}
LAB="$ALLOCATION"
mktemp() {{ return 74; }}
timeout() {{ echo RECOVERY_ON_TERMINAL; echo attempt >> "$LAB/attempts"; return {status}; }}
'''
                result = self.shell(setup + recovery + '\necho ACCEPTED\n')
                self.assertTrue((self.root / "attempts").is_file(), result.stderr)
                self.assertEqual((self.root / "attempts").read_text(), "attempt\n")
                self.assertEqual(result.returncode, status or 1, result.stderr)
                self.assertIn("RECOVERY_ON_TERMINAL", result.stdout)
                self.assertIn("evidence", result.stderr)
                self.assertNotIn("ACCEPTED", result.stdout)
            self.directory.cleanup()
            self.setUp()

    def trust_setup(self, recovery=0, enrollment=0):
        binary = self.root / "bin"
        binary.mkdir(exist_ok=True)
        (binary / "qemu-system-x86_64").write_text("inert executable identity fixture")
        (binary / "qemu-system-x86_64").chmod(0o700)
        ssh = binary / "ssh"
        ssh.write_text('''#!/usr/bin/python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
required = ["-F", "/dev/null", "GlobalKnownHostsFile=/dev/null",
            "UserKnownHostsFile=./known_hosts"]
if not all(value in args for value in required):
    sys.exit(97)
if "StrictHostKeyChecking=accept-new" not in args and "StrictHostKeyChecking=yes" not in args:
    sys.exit(97)
root = Path(os.environ["FIXTURE_ROOT"])
store = Path.cwd() / "known_hosts"
key = "B\\n" if Path.cwd().name == "uefi" else "A\\n"
if (root / "identities.json").exists():
    key = json.loads((root / "identities.json").read_text())[Path.cwd().name] + "\\n"
enroll = "StrictHostKeyChecking=accept-new" in args
with (root / "ssh.calls").open("a") as log:
    log.write(json.dumps([str(store), enroll, args[-1]]) + "\\n")
if enroll and int(os.environ["FIXTURE_ENROLLMENT_STATUS"]):
    sys.exit(int(os.environ["FIXTURE_ENROLLMENT_STATUS"]))
if enroll and store.exists() and not store.read_text() and os.environ.get("FIXTURE_WRITE_HOST_KEY", "1") == "1":
    store.write_text(key)
if enroll and os.environ.get("FIXTURE_WRITE_HOST_KEY", "1") == "0":
    sys.exit(0)
if not store.exists() or store.read_text() != key:
    sys.exit(255)
sys.exit(0)
''')
        ssh.chmod(0o700)
        home = self.root / "home"
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        (home / ".ssh/known_hosts").write_text("poisoned global store\n")
        lab = self.root / "artifacts"
        lab.mkdir(exist_ok=True)
        failure_trap = next(line for line in self.doc.splitlines() if line.startswith("trap 'rc=$?;"))
        return f'''set -euo pipefail
umask 077
export HOME={shlex.quote(str(home))}
export PATH={shlex.quote(str(binary))}:"$PATH"
export FIXTURE_ROOT={shlex.quote(str(self.root))}
export FIXTURE_ENROLLMENT_STATUS={enrollment}
LAB={shlex.quote(str(lab))}
REPO="$LAB/source"
ALLOCATION="$LAB/bios"
SIGNET_VM="$LAB/vm-bios"
SIGNET_PORT=2226
SIGNET_SWTPM="$LAB/not-built/prefix/bin/swtpm"
timeout() {{ shift 2; "$@"; }}
python3() {{
  if [ "${{1:-}}" = "$LAB/recover.py" ]; then
    echo STOP_CALLED
    printf '%s\\n' "$2" >> "$LAB/recovery.calls"
    return {recovery}
  fi
  command python3 "$@"
}}
{self.function("lab_guest")}
{self.function("lab_record")}
{self.function("lab_stop")}
{failure_trap}
'''

    def recovery_source(self):
        return self.doc.split("<<'RECOVERY'\n", 1)[1].split("\nRECOVERY\n", 1)[0]

    def allocation(self):
        vm = self.root / "vm"
        (vm / "output").mkdir(parents=True, exist_ok=True)
        (vm / "tpm").mkdir(exist_ok=True)
        (vm / "output/qemu.pid").write_text("101\n")
        (vm / "tpm/swtpm.pid").write_text("102\n")
        for path in (vm / "output/qemu.pid", vm / "tpm/swtpm.pid"):
            path.chmod(0o600)
        for name in ("qemu-system-x86_64", "swtpm", "other-exe", "other/disk-qemu.vmdk"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("inert identity fixture")
        (vm / "output/disk-qemu.vmdk").write_text("inert disk identity fixture")
        record = self.root / "allocation.json"
        record.write_text(json.dumps(dict(vm=str(vm), swtpm=str(self.root / "swtpm"),
                                         qemu=str(self.root / "qemu-system-x86_64"),
                                         disk=str(vm / "output/disk-qemu.vmdk"))))
        return record

    def recover(self, record, mode="normal"):
        source = self.recovery_source()
        data = json.loads(record.read_text())
        vm = Path(data["vm"])
        states = {101: "live", 102: "live"}
        signals = []
        polls = []
        original_read = Path.read_bytes
        original_resolve, original_stat = Path.resolve, Path.stat
        original_iterdir = Path.iterdir
        original_open, original_close = os.open, os.close
        original_fstat = os.fstat
        real_fds, pidfds = set(), set()
        opened, closed = [], []
        disk_identity = original_stat(Path(data["disk"]))
        qemu_identity = original_stat(Path(data["qemu"]))
        swtpm_identity = original_stat(Path(data["swtpm"]))
        wrong_identity = original_stat(self.root / "other-exe")
        if mode == "disk-replaced":
            disk = Path(data["disk"])
            disk.rename(disk.with_suffix(".old"))
            disk.write_text("replacement")

        def read_bytes(path):
            if str(path).startswith("/proc/"):
                pid = int(path.parts[2])
                args = (["qemu-system-x86_64", "-pidfile", "output/qemu.pid", "-drive",
                         "file=output/disk-qemu.vmdk,if=none,id=drv0"]
                        if pid == 101 else [data["swtpm"], "--tpmstate",
                        f"dir={vm}/tpm", "--pid", f"file={vm}/tpm/swtpm.pid"])
                if mode == "wrong-identity" and pid == 102:
                    args[0] = "/unrelated/process"
                if mode == "wrong-pid-arg" and pid == 101:
                    args[2] = "unrelated/qemu.pid"
                if mode == "wrong-drive-arg" and pid == 101:
                    args[4] = "file=unrelated/disk-qemu.vmdk,if=none,id=drv0"
                if mode == "wrong-state-arg" and pid == 102:
                    args[2] = "dir=/unrelated/tpm"
                if mode == "wrong-swtpm-pid-arg" and pid == 102:
                    args[4] = "file=/unrelated/swtpm.pid"
                return "\0".join(args).encode() + b"\0"
            return original_read(path)

        def resolve(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                if path.parts[2] == "101":
                    return Path("/")
                return self.root / "other" if mode == "wrong-cwd" else vm
            return original_resolve(path, *args, **kwargs)

        def path_stat(path, *args, **kwargs):
            name = str(path)
            if name.startswith("/proc/"):
                if mode == "inaccessible":
                    raise PermissionError(name)
                if name.endswith("/exe"):
                    if mode == "metadata-exit":
                        states[int(path.parts[2])] = "exited"
                    if mode == "validated-exit" and "/102/" in name:
                        states[101] = "exited"
                    if mode == "replace-before-signal" and "/102/" in name:
                        leaf = vm / "tpm/swtpm.pid"
                        leaf.unlink()
                        leaf.write_text("102\n")
                        leaf.chmod(0o600)
                    if mode == "wrong-exe" or (mode == "wrong-swtpm-exe" and "/102/" in name):
                        return wrong_identity
                    return qemu_identity if "/101/" in name else swtpm_identity
                if name.endswith("/fd/8"):
                    raise FileNotFoundError(name)  # unrelated descriptor closed during scan
                if mode in ("wrong-disk", "no-disk"):
                    return original_stat(self.root / "other/disk-qemu.vmdk")
                return disk_identity
            result = original_stat(path, *args, **kwargs)
            return result

        def iterdir(path):
            if str(path) == "/proc/101/fd":
                if mode == "no-disk":
                    return iter([path / "8"])
                return iter([path / "8", path / "7"])
            return original_iterdir(path)

        def file_open(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            real_fds.add(fd)
            opened.append(fd)
            return fd

        def close(fd):
            closed.append(fd)
            if fd in real_fds:
                real_fds.remove(fd)
                original_close(fd)
            else:
                self.assertIn(fd, pidfds)
                pidfds.remove(fd)

        def fstat(fd):
            result = original_fstat(fd)
            if mode == "foreign-owner" and result.st_ino == original_stat(vm / "tpm/swtpm.pid").st_ino:
                values = list(result)
                values[4] = os.getuid() + 1
                return os.stat_result(values)
            return result

        def pidfd_open(pid):
            self.assertIn(pid, states, "fixture must never open a real PID")
            if mode == "already-exited" or (mode == "second-esrch" and pid == 102):
                raise ProcessLookupError(pid)
            fd = pid + 100000
            pidfds.add(fd)
            opened.append(fd)
            if mode == "prevalidation-exit":
                states[pid] = "exited"
            return fd

        def send_signal(fd, sig):
            pid = fd - 100000
            self.assertIn(pid, states, "fixture must never signal a real PID")
            signals.append((pid, sig))
            if mode == "unconfirmed-esrch":
                raise ProcessLookupError(pid)
            if mode == "unconfirmed" and pid == 102:
                return
            if mode == "escalate" and sig == signal.SIGTERM:
                return
            states[pid] = "exited"
            if mode == "coupled":
                states[102] = "exited"
            if mode == "signal-esrch":
                raise ProcessLookupError(pid)
            if mode == "changed-pidfile":
                (vm / "tpm/swtpm.pid").write_text("103\n")
            if mode in ("replace-same", "replace-symlink", "replace-dangling") and pid == 101:
                leaf = vm / "tpm/swtpm.pid"
                leaf.unlink()
                if mode == "replace-same":
                    leaf.write_text("102\n")
                    leaf.chmod(0o600)
                else:
                    leaf.symlink_to(self.root / ("swtpm" if mode == "replace-symlink" else "absent"))
            if mode == "changed-raw" and pid == 101:
                (vm / "tpm/swtpm.pid").write_text("102 \n")
            if mode in ("unlink-qemu", "unlink-swtpm", "unlink-both"):
                leaf = vm / ("output/qemu.pid" if pid == 101 else "tpm/swtpm.pid")
                if mode == "unlink-both" or mode == ("unlink-qemu" if pid == 101 else "unlink-swtpm"):
                    leaf.unlink()

        class Poll:
            def register(self, fd, event):
                self.pid = fd - 100000

            def poll(self, milliseconds):
                polls.append(milliseconds)
                if mode in ("poll-error", "poll-invalid") or (mode == "exit-poll-error" and states[self.pid] == "exited"):
                    flag = select.POLLNVAL if mode == "poll-invalid" else select.POLLERR
                    return [(self.pid + 100000, flag)]
                return [(self.pid + 100000, select.POLLIN)] if states[self.pid] == "exited" else []

        output = io.StringIO()
        with mock.patch.object(os, "pidfd_open", side_effect=pidfd_open), \
             mock.patch.object(signal, "pidfd_send_signal", side_effect=send_signal), \
             mock.patch.object(select, "poll", Poll), \
             mock.patch.object(os, "open", side_effect=file_open), \
             mock.patch.object(os, "close", side_effect=close), \
             mock.patch.object(os, "fstat", side_effect=fstat), \
             mock.patch.object(Path, "read_bytes", read_bytes), \
             mock.patch.object(Path, "resolve", resolve), \
             mock.patch.object(Path, "stat", path_stat), \
             mock.patch.object(Path, "iterdir", iterdir), \
             mock.patch("sys.argv", ["recover.py", str(record)]), \
             contextlib.redirect_stdout(output):
            try:
                exec(compile(source, "documented-recovery", "exec"), {})
                status = 0
            except (SystemExit, OSError) as error:
                output.write(str(error))
                status = 1
        self.assertEqual(real_fds, set(), "leaked real fixture descriptor")
        self.assertEqual(pidfds, set(), "leaked synthetic pidfd")
        self.assertEqual(len(opened), len(closed))
        return status, output.getvalue(), signals, polls, len(closed)

    def test_optional_wrong_nonce_is_not_tamper_evidence(self):
        transcript = CONTROLLER + "\nverdict: FAIL, the quote answers a different nonce\n"
        transcript += KERNEL + "\n" + PCR4 + "\n"
        result = self.optional(transcript)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        allocation = self.root / "artifacts/uefi"
        self.assertIn("STOP_CALLED", result.stdout)
        self.assertEqual((allocation / "shutdown.status").read_text(), "0\n")
        self.assertEqual(next(allocation.glob("*.sync-status")).read_text(), "0\n")
        self.assertEqual(next(allocation.glob("*.recovery-status")).read_text(), "0\n")

    def test_optional_accepts_only_phase_specific_diagnostics(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for transcript in (valid, valid.replace("\n", "\r\n")):
            with self.subTest(valid=transcript):
                result = self.optional(transcript)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("STOP_CALLED", result.stdout)
                # Each run gets a separate fresh allocation.
                self.directory.cleanup()
                self.setUp()
        for expected in (PCR9, PCR4):
            for replacement in ("", "verdict: FAIL, the quote answers a different nonce",
                                "verdict: FAIL, signature does not verify"):
                with self.subTest(expected=expected, replacement=replacement):
                    result = self.optional(valid.replace(expected, replacement))
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertEqual((self.root / "artifacts/uefi/shutdown.status").read_text(), "0\n")
                    self.directory.cleanup()
                    self.setUp()
        for wrong in (
            valid.replace(CONTROLLER + "\n" + PCR9, PCR9 + "\n" + CONTROLLER),
            valid.replace(KERNEL + "\n" + PCR4, "== other phase\n" + PCR4 + "\n" + KERNEL),
            valid.replace(PCR9, PCR4).replace(KERNEL + "\n" + PCR4, KERNEL + "\n" + PCR9),
        ):
            with self.subTest(wrong=wrong):
                result = self.optional(wrong)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual((self.root / "artifacts/uefi/shutdown.status").read_text(), "0\n")
                self.directory.cleanup()
                self.setUp()

    def test_optional_pipeline_status_and_transcript_survive_failure(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for status, tee_status, shutdown in ((1, 0, 0), (2, 0, 0), (124, 0, 0),
                                           (137, 0, 0), (0, 74, 0), (0, 0, 124)):
            with self.subTest(status=status, tee=tee_status, shutdown=shutdown):
                result = self.optional(valid, status, tee_status, shutdown)
                self.assertEqual(result.returncode, status or tee_status or shutdown, result.stderr)
                self.assertIn("STOP_CALLED", result.stdout)
                artifacts = self.root / "artifacts/uefi"
                self.assertEqual((artifacts / "demo.status").read_text(), f"{status}\n{tee_status}\n")
                self.assertEqual((artifacts / "demo.log").read_text(), valid)
                self.directory.cleanup()
                self.setUp()

    def test_owned_recovery_confirms_both_before_retiring_pidfiles(self):
        record = self.allocation()
        status, output, signals, polls, closed = self.recover(record)
        self.assertEqual(status, 0, output)
        self.assertEqual(signals, [(101, signal.SIGTERM), (102, signal.SIGTERM)])
        self.assertGreaterEqual(closed, 5)
        self.assertFalse(list((self.root / "vm").rglob("*.pid")))
        self.assertIn("confirmed exited: owned QEMU and swtpm", output)

    def test_recovery_escalates_only_owned_pidfds_with_bounded_polls(self):
        status, output, signals, polls, closed = self.recover(self.allocation(), "escalate")
        self.assertEqual(status, 0, output)
        self.assertEqual(signals, [(101, signal.SIGTERM), (101, signal.SIGKILL),
                                   (102, signal.SIGTERM), (102, signal.SIGKILL)])
        self.assertEqual(set(polls), {0, 10000, 5000})

    def test_recovery_refuses_identity_cwd_or_unconfirmed_exit(self):
        for mode in ("wrong-identity", "wrong-cwd", "unconfirmed", "changed-pidfile", "unconfirmed-esrch", "exit-poll-error"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertNotEqual(status, 0)
                self.assertNotIn("confirmed exited:", output)
                self.assertEqual(len(list((self.root / "vm").rglob("*.pid"))), 2)
                if mode in ("wrong-identity", "wrong-cwd"):
                    self.assertEqual(signals, [])

    def test_recovery_rejects_missing_invalid_and_symlink_pidfiles(self):
        for value in ("", "0", "1", "-2", "garbage", "9" * 100, "١٠٢", None,
                      "symlink", "dangling", "fifo", "directory"):
            with self.subTest(value=value):
                record = self.allocation()
                pidfile = self.root / "vm/tpm/swtpm.pid"
                if value in (None, "symlink", "dangling", "fifo", "directory"):
                    pidfile.unlink()
                    if value in ("symlink", "dangling"):
                        target = self.root / "foreign.pid"
                        if value == "symlink":
                            target.write_text("102\n")
                        pidfile.symlink_to(target)
                    elif value == "fifo":
                        os.mkfifo(pidfile, 0o600)
                    elif value == "directory":
                        pidfile.mkdir()
                else:
                    pidfile.write_text(value)
                status, output, signals, polls, closed = self.recover(record)
                self.assertNotEqual(status, 0)
                self.assertEqual(signals, [])
                self.assertTrue((self.root / "vm/output/qemu.pid").exists())
                if pidfile.is_symlink():
                    pidfile.unlink()
                elif value in ("fifo", "directory"):
                    pidfile.rmdir() if value == "directory" else pidfile.unlink()

    def test_recovery_refuses_initial_esrch_and_prevalidation_exit(self):
        for mode in ("already-exited", "second-esrch", "prevalidation-exit", "metadata-exit"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertNotEqual(status, 0, output)
                self.assertEqual(signals, [])
                self.assertEqual(len(list((self.root / "vm").rglob("*.pid"))), 2)

    def test_recovery_exact_executable_disk_and_file_bindings(self):
        for mode in ("wrong-exe", "wrong-swtpm-exe", "wrong-disk", "no-disk",
                     "disk-replaced", "inaccessible", "foreign-owner", "replace-before-signal",
                     "wrong-pid-arg", "wrong-drive-arg", "wrong-state-arg", "wrong-swtpm-pid-arg"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertNotEqual(status, 0, output)
                self.assertEqual(signals, [])
                self.assertTrue((self.root / "vm/output/qemu.pid").exists())

    def test_recovery_accepts_daemon_self_removal_and_coupled_exit(self):
        for mode in ("normal", "unlink-qemu", "unlink-swtpm", "unlink-both", "coupled",
                     "signal-esrch", "validated-exit"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertEqual(status, 0, output)
                self.assertFalse(list((self.root / "vm").rglob("*.pid")))
                if mode == "coupled":
                    self.assertEqual(signals, [(101, signal.SIGTERM)])

    def test_recovery_preserves_all_survivors_when_one_leaf_changes(self):
        for mode in ("changed-raw", "replace-same", "replace-symlink", "replace-dangling"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertNotEqual(status, 0, output)
                self.assertEqual(signals, [(101, signal.SIGTERM), (102, signal.SIGTERM)])
                self.assertTrue((self.root / "vm/output/qemu.pid").exists())
                leaf = self.root / "vm/tpm/swtpm.pid"
                self.assertTrue(leaf.exists() or leaf.is_symlink())
                leaf.unlink()

    def test_recovery_does_not_treat_poll_errors_as_exit(self):
        for mode in ("poll-error", "poll-invalid"):
            with self.subTest(mode=mode):
                status, output, signals, polls, closed = self.recover(self.allocation(), mode)
                self.assertNotEqual(status, 0)
                self.assertNotIn("confirmed exited:", output)
                self.assertEqual(signals, [])
                self.assertEqual(len(list((self.root / "vm").rglob("*.pid"))), 2)

    def test_recovery_accepts_pidfiles_only_owner_can_write(self):
        for mode, accepted in ((0o600, True), (0o644, True), (0o640, True), (0o400, True),
                               (0o664, False), (0o646, False), (0o666, False),
                               (0o620, False), (0o602, False)):
            with self.subTest(mode=oct(mode)):
                record = self.allocation()
                for leaf in ("output/qemu.pid", "tpm/swtpm.pid"):
                    (self.root / "vm" / leaf).chmod(mode)
                status, output, signals, polls, closed = self.recover(record)
                self.assertEqual(status == 0, accepted, output)
                if not accepted:
                    self.assertEqual(signals, [])
                    self.assertIn("cannot write", output)
                    self.assertEqual(len(list((self.root / "vm").rglob("*.pid"))), 2)
                self.directory.cleanup()
                self.setUp()

    def test_builds_use_umask_022_and_every_boot_keeps_the_private_umask(self):
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        boots = [b for b in blocks if "host/run-vm.sh" in b]
        self.assertEqual(len(boots), 3)
        calls = self.root / "calls"
        home = self.root / "home"
        home.mkdir()
        source = f"""unset SIGNET_VM
export HOME={shlex.quote(str(home))}
SIGNET_PORT=0
SIGNET_ARCH=x86_64
ALLOCATION={shlex.quote(str(self.root))}
bash() {{ printf '%s %s\n' "$1" "$(umask)" >> {shlex.quote(str(calls))}; }}
make() {{ printf 'make %s\n' "$(umask)" >> {shlex.quote(str(calls))}; }}
lab_guest() {{ :; }}
lab_stop() {{ :; }}
lab_wait_ssh() {{ :; }}
umask 022
""" + blocks[0] + "\n" + "\n".join(boots) + "\n"
        result = self.shell(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls.read_text().splitlines(), [
            "host/build-swtpm.sh 0022", "make 0022", "image/build-image.sh 0022",
            "host/run-vm.sh 0077", "host/run-vm.sh 0077", "host/run-vm.sh 0077"])
        # swtpm creates its PID file with mode 0644 filtered by the caller's umask
        # (pidfile.c at the pinned revision); recovery must accept that file at every boot.
        for line in calls.read_text().splitlines()[3:]:
            umask = int(line.split()[1], 8)
            record = self.allocation()
            (self.root / "vm/tpm/swtpm.pid").chmod(0o644 & ~umask)
            status, output, signals, polls, closed = self.recover(record)
            self.assertEqual(status, 0, output)

    def test_firmware_demo_builds_under_022_and_its_pidfile_is_recoverable(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        faults = '''bash() {
  if [ "$1" = host/demo.sh ]; then umask > "$LAB/demo.umask"; cat "$FIXTURE_ROOT/input.log"; return 0; fi
  return 98
}
'''
        result = self.optional(valid, faults=faults)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "artifacts/demo.umask").read_text(), "0022\n")
        self.assertEqual(stat.S_IMODE((self.root / "artifacts/uefi/demo.log").stat().st_mode), 0o600)
        record = self.allocation()
        (self.root / "vm/tpm/swtpm.pid").chmod(0o644 & ~0o022)
        status, output, signals, polls, closed = self.recover(record)
        self.assertEqual(status, 0, output)

    def test_two_allocations_use_private_trust_and_real_documented_stop(self):
        setup = self.trust_setup()
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        source = setup + '''
lab_record
lab_guest 60 true enroll
lab_guest 60 true
lab_stop
test "$(cat "$ALLOCATION/known_hosts")" = A
lab_guest 60 true
lab_stop
'''
        section = self.doc.split("## Optional: configured firmware measurement", 1)[1]
        block = re.search(r"```bash\n(.*?)\n```", section, re.S)[1]
        source += f'''
test() {{ if [ "$1" = -r ]; then return 0; fi; builtin test "$@"; }}
bash() {{ printf '%s' {shlex.quote(valid)}; }}
''' + block
        result = self.shell(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "artifacts/bios/known_hosts").read_text(), "A\n")
        self.assertEqual((self.root / "artifacts/uefi/known_hosts").read_text(), "B\n")
        for allocation in ("bios", "uefi"):
            directory = self.root / "artifacts" / allocation
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((directory / "known_hosts").stat().st_mode), 0o600)
        self.assertEqual((self.root / "home/.ssh/known_hosts").read_text(), "poisoned global store\n")
        self.assertEqual(len((self.root / "artifacts/recovery.calls").read_text().splitlines()), 3)
        calls = [json.loads(line) for line in (self.root / "ssh.calls").read_text().splitlines()]
        self.assertEqual(sum(call[1] for call in calls), 2)
        for allocation in ("bios", "uefi"):
            record = json.loads((self.root / "artifacts" / allocation / "allocation.json").read_text())
            self.assertEqual(record["port"], "2226")
            self.assertEqual(record["qemu"], str(self.root / "bin/qemu-system-x86_64"))
            self.assertEqual(record["disk"], record["vm"] + "/output/disk-qemu.vmdk")
            self.assertFalse(Path(record["swtpm"]).exists())

    def test_established_trust_damage_preserves_sync_and_recovery_failures(self):
        for damage in ('printf changed > "$ALLOCATION/known_hosts"',
                       'rm "$ALLOCATION/known_hosts"', ': > "$ALLOCATION/known_hosts"',
                       'printf A > "$ALLOCATION/known_hosts"',
                       'printf \'{"bios":"changed"}\' > "$FIXTURE_ROOT/identities.json"'):
            with self.subTest(damage=damage):
                setup = self.trust_setup(recovery=73)
                result = self.shell(setup + '''
lab_record
lab_guest 60 true enroll
printf 'partial quote' > "$ALLOCATION/partial"
printf '124\\n' > "$ALLOCATION/failure.original.status"
''' + damage + '\nlab_stop\necho ACCEPTED\n')
                self.assertEqual(result.returncode, 255, result.stderr)
                allocation = self.root / "artifacts/bios"
                self.assertEqual(next(allocation.glob("*.sync-status")).read_text(), "255\n")
                self.assertEqual(next(allocation.glob("*.recovery-status")).read_text(), "73\n")
                self.assertEqual((allocation / "failure.original.status").read_text(), "124\n")
                self.assertEqual((allocation / "partial").read_text(), "partial quote")
                self.assertIn("255\n", [p.read_text() for p in allocation.glob("failure.*.status")])
                self.assertTrue((self.root / "artifacts/recovery.calls").is_file())
                self.directory.cleanup()
                self.setUp()

    def test_optional_enrollment_and_combined_failures_keep_precedence(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        for demo, tee, enroll, recovery, expected in ((0, 0, 71, 73, 71),
                                                     (72, 74, 71, 73, 72),
                                                     (0, 74, 71, 73, 74)):
            with self.subTest(demo=demo, tee=tee, enrollment=enroll):
                result = self.optional(valid, demo, tee, recovery, enroll)
                self.assertEqual(result.returncode, expected, result.stderr)
                allocation = self.root / "artifacts/uefi"
                self.assertEqual((allocation / "demo.status").read_text(), f"{demo}\n{tee}\n")
                self.assertEqual((allocation / "demo.log").read_text(), valid)
                self.assertEqual((allocation / "enrollment.status").read_text(), f"{enroll if not demo and not tee else 'skipped'}\n")
                self.assertEqual((allocation / "shutdown.status").read_text(), "255\n")
                self.assertEqual(next(allocation.glob("*.sync-status")).read_text(), "255\n")
                self.assertEqual(next(allocation.glob("*.recovery-status")).read_text(), "73\n")
                self.assertEqual(next(allocation.glob("failure.*.status")).read_text(), f"{expected}\n")
                self.assertTrue((self.root / "artifacts/recovery.calls").is_file())
                self.directory.cleanup()
                self.setUp()

    def test_enrollment_is_once_and_record_never_overwrites_trust(self):
        setup = self.trust_setup()
        result = self.shell(setup + '''
lab_record
lab_guest 60 true enroll
lab_guest 60 true enroll
''')
        self.assertEqual(result.returncode, 255, result.stderr)
        store = self.root / "artifacts/bios/known_hosts"
        self.assertEqual(store.read_text(), "A\n")
        result = self.shell(setup + '\nlab_record\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(store.read_text(), "A\n")

    def test_enrollment_requires_written_private_store_even_after_ssh_success(self):
        valid = CONTROLLER + "\n" + PCR9 + "\n" + KERNEL + "\n" + PCR4 + "\n"
        result = self.optional(valid, write_key=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        allocation = self.root / "artifacts/uefi"
        self.assertEqual((allocation / "enrollment.status").read_text(), "1\n")
        self.assertEqual(next(allocation.glob("*.sync-status")).read_text(), "255\n")
        self.assertEqual(next(allocation.glob("*.recovery-status")).read_text(), "0\n")
        self.assertIn("STOP_CALLED", result.stdout)

    def test_stalled_sync_still_recovers_and_preserves_sync_status(self):
        source = self.function("lab_stop")
        setup = f"""set -euo pipefail
ALLOCATION={shlex.quote(str(self.root))}
LAB="$ALLOCATION"
lab_guest() {{ command timeout --kill-after=.05s .05s sleep 3; }}
timeout() {{ printf 'confirmed exited: owned QEMU and swtpm\n'; return 0; }}
"""
        result = self.shell(setup + source + "\nlab_stop\necho ACCEPTED\n")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("confirmed exited:", result.stdout)
        self.assertNotIn("ACCEPTED", result.stdout)
        self.assertEqual(next(self.root.glob("*.sync-status")).read_text(), "124\n")
        self.assertEqual(next(self.root.glob("*.recovery-status")).read_text(), "0\n")

    def test_strict_readiness_acquisition_and_verifier_failures_recover_from_record(self):
        trap = next(line for line in self.doc.splitlines() if line.startswith("trap 'rc=$?;"))
        for stage, status in (("readiness", 124), ("acquisition", 124), ("verifier", 2)):
            with self.subTest(stage=stage):
                self.allocation()
                (self.root / "recover.py").write_text(self.recovery_source())
                sdp = self.root / "fake-ssh"
                sdp.write_text("#!/bin/sh\nprintf partial-artifact\nexec sleep 3\n")
                sdp.chmod(0o755)
                binary = self.root / "bin"
                binary.mkdir()
                (binary / "qemu-system-x86_64").write_text("inert")
                (binary / "qemu-system-x86_64").chmod(0o700)
                setup = f"""set -euo pipefail
umask 077
export PATH={shlex.quote(str(binary))}:"$PATH"
LAB={shlex.quote(str(self.root))}
ALLOCATION="$LAB/receipt"
SIGNET_VM="$LAB/vm"
SIGNET_PORT=0
SIGNET_SWTPM="$LAB/swtpm"
REPO="$LAB/source"
timeout() {{ shift 2; command timeout --kill-after=.05s .05s "$@"; }}
ssh() {{ echo FORBIDDEN_SSH >&2; return 99; }}
"""
                helper = self.function("lab_guest").replace("ssh -F /dev/null", shlex.quote(str(sdp)) + " -F /dev/null")
                action = 'lab_guest 60 true' if stage == "readiness" else 'lab_guest 60 "cat /tmp/quote" > "$LAB/partial"'
                if stage == "verifier":
                    action = 'python3 -c "import sys; sys.exit(2)"'
                result = self.shell(setup + self.function("lab_record") + "\nlab_record\n" + trap + "\n" + helper + "\n" + action + "\necho ACCEPTED\n")
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertNotIn("ACCEPTED", result.stdout)
                record = self.root / "receipt/allocation.json"
                data = json.loads(record.read_text())
                self.assertEqual(data["vm"], str(self.root / "vm"))
                self.assertEqual(data["port"], "0")
                receipt = next((self.root / "receipt").glob("failure.*.status"))
                self.assertEqual(receipt.read_text(), f"{status}\n")
                if stage == "acquisition":
                    self.assertEqual((self.root / "partial").read_text(), "partial-artifact")
                recovery = self.recover(record)
                self.assertEqual(recovery[0], 0, recovery[1])
                self.assertEqual(receipt.read_text(), f"{status}\n")
                self.directory.cleanup()
                self.setUp()

    def test_shutdown_has_bounded_sync_and_owned_exit_confirmation(self):
        source = self.function("lab_stop")
        self.assertIn("recover.py", source)
        self.assertIn("lab_guest 60 sync", source)
        self.assertIn("sync_status", source)

    def test_fresh_shell_recovery_and_failure_receipt_are_recorded(self):
        self.function("lab_record")
        self.assertIn("failure.$$.status", self.doc)
        self.assertIn('cat > "$LAB/recover.py"', self.doc)
        self.assertIn("pidfd_send_signal", self.doc)

    def test_fresh_shell_recovery_capture_preserves_earlier_failure(self):
        blocks = re.findall(r"```(?:bash|text)\n(.*?)\n```", self.doc, re.S)
        recovery = next(b for b in blocks if 'RECOVERY_LOG=$(mktemp ' in b)
        failure = self.root / "failure.original.status"
        failure.write_text("124\n")
        for status in (0, 1, 124, 137):
            with self.subTest(status=status):
                setup = f"""set -euo pipefail
ALLOCATION={shlex.quote(str(self.root))}
LAB="$ALLOCATION"
timeout() {{ printf 'recovery fixture\n'; return {status}; }}
"""
                result = self.shell(setup + recovery + "\necho COMPLETE\n")
                self.assertEqual(result.returncode, status)
                self.assertEqual("COMPLETE" in result.stdout, status == 0)
                self.assertEqual(failure.read_text(), "124\n")
        self.assertEqual(sorted(int(p.read_text()) for p in self.root.glob("recovery.*.status")),
                         [0, 1, 124, 137])

    def test_optional_host_key_exception_is_explicit(self):
        section = self.doc.split("## Optional: configured firmware measurement", 1)[1]
        self.assertIn("StrictHostKeyChecking=no", section)
        self.assertIn("UserKnownHostsFile=/dev/null", section)
        self.assertIn("allocated local port", section)

    def test_all_documented_shell_and_python_blocks_parse(self):
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        self.assertTrue(blocks)
        for index, block in enumerate(blocks):
            with self.subTest(block=index):
                result = subprocess.run(["bash", "-n"], input=block, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
        for delimiter in ("RECOVERY", "ALLOCATION_RECORD", "TRANSCRIPT"):
            source = self.doc.split(f"<<'{delimiter}'\n", 1)[1].split(f"\n{delimiter}\n", 1)[0]
            compile(source, delimiter, "exec")

    def test_metadata_walk_status_and_relative_links_remain_valid(self):
        header = self.doc.split("\n# ", 1)[0]
        self.assertIn("published:\n", header)
        self.assertIn("status: draft\n", header)
        self.assertNotIn("not yet walked", self.doc)
        self.assertIn("The default BIOS path of this lab was walked end to end in QEMU on an earlier commit", self.doc)
        self.assertIn("The optional firmware section has not been walked in this format.", self.doc)
        self.assertIn("This optional section has not been\nwalked in this format.", self.doc)
        for link in re.findall(r"\]\(([^)]+)\)", self.doc):
            if "://" not in link:
                self.assertTrue((DOC.parent / link).is_file(), link)

    def test_setup_honours_a_chosen_new_image_directory(self):
        setup = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)[0]
        home = self.root / "home"
        home.mkdir()
        chosen = self.root / "chosen-vm"
        for preset, existing, expected in ((None, False, home / "vm-signet-codelab"),
                                           (chosen, False, chosen), (chosen, True, None)):
            with self.subTest(preset=preset, existing=existing):
                if existing:
                    chosen.mkdir()
                prefix = f"unset SIGNET_VM\nexport HOME={shlex.quote(str(home))}\nexport SIGNET_PORT=0\n"
                if preset:
                    prefix += f"export SIGNET_VM={shlex.quote(str(preset))}\n"
                result = self.shell(prefix + setup + '\nprintf "%s\n" "$SIGNET_VM"\n')
                if expected is None:
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("choose a new SIGNET_VM", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, f"{expected}\n")

    def test_public_text_has_no_internal_process_words(self):
        internal = re.compile(r"\b(" + "|".join(INTERNAL_WORDS) + r")\b", re.I)
        for path in (DOC, DOC.parent / "LICENSE", REPO / "docs/codelab-qnx-format.md"):
            with self.subTest(path=path.name):
                self.assertEqual(internal.findall(path.read_text()), [])

    def _verify_parser_map(self):
        src = (REPO / "host/signet-verify").read_text()
        var_of = {}
        subs = {}
        for m in re.finditer(r'(\w+)\s*=\s*sub\.add_parser\("(\w+)"', src):
            var_of[m.group(1)] = m.group(2)
            subs[m.group(2)] = set()
        group_owner = {}
        required = {sub: [] for sub in subs}
        required_groups = {}
        for m in re.finditer(r'(\w+)\s*=\s*(\w+)\.add_mutually_exclusive_group\((.*)\)', src):
            if m.group(2) in var_of:
                group_owner[m.group(1)] = var_of[m.group(2)]
                if "required=True" in m.group(3):
                    required_groups[m.group(1)] = []
                    required[var_of[m.group(2)]].append(required_groups[m.group(1)])
        for line in src.splitlines():
            m = re.search(r'(\w+)\.add_argument\((.*)', line)
            if not m:
                continue
            sub = var_of.get(m.group(1)) or group_owner.get(m.group(1))
            if sub is None:
                continue
            flags = re.findall(r'"(--[A-Za-z0-9_][\w-]*|-[A-Za-z0-9_])"', m.group(2))
            subs[sub].update(flags)
            if m.group(1) in required_groups:
                required_groups[m.group(1)].extend(flags)
            elif "required=True" in m.group(2):
                required[sub].append(flags)
        return subs, required

    def _demo_modes(self):
        src = (REPO / "host/demo.sh").read_text()
        return set(re.findall(r"^\s*([\w-]+)(?:\|[\w-]+)?\)", src, re.M))

    def _makefile_programs(self):
        repo = REPO
        makefile = (repo / "Makefile").read_text()
        targets = re.search(r"^all:\s*(.+)$", makefile, re.M).group(1).split()
        programs = {t.rsplit("/", 1)[-1] for t in targets}
        for path in (repo / "image" / "bin").iterdir():
            programs.add(path.name)
        programs.add("tabrm")
        return programs

    def _required_guest_args(self, name):
        src = (REPO / "image" / "bin" / name).read_text()
        m = re.search(r"#\s*Usage:\s*[\w.-]+(.*)", src)
        if not m:
            return 0
        return len(m.group(1).split("[", 1)[0].split())

    def _master_contract(self, doc):
        repo = REPO
        violations = []
        flat = doc.replace("\\\n", " ")
        bash_blocks = re.findall(r"```bash\n(.*?)\n```", doc, re.S)
        commands = "\n".join(bash_blocks).replace("\\\n", " ")

        # 1. Host script paths (bash/python3 <path>) exist whatever their prefix;
        #    a bare name must be a script at the checkout root.
        scripts = set()
        for token in re.findall(r"\b(?:bash|python3?)[ \t]+([^\s;&|)]+)", doc):
            t = token.strip("'\"")
            if not t or t.startswith("-") or "$" in t:
                continue
            if "/" not in t and not re.fullmatch(r"[\w.-]+\.(?:sh|py)", t):
                continue
            scripts.add(t)
            if not (repo / t).resolve().is_file():
                violations.append(f"host script missing: {t}")
        if len(scripts) < 5:
            violations.append(f"too few host script paths: {len(scripts)}")

        # 2. signet-verify subcommands and per-subcommand long/short flags.
        subs, required_flags = self._verify_parser_map()
        verify_invocations = 0
        verify_flags_seen = set()
        for m in re.finditer(r"host/signet-verify\s+([\w-]+)", flat):
            sub = m.group(1)
            verify_invocations += 1
            if sub not in subs:
                violations.append(f"unknown signet-verify subcommand: {sub}")
                continue
            line = flat[m.start():].split("\n", 1)[0].split(">", 1)[0].split("|", 1)[0].split(";", 1)[0]
            for token in line.split():
                token = token.strip("'\"")
                if re.fullmatch(r"--[A-Za-z0-9_][\w-]*", token) or re.fullmatch(r"-[A-Za-z0-9_]", token):
                    verify_flags_seen.add(token)
                    if token not in subs[sub]:
                        violations.append(f"signet-verify {sub} uses unknown flag: {token}")
        # 2b. Every bash-block command line that names host/signet-verify, whatever
        #     precedes it, runs it with python3 (the prerequisite) and carries its
        #     subcommand's required flags (one alias each; one member of a required
        #     exclusive group). Lines are split into shell words, so neither the
        #     interpreter's spelling nor quoting or redirection can hide a flag.
        verify_commands = 0
        for line in commands.splitlines():
            if "host/signet-verify" not in line:
                continue
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            try:
                words = list(lexer)
            except ValueError as error:
                violations.append(f"signet-verify line does not parse ({error}): {line.strip()}")
                continue
            for index, word in enumerate(words):
                if not re.fullmatch(r"(?:\./)?host/signet-verify", word):
                    continue
                verify_commands += 1
                interpreter = words[index - 1] if index else "nothing"
                if interpreter != "python3":
                    violations.append(f"signet-verify run by {interpreter}, not python3")
                arguments = []
                for argument in words[index + 1:]:
                    if set(argument) <= set("();<>|&"):
                        break
                    arguments.append(argument)
                if not arguments or arguments[0] not in subs:
                    violations.append(f"signet-verify line without a known subcommand: {line.strip()}")
                    continue
                for aliases in required_flags[arguments[0]]:
                    if not set(arguments).intersection(aliases):
                        violations.append(f"signet-verify {arguments[0]} misses required flag: {'/'.join(aliases)}")
        if verify_commands < 4:
            violations.append(f"too few signet-verify commands in bash blocks: {verify_commands}")
        if verify_invocations < 2:
            violations.append(f"too few signet-verify invocations: {verify_invocations}")
        if len(verify_flags_seen) < 8:
            violations.append(f"too few distinct signet-verify flags: {len(verify_flags_seen)}")

        # 3. demo.sh modes, bare or quoted.
        modes = self._demo_modes()
        demo_invocations = 0
        for m in re.finditer(r"host/demo\.sh\s+([\'\"]?)([\w-]+)\1", doc):
            demo_invocations += 1
            if m.group(2) not in modes:
                violations.append(f"unknown demo.sh mode: {m.group(2)}")
        if demo_invocations < 1:
            violations.append(f"too few demo.sh invocations: {demo_invocations}")

        # 4. Guest programs against the image file list (Makefile all, image/bin), and
        #    tpm2_* tools against those master's own guest scripts run.
        programs = self._makefile_programs()
        tpm2_tools = set()
        for script in [*(repo / "image/bin").iterdir(), repo / "host/demo.sh"]:
            tpm2_tools.update(re.findall(r"\btpm2_[a-z]+\b", script.read_text()))
        guest_words = set(re.findall(r"lab_guest\s+\S+\s+[\'\"]?([\w-]+)", flat))
        for payload in re.findall(r"sh -c '([^']*)'", doc):
            guest_words.update(payload.split())
        guest_seen = set()
        for word in guest_words:
            if not re.fullmatch(r"(signet-[a-z0-9-]+|tpm[a-z0-9_-]+|devc-[a-z-]+|tabrm)", word):
                continue
            if word.startswith("tpm2_"):
                if word not in tpm2_tools:
                    violations.append(f"tpm2 tool not run by master's guest scripts: {word}")
                continue
            guest_seen.add(word)
            if word not in programs:
                violations.append(f"unknown guest program: {word}")
        if len(guest_seen) < 5:
            violations.append(f"too few guest programs: {len(guest_seen)}")

        # 5. Required positional arity for image/bin guest scripts.
        for name in ("signet-provision", "signet-quote", "signet-gate"):
            required = self._required_guest_args(name)
            for m in re.finditer(re.escape(name) + r"\s+([^>\n;|]*)", doc):
                count = len(m.group(1).rstrip("'\"").split())
                if count < required:
                    violations.append(f"{name} arity: {count} < {required}")

        # 6. Repo-relative paths the tutorial names must exist (with a minimum count).
        repo_paths = re.findall(r"(?:host|image|src|docs|vdev|vtpmd|markdown)/[\w.~/-]+", doc)
        for path in repo_paths:
            cleaned = path.rstrip(".,;:)]`")
            if not (repo / cleaned).exists():
                violations.append(f"tutorial references missing repo path: {path}")
        if len(repo_paths) < 10:
            violations.append(f"too few repo paths: {len(repo_paths)}")

        # 7. Exported SIGNET_* names are read by master's scripts, with accepted values.
        readers = "".join(path.read_text() for path in
                          [*sorted((repo / "host").glob("*.sh")), repo / "image/build-image.sh"])
        accepted = {m.group(1): set(m.group(2, 3)) for m in
                    re.finditer(r"(SIGNET_\w+) must be ([\w-]+) or ([\w-]+)",
                                (repo / "host/run-vm.sh").read_text())}
        exported = 0
        for line in re.findall(r"^export (.+)$", commands, re.M):
            for name, value in re.findall(r"\b(SIGNET_\w+)=(\S*)", line):
                exported += 1
                if not re.search(r"\b" + name + r"\b", readers):
                    violations.append(f"exported variable no master script reads: {name}")
                if name in accepted and "$" not in value and value.strip("'\"") not in accepted[name]:
                    violations.append(f"{name} value not accepted by host/run-vm.sh: {value}")
        if exported < 6:
            violations.append(f"too few exported SIGNET_ variables: {exported}")

        # 8. make variables are defined by master's Makefile.
        makefile = (repo / "Makefile").read_text()
        for name in re.findall(r"\bmake[ \t]+([A-Z_]+)=", commands):
            if not re.search(r"^" + name + r"\s*[?:]?=", makefile, re.M):
                violations.append(f"make variable not in Makefile: {name}")

        # 9. Expected gate, controller and verifier lines are lines master's sources print:
        #    the whole line for grep -x, a line prefix otherwise. Only the sources' own
        #    placeholders (f-string fields, joined values, $variables, % formats) after a
        #    literal line start are free.
        templates = self._output_templates()
        expectations = re.findall(r"grep -([A-Za-z]+) '((?:signet-|verdict: )[^']*)'", commands)
        for options, expected in expectations:
            if not any(self._prints(template, expected, "x" in options) for template in templates):
                violations.append(f"expected output not in master sources: {expected}")
        if len(expectations) < 5:
            violations.append(f"too few expected-output checks: {len(expectations)}")

        # 10. Every lab_* helper called in a command block is defined by the tutorial.
        defined = set(re.findall(r"^(lab_\w+)\(\) \{", commands, re.M))
        for name in sorted(set(re.findall(r"\b(lab_\w+)\b", commands)) - defined):
            violations.append(f"undefined lab helper: {name}")

        # 11. Every sha256 PCR selection in a bash block is the set master measures into
        #     (the PCRs of image/etc/signet/measure.list).
        measured = {}
        for line in (repo / "image/etc/signet/measure.list").read_text().splitlines():
            m = re.fullmatch(r"(\d+) (/\S*)", line)
            if m:
                measured[m.group(2)] = int(m.group(1))
        selection = "sha256:" + ",".join(str(pcr) for pcr in sorted(set(measured.values())))
        selections = re.findall(r"\bsha256:[\d,]*", commands)
        # Provisioning also seals to PCR 11, the boot window, which is not in the manifest.
        sealing = selection + ",11"
        for value in selections:
            if value not in (selection, sealing):
                violations.append(f"PCR selection {value} is not master's {selection}")
        if len(selections) < 5:
            violations.append(f"too few PCR selections: {len(selections)}")

        # 12. An expected "PCR N differs" rejection names exactly the PCRs measure.list
        #     assigns to the guest files the tutorial changes.
        changed = re.findall(r">>\s*(/[^\s'\"]+?)(?:\.new)?(?=[\s'\"])", commands)
        changed_pcrs = set()
        for path in changed:
            pcrs = {pcr for entry, pcr in measured.items() if path == entry or path.startswith(entry + "/")}
            if not pcrs:
                violations.append(f"changed guest file is not measured: {path}")
            changed_pcrs |= pcrs
        rejections = re.findall(r"verdict: FAIL, PCR ([\d, ]+?) differs from the release reference'", commands)
        for named in rejections:
            if {int(pcr) for pcr in named.split(", ")} != changed_pcrs:
                violations.append(f"rejection names PCR {named}, but the changed files are measured into PCR "
                                  + ", ".join(str(pcr) for pcr in sorted(changed_pcrs)))
        if not changed or not rejections:
            violations.append("no measured-file change with its expected PCR rejection")

        # 13. Each allocation (each lab_record call) enrolls its host key exactly once, on
        #     its first guest call. Helper bodies are definitions, not calls.
        calls = re.sub(r"^lab_\w+\(\) \{.*?^\}$", "", commands, flags=re.M | re.S)
        allocations = re.split(r"^lab_record$", calls, flags=re.M)[1:]
        for number, allocation in enumerate(allocations, 1):
            guest = [line for line in allocation.splitlines() if re.search(r"\blab_guest\b", line)]
            enrollments = [line for line in guest
                           if re.search(r"\blab_guest[ \t]+\S+[ \t]+\S+[ \t]+enroll\b", line)]
            if len(enrollments) != 1 or guest[0] != enrollments[0]:
                violations.append(f"allocation {number} does not enroll once, on its first guest call")
        if len(allocations) < 2:
            violations.append(f"too few allocations: {len(allocations)}")

        # 14. Files read from a guest script's output directory are files it writes:
        #     signet-provision's FILES list, signet-quote's "$2/<name>" outputs.
        writes = {
            "signet-provision": set(re.search(r"^FILES='([^']*)'",
                                              (repo / "image/bin/signet-provision").read_text(),
                                              re.M).group(1).split()),
            "signet-quote": set(re.findall(r'"\$2/([\w.-]+)"', (repo / "image/bin/signet-quote").read_text())),
        }
        outputs_read = 0
        for name, files in writes.items():
            for outdir in set(re.findall(re.escape(name) + r"[ \t]+\S+[ \t]+(/[\w./-]+)", commands)):
                for file in re.findall(re.escape(outdir) + r"/([\w.-]+)", commands):
                    outputs_read += 1
                    if file not in files:
                        violations.append(f"{name} does not write {outdir}/{file}")
        if outputs_read < 10:
            violations.append(f"too few guest output files read: {outputs_read}")

        return violations

    def _output_templates(self):
        repo = REPO

        def parts(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return [node.value]
            if isinstance(node, ast.JoinedStr):
                return [part for value in node.values for part in parts(value)]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                return parts(node.left) + parts(node.right)
            return [None]

        templates = []
        for node in ast.walk(ast.parse((repo / "host/signet-verify").read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "print" and node.args:
                templates.append(parts(node.args[0]))
        for text in re.findall(r'echo "([^"]*)"', (repo / "image/bin/signet-gate").read_text()):
            templates.append([None if re.fullmatch(r"\$\{?\w+\}?", part) else part
                              for part in re.split(r"(\$\{?\w+\}?)", text) if part])
        controller = (repo / "src/controller/signet-controller.c").read_text()
        for text in re.findall(r'printf\((?:stderr,\s*)?"((?:[^"\\]|\\.)*)"', controller):
            templates.append([None if part.startswith("%") else part
                              for part in re.split(r"(%[-#0-9.]*[a-z])", text.replace("\\n", "")) if part])
        # A printed line is identified by its literal start; a bare placeholder such as
        # print(e) or "%02x" could stand for any line.
        return [template for template in templates if template and template[0] is not None]

    def _prints(self, template, text, whole):
        pattern = ""
        for part in template:
            if not whole:
                tail = ".*" if part is None else "|".join(re.escape(part[:n]) for n in range(len(part)))
                if re.fullmatch(pattern + "(?:" + tail + ")", text, re.S):
                    return True
            pattern += ".*" if part is None else re.escape(part)
        return re.fullmatch(pattern, text, re.S) is not None

    def test_tutorial_matches_the_current_log_format_policy_and_sealing(self):
        commands = "\n".join(re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)).replace("\\\n", " ")
        verifier = re.findall(r"host/signet-verify (?:reference|verify)[^\n]*", commands)
        self.assertGreaterEqual(len(verifier), 4)
        for line in verifier:
            self.assertIn("--log-format 2", line)
        self.assertIn("SIGNET_SECPOL=no bash image/build-image.sh", commands)
        self.assertRegex(commands, r"signet-provision /tmp/signet-reference\.pcrs /tmp/signet-prov sha256:8,9,10,11")
        self.assertIn("head -c 32 /dev/zero >>", commands)
        self.assertNotIn("/dev/shmem/signet-key", self.doc)
        for removed in ("2d3f709", "Version note.** This tutorial targets"):
            self.assertNotIn(removed, self.doc)
        self.assertIn("signet-hypervisor-vtpm-vdev.md", self.doc)
        self.assertIn("vtpmd", self.doc)

    def test_both_codelabs_are_linked_and_their_shell_blocks_parse(self):
        names = ("signet-tpm-measured-boot", "signet-hypervisor-vtpm-vdev")
        for path in (REPO / "README.md", REPO / "docs/codelab-qnx-format.md"):
            text = path.read_text()
            for name in names:
                with self.subTest(path=path.name, codelab=name):
                    self.assertIn(f"markdown/{name}/{name}.md", text)
        for name in names:
            doc = (REPO / "markdown" / name / f"{name}.md").read_text()
            blocks = re.findall(r"```bash\n(.*?)\n```", doc, re.S)
            self.assertTrue(blocks)
            for number, block in enumerate(blocks, 1):
                with self.subTest(codelab=name, block=number):
                    result = subprocess.run(["bash", "-n"], input=block, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_tutorial_commands_reference_only_master_scripts_and_flags(self):
        violations = self._master_contract(DOC.read_text())
        self.assertEqual(violations, [], "\n".join(violations))

    def test_guard_catches_mutations(self):
        doc = DOC.read_text()
        first_verify = ('python3 host/signet-verify verify --log-format 2 --ak "$LAB/ak.pem" --nonce-file "$LAB/nonce.hex" \\\n'
                        '  --quote "$LAB/quote.msg" --sig "$LAB/quote.sig" --eventlog "$LAB/quote-eventlog" \\\n'
                        '  --expected "$LAB/reference.pcrs"\n```\n\nThe verifier should report')
        # (label, old, new, every occurrence?, violations that must name the defect)
        mutations = [
            ("missing host script", "bash host/build-swtpm.sh", "bash host/build-nonexistent.sh", True,
             ["host script missing: host/build-nonexistent.sh"]),
            ("missing ./host script", "bash image/build-image.sh", "bash ./image/build-nonexistent.sh", True,
             ["host script missing: ./image/build-nonexistent.sh"]),
            ("unknown subcommand", "host/signet-verify reference --log-format 2 --eventlog", "host/signet-verify certify --log-format 2 --eventlog",
             True, ["unknown signet-verify subcommand: certify"]),
            ("unknown long flag", '--sig "$LAB/quote.sig"', '--signature-blob "$LAB/quote.sig"', True,
             ["signet-verify verify uses unknown flag: --signature-blob"]),
            ("unknown demo mode", "bash host/demo.sh firmware-root", "bash host/demo.sh notamode", True,
             ["unknown demo.sh mode: notamode"]),
            ("script outside prefixes", "bash host/build-swtpm.sh", "bash tools/x.sh", True,
             ["host script missing: tools/x.sh"]),
            ("subcommand with digit", "host/signet-verify reference", "host/signet-verify reference2", True,
             ["unknown signet-verify subcommand: reference2"]),
            ("underscore flag", "--nonce-file", "--nonce_file", True,
             ["signet-verify verify uses unknown flag: --nonce_file"]),
            ("flag for other subcommand", "host/signet-verify reference --log-format 2 --eventlog",
             "host/signet-verify reference --expected --log-format 2 --eventlog", True,
             ["signet-verify reference uses unknown flag: --expected"]),
            ("wrong short flag", '-o "$LAB/reference.pcrs"', '-x "$LAB/reference.pcrs"', True,
             ["signet-verify reference uses unknown flag: -x"]),
            ("quoted demo mode", "bash host/demo.sh firmware-root", "bash host/demo.sh 'firmware-rot'", True,
             ["unknown demo.sh mode: firmware-rot"]),
            ("misspelled guest program", "lab_guest 60 tpmprobe", "lab_guest 60 tpmprobex", True,
             ["unknown guest program: tpmprobex"]),
            ("missing guest args", "'signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov sha256:8,9,10,11'",
             "'signet-provision /tmp/signet-reference.pcrs'", True, ["signet-provision arity: 1 < 2"]),
            ("dropped required flag", first_verify,
             first_verify.replace(' \\\n  --expected "$LAB/reference.pcrs"', ""), True,
             ["signet-verify verify misses required flag: --expected"]),
            ("misspelled tpm2 tool", "tpm2_pcrread", "tpm2_pcread", True,
             ["tpm2 tool not run by master's guest scripts: tpm2_pcread"]),
            ("misspelled environment variable", "SIGNET_BOOT_MODE=bios", "SIGNET_BOOTMODE=bios", True,
             ["exported variable no master script reads: SIGNET_BOOTMODE"]),
            ("unknown make variable", 'make ARCH="$SIGNET_ARCH"', 'make TARGET="$SIGNET_ARCH"', True,
             ["make variable not in Makefile: TARGET"]),
            ("script path without a slash", 'bash host/run-vm.sh > "$ALLOCATION/boot-initial.log"',
             'bash run-vm.sh > "$ALLOCATION/boot-initial.log"', True, ["host script missing: run-vm.sh"]),
            ("unaccepted environment value", "SIGNET_TPM_IF=tis", "SIGNET_TPM_IF=tiss", True,
             ["SIGNET_TPM_IF value not accepted by host/run-vm.sh: tiss"]),
            ("misspelled expected gate line", "key stays sealed: measurements", "key stays seald: measurements",
             True, ["expected output not in master sources: signet-gate: key stays seald"]),
            ("undefined lab helper", 'lab_stop\nbash host/run-vm.sh > "$ALLOCATION/boot-tampered.log"',
             'lab_stp\nbash host/run-vm.sh > "$ALLOCATION/boot-tampered.log"', True,
             ["undefined lab helper: lab_stp"]),
            ("other interpreter", first_verify, first_verify.replace("python3", "python"), False,
             ["signet-verify run by python, not python3"]),
            ("other interpreter and dropped required flag", first_verify,
             first_verify.replace("python3", "python").replace(' \\\n  --expected "$LAB/reference.pcrs"', ""),
             False, ["signet-verify run by python, not python3",
                     "signet-verify verify misses required flag: --expected"]),
            ("digit in expected diagnostic", "grep -q 'verdict: FAIL, PCR 9 differs",
             "grep -q 'verdict: FAIL, PCR 8 differs", False,
             ["rejection names PCR 8, but the changed files are measured into PCR 9"]),
            ("PCR selection", "'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote sha256:8,9,10'",
             "'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote sha256:8,9'", False,
             ["PCR selection sha256:8,9 is not master's sha256:8,9,10"]),
            ("enrollment wiring", "lab_guest 60 true enroll", "lab_guest 60 true", False,
             ["allocation 1 does not enroll once, on its first guest call"]),
            ("guest output file", "'cat /tmp/signet-prov/ak.pem'", "'cat /tmp/signet-prov/ak.pub.pem'", False,
             ["signet-provision does not write /tmp/signet-prov/ak.pub.pem"]),
        ]
        caught = []
        for label, old, new, everywhere, named in mutations:
            with self.subTest(mutation=label):
                self.assertIn(old, doc, f"mutation anchor missing: {old!r}")
                violations = "\n".join(self._master_contract(doc.replace(old, new, -1 if everywhere else 1)))
                for defect in named:
                    self.assertIn(defect, violations, f"mutation {label!r} was not named")
                caught.append(label)
        self.assertEqual(len(caught), len(mutations))

    def test_helper_preserves_status_and_command_transfer(self):
        prefix = f'set -euo pipefail\nLAB={shlex.quote(str(self.root))}\nALLOCATION="$LAB"\nSIGNET_PORT=0\n'
        helper = self.function("lab_guest")
        for status in (0, 1, 2, 7, 124, 137, 255):
            result = self.shell(prefix + helper + f"""
timeout() {{ shift 2; "$@"; }}
ssh() {{ return {status}; }}
lab_guest 60 true
echo REACHED
""")
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertEqual("REACHED" in result.stdout, status == 0)
        result = self.shell(prefix + helper + r'''
timeout() { shift 2; "$@"; }
ssh() { command bash -c "${@: -1}"; }
printf '%s\n' "literal 'quote' and space" > "$LAB/source"
lab_guest 60 "sh -c 'cat > $LAB/copied'" < "$LAB/source"
lab_guest 60 "cat $LAB/copied" > "$LAB/fetched"
cmp "$LAB/source" "$LAB/fetched"
lab_guest 60 "sh -c 'set -e
printf multiline > $LAB/multiline
true'"
test "$(cat "$LAB/multiline")" = multiline
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def wait_and_enroll(self, answer_on):
        binary = self.root / "keyscan-bin"
        binary.mkdir()
        (binary / "ssh-keyscan").write_text(f'''#!/bin/sh
echo call >> "$FIXTURE_ROOT/keyscan.calls"
echo '# 127.0.0.1:0 SSH-2.0-fixture'
if [ "$(wc -l < "$FIXTURE_ROOT/keyscan.calls")" -ge {answer_on} ]; then
  echo '[127.0.0.1]:0 ssh-ed25519 AAAAfixture'
fi
''')
        (binary / "ssh-keyscan").chmod(0o700)
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        enroll = next(b for b in blocks if "lab_guest 60 true enroll" in b and "lab_wait_ssh" in b)
        source = f"""set -euo pipefail
export PATH={shlex.quote(str(binary))}:"$PATH"
export FIXTURE_ROOT={shlex.quote(str(self.root))}
ALLOCATION={shlex.quote(str(self.root))}
SIGNET_PORT=0
sleep() {{ echo pause >> "$FIXTURE_ROOT/sleep.calls"; }}
timeout() {{ shift 2; "$@"; }}
ssh() {{ echo ENROLL_ATTEMPTED; return 0; }}
""" + self.function("lab_guest") + "\n" + self.function("lab_wait_ssh") + "\n" + enroll + "\necho ACCEPTED\n"
        return self.shell(source)

    def test_ssh_wait_fails_closed_before_spending_enrollment(self):
        result = self.wait_and_enroll(answer_on=25)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("did not answer", result.stderr)
        self.assertNotIn("ENROLL_ATTEMPTED", result.stdout)
        self.assertNotIn("ACCEPTED", result.stdout)
        self.assertFalse((self.root / "known_hosts.enrollment-attempted").exists())
        self.assertEqual(len((self.root / "keyscan.calls").read_text().splitlines()), 24)
        self.assertEqual(len((self.root / "sleep.calls").read_text().splitlines()), 24)

    def test_ssh_wait_proceeds_once_a_host_key_answers(self):
        (self.root / "known_hosts").write_text("A\n")
        result = self.wait_and_enroll(answer_on=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ENROLL_ATTEMPTED", result.stdout)
        self.assertIn("ACCEPTED", result.stdout)
        self.assertEqual(len((self.root / "keyscan.calls").read_text().splitlines()), 3)
        self.assertTrue((self.root / "known_hosts.enrollment-attempted").exists())

    def test_every_boot_waits_for_sshd_before_its_first_guest_call(self):
        lines = "\n".join(re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)).splitlines()
        boots = [i for i, line in enumerate(lines) if line.startswith("bash host/run-vm.sh")]
        self.assertEqual(len(boots), 3)
        for index in boots:
            following = next(line for line in lines[index + 1:]
                             if line.startswith(("lab_guest", "lab_wait_ssh")))
            self.assertEqual(following, "lab_wait_ssh", lines[index])

    def test_helper_deadline_arguments(self):
        for limit, host in ((60, 75), (300, 315)):
            result = self.shell(f'set -euo pipefail\nALLOCATION={shlex.quote(str(self.root))}\nSIGNET_PORT=0\n' + self.function("lab_guest") + f"""
timeout() {{ printf '%s\\n' "$*"; return 124; }}
lab_guest {limit} true
""")
            self.assertEqual(result.returncode, 124)
            self.assertIn(f"--kill-after=5s {host}s ssh", result.stdout)
            self.assertIn(f"timeout -k 5 {limit} true", result.stdout)

    def test_manual_tamper_requires_exact_status_and_diagnostic(self):
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        tamper = next(b for b in blocks if "if python3 host/signet-verify verify" in b)
        negative = tamper[tamper.index("if python3 host/signet-verify verify"):]
        for status, diagnostic in ((1, PCR9), (0, "verdict: PASS"), (2, "malformed"),
                                   (124, "timeout"), (137, "killed"), (255, "transport"),
                                   (1, "verdict: FAIL, signature does not verify"),
                                   (1, "verdict: FAIL, the quote answers a different nonce")):
            with self.subTest(status=status, diagnostic=diagnostic):
                prefix = f"""set -euo pipefail
LAB={shlex.quote(str(self.root))}
python3() {{ printf '%s\\n' {shlex.quote(diagnostic)}; return {status}; }}
"""
                result = self.shell(prefix + negative + "\necho ACCEPTED\n")
                self.assertEqual(result.returncode == 0, status == 1 and diagnostic == PCR9)
                if status in (2, 124, 137, 255):
                    self.assertEqual(result.returncode, status)
                    self.assertEqual((self.root / "tampered-verdict.status").read_text(), f"{status}\n")

    def test_acquisition_failure_never_reaches_expected_rejection(self):
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        quote = next(b for b in blocks if b.startswith("head -c 32"))
        acquire = quote.split("\npython3 host/signet-verify verify")[0]
        tamper = next(b for b in blocks if "if python3 host/signet-verify verify" in b)
        negative = tamper[tamper.index("if python3 host/signet-verify verify"):]
        for stage in range(1, 6):
            for status in (1, 124, 137, 255):
                with self.subTest(stage=stage, status=status):
                    prefix = f"""set -euo pipefail
LAB={shlex.quote(str(self.root))}
n=0
lab_guest() {{ n=$((n+1)); if [ "$n" -eq {stage} ]; then return {status}; fi; printf fixture; }}
python3() {{ echo VERIFIER_CALLED; return 1; }}
"""
                    result = self.shell(prefix + acquire + "\n" + negative + "\necho ACCEPTED\n")
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertNotIn("VERIFIER_CALLED", result.stdout)
                    self.assertNotIn("ACCEPTED", result.stdout)

    def test_manual_gate_refusal_and_restoration(self):
        blocks = re.findall(r"```bash\n(.*?)\n```", self.doc, re.S)
        closed = next(b for b in blocks if b.startswith("tr -d '\\r'"))
        opened = next(b for b in blocks if b.startswith("grep -q 'signet-gate: key unsealed"))
        policy = "signet-gate: key stays sealed: measurements do not match the sealed policy; not starting signet-controller"
        vm = self.root / "gate-vm"
        (vm / "output").mkdir(parents=True)
        prefix = f'set -euo pipefail\nLAB={shlex.quote(str(self.root))}\nSIGNET_VM={shlex.quote(str(vm))}\n'
        cases = ((policy + "\r\n", True), ("", False),
                 ("signet-gate: key stays sealed\n", False),
                 ("signet-gate: TPM call failed; not starting signet-controller\n", False),
                 ("signet-gate: no sealed key\n", False),
                 ("signet-gate: measurement did not complete\n", False),
                 (policy + " extra\n", False),
                 (policy + "\nsignet-controller: armed\n", False))
        for log, accepted in cases:
            (vm / "output/serial.log").write_bytes(log.encode())
            result = self.shell(prefix + closed + "\necho ACCEPTED\n")
            self.assertEqual(result.returncode == 0, accepted, result.stdout)
        for gate in (False, True):
            for armed in (False, True):
                log = ("signet-gate: key unsealed; starting signet-controller\n" if gate else "")
                log += "signet-controller: armed\n" if armed else ""
                (vm / "output/serial.log").write_text(log)
                result = self.shell(prefix + opened + "\necho ACCEPTED\n")
                self.assertEqual(result.returncode == 0, gate and armed)


if __name__ == "__main__":
    unittest.main()

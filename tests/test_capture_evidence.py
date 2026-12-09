import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


REPO = Path(__file__).resolve().parents[1]
SCRIPT = "host/capture-evidence.sh"
EPOCH = "946684800"

# Stand-ins for the demo, the VM stopper and the evidence tool, committed with the
# script so the export check passes. The demo starts a fake qemu and records its
# pidfile; the stopper kills it by that pidfile.
DEMO = """#!/bin/bash
set -euo pipefail
mkdir -p "$SIGNET_VM/output"
/bin/sleep 300 >/dev/null 2>&1 &
echo "$!" > "$SIGNET_VM/output/qemu.pid"
echo "demo $1 qemu $!" >> "$STUB_LOG"
if [ "$STUB_DEMO" = fail ]; then exit 1; fi
for phase in genuine tampered restored; do
    mkdir -p "$SIGNET_CAPTURE_DIR/$phase"
    echo ak > "$SIGNET_CAPTURE_DIR/$phase/ak.pem"
    echo reference > "$SIGNET_CAPTURE_DIR/$phase/reference-orig.pcrs"
    echo 0123456789abcdef > "$SIGNET_CAPTURE_DIR/$phase/key.fingerprint"
    echo serial > "$SIGNET_CAPTURE_DIR/$phase/serial.log"
done
if [ "$STUB_DEMO" = block ]; then /bin/sleep 299; fi
"""
STOP = """#!/bin/bash
pid=$(cat "$SIGNET_VM/output/qemu.pid")
kill "$pid"
rm "$SIGNET_VM/output/qemu.pid"
echo "stop $SIGNET_VM" >> "$STUB_LOG"
"""
TOOL = """import hashlib
import json
import os
import shutil
import sys

command, args = sys.argv[1], sys.argv[2:]
option = {args[i]: args[i + 1] for i in range(len(args) - 1) if args[i].startswith("--")}
if command == "capture":
    shutil.copytree(option["--work"], option["--output"])
elif command == "pack":
    os.mkdir(option["--output"])
    files = {}
    for phase in sorted(os.listdir(option["--captures"])):
        shutil.copytree(
            os.path.join(option["--captures"], phase), os.path.join(option["--output"], phase)
        )
        for name in os.listdir(os.path.join(option["--output"], phase)):
            files[phase + "/" + name] = {}
    with open(os.path.join(option["--output"], "manifest.json"), "w") as manifest:
        json.dump({"files": files}, manifest)
    if os.environ["STUB_PACK"] == "extra":
        open(os.path.join(option["--output"], "release.efi"), "w").close()
    if os.environ["STUB_PACK"] == "leak":
        with open(os.path.join(option["--output"], "genuine", "ak.pem"), "w") as leak:
            leak.write(option["--source"])
    if os.environ["STUB_PACK"] == "private-hash":
        # Unexpected text in an otherwise allowed binary artifact, across a scan boundary.
        with open(os.path.join(option["--output"], "genuine", "ak.pem"), "wb") as leak:
            leak.write(b"A" * (65536 - 3) + hashlib.sha256(b"efi" + bytes([10])).hexdigest().upper().encode())
if "--efi-authenticode-sha256" in option:
    sys.exit("capture passed a private pin")
print(command, "ok")
"""
FLOCK = """#!/bin/bash
if [ "$1" = -u ]; then exit 0; fi
# The per-VM lock (fd 7) is exercised with the real flock in the signal/clean-lock
# cases; under this stub it always succeeds so it does not consume the shared-lock
# busy count.
if [ "${@: -1}" = 7 ]; then exit 0; fi
count=$(( $(cat "$STUB_COUNT" 2>/dev/null || echo 0) + 1 ))
echo "$count" > "$STUB_COUNT"
[ "$count" -gt "$STUB_BUSY" ]
"""
SLEEP = """#!/bin/bash
echo "sleep $1" >> "$STUB_LOG"
"""
DF = """#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
case "${@: -1}" in
    /mnt/c*) avail=${STUB_DF_C:-$STUB_DF} ;;
    *) avail=$STUB_DF ;;
esac
if [ "$avail" = low ]; then
    echo "/dev/sda1 1000 500 100 10% /"
else
    echo "/dev/sda1 100000000 1 99999999 1% /"
fi
"""
# A demo.sh stand-in with knobs for the signal probes: foreground `timeout` shapes,
# late and setsid guests, a background child, and a trap with a delay.
DEMO_PROBE = r"""#!/bin/bash
set -euo pipefail
mode=${1:-all}
mkdir -p "$SIGNET_VM/output" "$SIGNET_WORK"
echo "ident ${SIGNET_SSH_IDENT:-unset}" >> "$STUB_LOG"
if [ "${PROBE_TRAP:-}" = 1 ]; then trap 'echo demo-trap >> "$STUB_LOG"; /bin/sleep "${PROBE_TRAP_DELAY:-0}"; exit 143' TERM INT HUP; fi
if [ "${PROBE_PRE:-}" = 1 ]; then /bin/sleep 8; fi
if [ "${PROBE_LATE:-}" = 1 ]; then
    bash -c '/bin/sleep 3; setsid /bin/sleep 298 >/dev/null 2>&1 & echo $! > "$SIGNET_VM/output/qemu.pid"; echo "late qemu $!" >> "$STUB_LOG"; /bin/sleep 300'
fi
if [ "${PROBE_GUEST:-group}" = fifo ]; then
    mkfifo "$SIGNET_VM/output/conn"
    setsid /bin/sleep 300 3<>"$SIGNET_VM/output/conn" >/dev/null 2>&1 < /dev/null &
elif [ "${PROBE_GUEST:-group}" = setsid ]; then
    setsid /bin/sleep 300 >/dev/null 2>&1 < /dev/null &
else
    /bin/sleep 300 >/dev/null 2>&1 &
fi
guest=$!
echo "$guest" > "$SIGNET_VM/output/qemu.pid"
echo "qemu $guest" >> "$STUB_LOG"
if [ "${PROBE_BGCHILD:-}" = 1 ]; then /bin/sleep 297 >/dev/null 2>&1 & fi
if [ "${PROBE_IGNORE:-}" = 1 ]; then bash -c 'trap "" TERM; /bin/sleep 296' & fi
if [ -n "${PROBE_RC:-}" ]; then exit "$PROBE_RC"; fi
phases="genuine tampered restored"
if [ "$mode" = firmware-root ]; then
    phases="genuine firmware-tampered firmware-restored"
    echo efi > "$SIGNET_WORK/release.efi"
fi
for phase in $phases; do
    mkdir -p "$SIGNET_CAPTURE_DIR/$phase"
    echo ak > "$SIGNET_CAPTURE_DIR/$phase/ak.pem"
    echo reference > "$SIGNET_CAPTURE_DIR/$phase/reference-orig.pcrs"
    echo 0123456789abcdef > "$SIGNET_CAPTURE_DIR/$phase/key.fingerprint"
    echo serial > "$SIGNET_CAPTURE_DIR/$phase/serial.log"
done
case ${PROBE_FG:-none} in
    sleep) /bin/sleep 299 ;;
    timeout-sleep) timeout 600 /bin/sleep 299 ;;
    timeout-tail) timeout --kill-after=5s 600 tail --pid="$guest" -f /dev/null ;;
    timeout-fifo) timeout --kill-after=5s 600 cat "$SIGNET_VM/output/conn" ;;
esac
"""
# A demo-vtpm.sh stand-in: a supervisor child stops the setsid guest on TERM (unless
# PROBE_SUP=0), and the demo traps TERM/INT and can block in a foreground `timeout`.
DEMO_VTPM = r"""#!/bin/bash
set -euo pipefail
mkdir -p "$SIGNET_VM/output" "$SIGNET_WORK"
trap 'exit 130' INT
trap 'exit 143' TERM
setsid /bin/sleep 300 >/dev/null 2>&1 < /dev/null &
guest=$!
echo "$guest" > "$SIGNET_VM/output/qemu.pid"
echo "vtpm qemu $guest" >> "$STUB_LOG"
if [ "${PROBE_SUP:-1}" = 1 ]; then
    bash -c 'trap "/bin/sleep ${PROBE_SUP_DELAY:-1}; kill '"$guest"'; rm -f '"$SIGNET_VM"'/output/qemu.pid; exit 0" TERM; while :; do /bin/sleep 1; done' &
    sup=$!
fi
echo ak > "$SIGNET_WORK/ak.pem"
echo pcrs > "$SIGNET_WORK/expected.pcrs"
if [ -n "${PROBE_VFG:-}" ]; then
    timeout 600 tail --pid="$guest" -f /dev/null
fi
kill "$guest"; rm -f "$SIGNET_VM/output/qemu.pid"
if [ -n "${sup:-}" ]; then kill "$sup"; wait "$sup" || true; fi
"""
# A stop-vm.sh stand-in that, like stop-vm.py, only returns once the guest has exited.
STOP_WAIT = """#!/bin/bash
pid=$(cat "$SIGNET_VM/output/qemu.pid")
kill "$pid"
while [ -e "/proc/$pid" ] && [ "$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null)" != Z ]; do /bin/sleep 0.02; done
rm "$SIGNET_VM/output/qemu.pid"
echo "stop $SIGNET_VM" >> "$STUB_LOG"
"""


class CaptureEvidenceTests(unittest.TestCase):
    DEMO_STUB = DEMO

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        (self.source / "host").mkdir(parents=True)
        shutil.copy(REPO / SCRIPT, self.source / SCRIPT)
        pins_writer = "host/write-evidence-pins.py"
        shutil.copy(REPO / pins_writer, self.source / pins_writer)
        shutil.copy(
            REPO / "host/validate-pubkey.py", self.source / "host/validate-pubkey.py"
        )
        shutil.copy(REPO / "host/check-private-efi.py", self.source / "host/check-private-efi.py")
        (self.source / "host/signet-verify").write_text(
            "import hashlib, os, sys\nfrom pathlib import Path\n"
            "assert sys.argv[1] == 'efi-digest'\n"
            "print('invalid' if os.environ.get('BAD_DIGEST') else "
            "hashlib.sha256(Path(sys.argv[2]).read_bytes()).hexdigest())\n"
        )
        (self.source / "host/demo.sh").write_text(type(self).DEMO_STUB)
        (self.source / "host/stop-vm.sh").write_text(STOP)
        (self.source / "host/verify_evidence.py").write_text(TOOL)
        (self.source / "measured.txt").write_text("release\n")
        (self.source / "image").mkdir()
        (self.source / "image/vtpm-guest.sh").write_text("#!/bin/bash\necho guest\n")
        (self.source / ".gitattributes").write_text("* text=auto eol=lf\n")
        self.git = [
            "git",
            "-C",
            str(self.source),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
        ]
        self.run_git("init", "-q")
        self.run_git("add", "-A")
        self.run_git("commit", "-qm", "synthetic")
        self.commit = self.run_git("rev-parse", "HEAD").strip()
        self.run_git("update-ref", "refs/remotes/origin/main", self.commit)
        self.export = self.root / "export"
        self.export.mkdir()
        archive = subprocess.run(
            self.git + ["archive", f"--mtime=@{EPOCH}", "HEAD"],
            check=True,
            capture_output=True,
        ).stdout
        subprocess.run(["tar", "-x", "-C", str(self.export)], input=archive, check=True)
        self.stubs = self.root / "stubs"
        self.stubs.mkdir()
        for name, text in (("flock", FLOCK), ("sleep", SLEEP), ("df", DF)):
            (self.stubs / name).write_text(text)
            (self.stubs / name).chmod(0o755)
        self.log = self.root / "stub.log"
        self.pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA signet@example\n"
        (self.root / "ssh-key").write_text("private-key\n")
        (self.root / "ssh-key.pub").write_text(self.pub)

    def run_git(self, *arguments):
        return subprocess.run(
            self.git + list(arguments), check=True, capture_output=True, text=True
        ).stdout

    def capture_env(self, **overrides):
        env = dict(
            os.environ,
            PATH=f"{self.stubs}:{os.environ['PATH']}",
            SIGNET_PORT="2299",
            SIGNET_VM=str(self.root / "vm"),
            SIGNET_EVIDENCE=str(self.root / "evidence"),
            SIGNET_SOURCE=str(self.source),
            SIGNET_SOURCE_COMMIT=self.commit,
            SIGNET_PUBLIC_REF="refs/remotes/origin/main",
            SIGNET_LOCK=str(self.root / "lock"),
            QNX_SDP=str(self.root / "sdp"),
            SIGNET_VTPM_PORT="",
            SIGNET_SWTPM="/opt/swtpm",
            SIGNET_ARM_TOOLS="",
            SIGNET_SSH_KEY=str(self.root / "ssh-key"),
            STUB_LOG=str(self.log),
            STUB_COUNT=str(self.root / "flock.count"),
            STUB_BUSY="0",
            STUB_DEMO="ok",
            STUB_PACK="clean",
            STUB_DF="ok",
            STUB_DF_C="ok",
        )
        env.update(overrides)
        return env

    def run_script(self, *arguments, **overrides):
        env = self.capture_env(**overrides)
        return subprocess.run(
            ["bash", str(self.export / SCRIPT), *arguments],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def stub_log(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def assert_stopped(self, line):
        pid = int(line.split()[-1])
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        self.fail(f"fake qemu {pid} still running")

    def test_requires_profile_and_absolute_private_inputs(self):
        self.assertEqual(self.run_script().returncode, 2)
        for name in (
            "SIGNET_PORT",
            "SIGNET_VM",
            "SIGNET_EVIDENCE",
            "SIGNET_SOURCE",
            "SIGNET_PUBLIC_REF",
            "QNX_SDP",
            "SIGNET_SSH_KEY",
        ):
            with self.subTest(name=name):
                result = self.run_script("baseline", **{name: ""})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
        result = self.run_script("baseline", SIGNET_VM="relative")
        self.assertEqual(result.returncode, 2)
        result = self.run_script(
            "baseline", SIGNET_EVIDENCE=str(self.root / "vm" / "evidence")
        )
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.root / "evidence").exists())
        self.assertEqual(self.stub_log(), [])

    def test_trailing_slashes_do_not_bypass_the_outside_check(self):
        result = self.run_script(
            "baseline",
            SIGNET_VM=str(self.root / "vm") + "/",
            SIGNET_EVIDENCE=str(self.root / "vm") + "/evidence",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("SIGNET_EVIDENCE must be outside SIGNET_VM", result.stderr)
        self.assertFalse((self.root / "evidence").exists())

    def test_vtpm_requires_every_value_it_uses(self):
        values = {
            "SIGNET_VTPM_PORT": "23299",
            "SIGNET_ARM_TOOLS": "/opt/arm",
        }
        for profile in ("vtpm", "all"):
            with self.subTest(profile=profile, name="SIGNET_ARM_TOOLS"):
                result = self.run_script(profile, **dict(values, SIGNET_ARM_TOOLS=""))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SIGNET_ARM_TOOLS", result.stderr)
        result = self.run_script("vtpm", **dict(values, SIGNET_VTPM_PORT="x"))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.stub_log(), [])

    def test_the_vtpm_port_is_optional_for_the_in_host_backend(self):
        # SIGNET_VTPM_PORT is not required: the in-host vtpmd backend uses a Unix
        # socket. Without it the script must get past the variable checks.
        result = self.run_script(
            "vtpm", SIGNET_VTPM_PORT="", SIGNET_ARM_TOOLS="/opt/arm", SIGNET_PORT="x"
        )
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("SIGNET_VTPM_PORT", result.stderr)
        self.assertIn("SIGNET_PORT must be a number", result.stderr)

    def test_commit_must_be_reachable_from_a_public_ref(self):
        result = self.run_script("baseline", SIGNET_PUBLIC_REF="refs/heads/master")
        self.assertEqual(result.returncode, 2)
        result = self.run_script(
            "baseline", SIGNET_PUBLIC_REF="refs/remotes/origin/absent"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("not reachable", result.stderr)
        tree = self.run_git("rev-parse", "HEAD^{tree}").strip()
        unpublished = self.run_git("commit-tree", tree, "-m", "rewritten").strip()
        result = self.run_script("baseline", SIGNET_SOURCE_COMMIT=unpublished)
        self.assertEqual(result.returncode, 1)
        self.assertIn(unpublished + " is not reachable", result.stderr)
        self.assertFalse((self.root / "evidence").exists())

    def test_export_must_match_the_pinned_commit(self):
        cases = {
            "changed": lambda: (self.export / "measured.txt").write_text("changed\n"),
            "missing": lambda: (self.export / "measured.txt").unlink(),
            "extra": lambda: (self.export / "host/extra-untracked.sh").write_text(""),
            "ignored": lambda: (
                (self.export / "build").mkdir()
                or (self.export / "build/x").write_text("")
            ),
        }
        original = (self.export / "measured.txt").read_bytes()
        stamp = (int(EPOCH), int(EPOCH))
        for name, change in cases.items():
            with self.subTest(name=name):
                change()
                result = self.run_script("baseline")
                self.assertEqual(result.returncode, 1)
                self.assertIn("this export differs from " + self.commit, result.stderr)
                self.assertFalse((self.root / "evidence").exists())
                shutil.rmtree(self.export / "build", ignore_errors=True)
                (self.export / "host/extra-untracked.sh").unlink(missing_ok=True)
                (self.export / "measured.txt").write_bytes(original)
                os.utime(self.export / "measured.txt", stamp)
        os.utime(self.export / "measured.txt", (int(EPOCH) + 1, int(EPOCH) + 1))
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 1)
        self.assertIn("--mtime=@" + EPOCH, result.stderr)
        self.assertEqual(self.stub_log(), [])

    def test_publishes_only_the_bundle_and_pins_after_lock_retries(self):
        result = self.run_script("baseline", STUB_BUSY="2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("is busy; retrying in 30 s"), 2)
        log = self.stub_log()
        self.assertEqual(log[:2], ["sleep 30", "sleep 30"])
        self.assertTrue(log[2].startswith("demo all qemu "))
        self.assertEqual(log[3:], ["stop " + str(self.root / "vm" / "baseline")])
        self.assert_stopped(log[2])
        publish = self.root / "evidence" / "baseline"
        self.assertEqual(sorted(os.listdir(publish)), ["build-ssh-ident.pub", "bundle", "pins.txt"])
        self.assertEqual(
            (publish / "build-ssh-ident.pub").read_text(), self.pub
        )
        private = self.root / "vm" / "private-baseline"
        self.assertEqual(
            sorted(os.listdir(private)), [".signet-owned", "captures", "demo.log", "exports"]
        )
        pins = (publish / "pins.txt").read_text()
        self.assertNotIn(str(self.root), pins)
        self.assertNotIn("--source", pins)
        archive = subprocess.run(
            self.git + ["archive", "--format=tar", self.commit],
            check=True,
            capture_output=True,
        ).stdout
        args, comment = pins.splitlines()
        self.assertEqual(
            args.split(),
            [
                "--commit",
                self.commit,
                "--profile",
                "signet-baseline-pcr8-10-v1",
                "--ak-sha256",
                hashlib.sha256(b"ak\n").hexdigest(),
                "--reference-sha256",
                hashlib.sha256(b"reference\n").hexdigest(),
                "--key-fingerprint",
                "0123456789abcdef",
            ],
        )
        self.assertEqual(
            comment,
            f"# git -c tar.umask=0002 archive --format=tar {self.commit} | sha256sum: "
            + hashlib.sha256(archive).hexdigest(),
        )
        self.assertIn("publish only " + str(publish), result.stdout)
        self.assertIn(args, result.stdout)

    def test_firmware_keeps_its_digest_private(self):
        self._install_probes()
        result = self.run_script("firmware-root")
        self.assertEqual(result.returncode, 0, result.stderr)
        private = self.root / "vm/private-firmware-root/efi-authenticode.sha256"
        digest = hashlib.sha256(b"efi\n").hexdigest()
        self.assertEqual(private.read_text(), digest + "\n")
        self.assertEqual(private.stat().st_mode & 0o777, 0o600)
        publish = self.root / "evidence/firmware-root"
        self.assertEqual(sorted(os.listdir(publish)), ["build-ssh-ident.pub", "bundle", "pins.txt"])
        self.assertNotIn("--efi-authenticode-sha256", (publish / "pins.txt").read_text())
        self.assertNotIn(digest, (result.stdout + result.stderr).lower())
        for path in publish.rglob("*"):
            if path.is_file():
                self.assertFalse(digest.encode() in path.read_bytes().lower())

    def test_firmware_leak_or_invalid_private_record_stays_out_of_publication(self):
        self._install_probes()
        for overrides in ({"STUB_PACK": "private-hash"}, {"BAD_DIGEST": "1"}):
            with self.subTest(overrides=overrides):
                result = self.run_script("firmware-root", **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("private digest check", result.stderr)
                self.assertNotIn("publish only", result.stdout)
                self.assertFalse((self.root / "evidence/firmware-root").exists())
                self.assertEqual(sorted(os.listdir(self.root / "evidence")), [])
                self.assertEqual(self.run_script("clean", "firmware-root").returncode, 0)

    def test_firmware_delivery_failures_never_install_a_partial_tree(self):
        self._install_probes()
        cp = self.stubs / "cp"
        cp.write_text("""#!/bin/bash
if [[ ${!#} == */.firmware-root.stage.*/payload ]]; then
    case "$DELIVERY_FAULT" in
      copy) mkdir -- "${!#}"; touch "${!#}/partial"; exit 1 ;;
      corrupt) /bin/cp "$@" && echo changed >> "${!#}/pins.txt"; exit ;;
      leak) /bin/cp "$@" && cat "$SIGNET_VM/private-firmware-root/efi-authenticode.sha256" >> "${!#}/pins.txt"; exit ;;
      conflict) mkdir -- "$SIGNET_EVIDENCE/firmware-root" || exit 1 ;;
    esac
fi
exec /bin/cp "$@"
""")
        cp.chmod(0o755)
        out = self.root / "evidence/firmware-root"
        for fault in ("copy", "corrupt", "leak", "conflict"):
            with self.subTest(fault=fault):
                result = self.run_script("firmware-root", DELIVERY_FAULT=fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("publish only", result.stdout)
                if fault == "conflict":
                    self.assertTrue(out.is_dir())
                    self.assertEqual(list(out.iterdir()), [])  # even empty destinations survive
                else:
                    self.assertFalse(out.exists())
                self.assertEqual(list(out.parent.glob(".firmware-root.stage.*")), [])
                self.assertEqual(self.run_script("clean", "firmware-root").returncode, 0)

    def test_busy_lock_never_runs_the_demo(self):
        result = self.run_script("baseline", STUB_BUSY="1000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stayed busy for 2 hours", result.stderr)
        self.assertEqual(result.stderr.count("is busy; retrying in 30 s"), 240)
        self.assertEqual(self.stub_log(), ["sleep 30"] * 240)
        self.assertFalse((self.root / "evidence" / "baseline").exists())
        self.assertFalse((self.root / "vm" / "private-baseline").exists())

    def test_failed_demo_stops_its_guest_by_pidfile(self):
        result = self.run_script("baseline", STUB_DEMO="fail")
        self.assertNotEqual(result.returncode, 0)
        log = self.stub_log()
        self.assertEqual(len(log), 2)
        self.assertTrue(log[0].startswith("demo all qemu "))
        self.assertEqual(log[1], "stop " + str(self.root / "vm" / "baseline"))
        self.assertFalse((self.root / "vm" / "baseline/output/qemu.pid").exists())
        self.assert_stopped(log[0])
        self.assertFalse((self.root / "evidence" / "baseline" / "pins.txt").exists())

    def test_unpublishable_output_fails_closed(self):
        for case, reason in (
            ("extra", "bundle files differ from its manifest: release.efi"),
            ("leak", "publish directory names a local path"),
        ):
            with self.subTest(case=case):
                result = self.run_script("baseline", STUB_PACK=case)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertIn("is NOT publishable", result.stderr)
                self.assertNotIn("publish only", result.stdout)
                self.assertTrue((self.root / "evidence" / "baseline.rejected").exists())
                self.assertFalse((self.root / "evidence" / "baseline").exists())
                shutil.rmtree(self.root / "evidence")
                shutil.rmtree(self.root / "vm")

    def test_export_rejects_a_crlf_edit(self):
        guest = self.export / "image" / "vtpm-guest.sh"
        original = guest.read_bytes()
        guest.write_bytes(original.replace(b"\n", b"\r\n"))
        os.utime(guest, (int(EPOCH), int(EPOCH)))
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 1)
        self.assertIn("this export differs from " + self.commit, result.stderr)
        self.assertFalse((self.root / "evidence").exists())
        self.assertEqual(self.stub_log(), [])

    def test_refuses_when_free_disk_is_below_20_gib(self):
        result = self.run_script("baseline", STUB_DF="low")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at least 20 GiB free", result.stderr)
        self.assertEqual(self.stub_log(), [])
        self.assertFalse((self.root / "evidence" / "baseline").exists())

    def record_owned(self, profile, evidence=None):
        evidence = evidence or (self.root / "evidence")
        out = evidence / profile
        vm = self.root / "vm" / profile
        private = self.root / "vm" / f"private-{profile}"
        for path in (out, vm, private):
            path.mkdir(parents=True)
            (path / ".signet-owned").write_text(
                str(path) + "\n" + str(self.root / "vm") + "\n" + str(evidence)
            )
        return out, vm, private

    def test_clean_removes_marked_directories_only(self):
        out, vm, private = self.record_owned("baseline")
        unowned = self.root / "vm" / "user-stuff"
        unowned.mkdir(parents=True)
        (unowned / "keep").write_text("x")
        result = self.run_script("clean", "baseline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(out.exists())
        self.assertFalse(vm.exists())
        self.assertFalse(private.exists())
        self.assertTrue(unowned.exists())

    def test_clean_refuses_a_symlink_and_removes_nothing(self):
        baseline = self.record_owned("baseline")
        firmware_out, firmware_vm, firmware_private = self.record_owned("firmware-root")
        precious = self.root / "precious"
        precious.mkdir()
        (precious / "marker").write_text("x")
        shutil.rmtree(firmware_vm)
        os.symlink(precious, firmware_vm)
        result = self.run_script("clean")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to clean", result.stderr)
        for path in baseline:
            self.assertTrue(path.exists())
        self.assertTrue(firmware_out.exists())
        self.assertTrue(precious.exists())

    def test_clean_never_deletes_a_regular_file(self):
        out, vm, private = self.record_owned("baseline")
        shutil.rmtree(out)
        (self.root / "evidence" / "baseline").write_text("file")
        result = self.run_script("clean")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-directory", result.stderr)
        self.assertTrue((self.root / "evidence" / "baseline").exists())
        self.assertTrue(vm.exists())
        self.assertTrue(private.exists())

    def test_clean_refuses_while_a_guest_process_is_alive(self):
        out, vm, private = self.record_owned("baseline")
        guest = subprocess.Popen(["/bin/sleep", "300"])
        (vm / "output").mkdir()
        (vm / "output" / "qemu.pid").write_text(str(guest.pid) + "\n")
        try:
            result = self.run_script("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("still running", result.stderr)
            self.assertTrue(vm.exists())
            self.assertTrue(out.exists())
        finally:
            guest.terminate()
            guest.wait()

    def test_clean_profile_argument_keeps_other_profiles(self):
        baseline = self.record_owned("baseline")
        firmware = self.record_owned("firmware-root")
        result = self.run_script("clean", "firmware-root")
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in firmware:
            self.assertFalse(path.exists())
        for path in baseline:
            self.assertTrue(path.exists())

    def test_clean_refuses_an_unmarked_directory(self):
        for path in (self.root / "vm" / "baseline", self.root / "vm" / "private-baseline"):
            path.mkdir(parents=True)
            (path / "keep").write_text("x")
        result = self.run_script("clean")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not create", result.stderr)
        self.assertTrue((self.root / "vm" / "baseline").exists())
        self.assertTrue((self.root / "vm" / "private-baseline").exists())

    def test_clean_ignores_a_forged_record_file(self):
        outside = self.root / "outside" / "baseline"
        outside.mkdir(parents=True)
        (outside / "keep").write_text("x")
        (self.root / "vm").mkdir(parents=True, exist_ok=True)
        (self.root / "vm" / ".signet-capture-owned").write_text(str(outside) + "\n")
        result = self.run_script("clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(outside.exists())

    def test_clean_leaves_an_old_evidence_root_alone(self):
        old = self.root / "evidence-old"
        self.record_owned("baseline", evidence=old)
        result = self.run_script("clean", "baseline")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not create", result.stderr)
        self.assertTrue((old / "baseline").exists())
        self.assertTrue((self.root / "vm" / "baseline").exists())

    def test_capture_refuses_a_preexisting_rejected_dir(self):
        rej = self.root / "evidence" / "baseline.rejected"
        rej.mkdir(parents=True)
        (rej / "keep").write_text("x")
        result = self.run_script("baseline", STUB_PACK="extra")
        self.assertEqual(result.returncode, 1)
        self.assertIn("already exists", result.stderr)
        self.assertTrue((rej / "keep").exists())

    def test_clean_refuses_a_symlinked_root(self):
        real = self.root / "realvm"
        real.mkdir()
        os.symlink(real, self.root / "vmlink")
        result = self.run_script("clean", SIGNET_VM=str(self.root / "vmlink") + "/")
        self.assertEqual(result.returncode, 2)
        self.assertIn("must not be symlinks", result.stderr)
        self.assertTrue(real.exists())

    def test_clean_refuses_while_a_capture_holds_the_lock(self):
        (self.stubs / "flock").unlink()  # real flock so the per-VM lock is exclusive
        env = self.capture_env(STUB_DEMO="block")
        proc = subprocess.Popen(
            ["bash", str(self.export / SCRIPT), "baseline"],
            cwd=self.root, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            pidfile = self.root / "vm" / "baseline" / "output" / "qemu.pid"
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not pidfile.exists():
                time.sleep(0.05)
            self.assertTrue(pidfile.exists(), "capture never started")
            result = self.run_script("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("in use", result.stderr)
            self.assertTrue((self.root / "vm" / "baseline").exists())
        finally:
            os.kill(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)

    def test_clean_removes_a_directory_with_nested_symlinks(self):
        out, vm, private = self.record_owned("baseline")
        (vm / "output").mkdir()
        os.symlink("/tmp", vm / "output" / "link")
        result = self.run_script("clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(vm.exists())

    def test_export_rejects_an_extra_symlink_to_a_directory(self):
        link = self.export / "host" / "evil"
        os.symlink("/tmp", link)
        os.utime(link, (int(EPOCH), int(EPOCH)), follow_symlinks=False)
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 1)
        self.assertIn("this export differs from " + self.commit, result.stderr)

    def test_runs_without_an_explicit_lock_value(self):
        env = self.capture_env()
        del env["SIGNET_LOCK"]
        env["HOME"] = str(self.root / "home")
        (self.root / "home").mkdir()
        result = subprocess.run(
            ["bash", str(self.export / SCRIPT), "baseline"],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("publish only", result.stdout)

    def test_export_rejects_a_mode_change(self):
        guest = self.export / "image" / "vtpm-guest.sh"
        guest.chmod(0o755)
        os.utime(guest, (int(EPOCH), int(EPOCH)))
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 1)
        self.assertIn("this export differs from " + self.commit, result.stderr)
        self.assertFalse((self.root / "evidence").exists())

    def test_export_rejects_an_extra_empty_directory(self):
        (self.export / "build").mkdir()
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 1)
        self.assertIn("this export differs from " + self.commit, result.stderr)
        self.assertFalse((self.root / "evidence").exists())

    @unittest.skipUnless(Path("/mnt/c").exists(), "/mnt/c not present on this host")
    def test_refuses_when_windows_drive_is_below_20_gib(self):
        result = self.run_script("baseline", STUB_DF="ok", STUB_DF_C="low")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Windows host drive", result.stderr)
        self.assertFalse((self.root / "evidence" / "baseline").exists())

    def _install_probes(self, stop_wait=False):
        (self.source / "host/demo.sh").write_text(DEMO_PROBE)
        (self.source / "host/demo-vtpm.sh").write_text(DEMO_VTPM)
        (self.source / "host/stop-vm.sh").write_text(STOP_WAIT if stop_wait else STOP)
        self.run_git("add", "-A")
        self.run_git("commit", "-qm", "probe stubs")
        self.commit = self.run_git("rev-parse", "HEAD").strip()
        self.run_git("update-ref", "refs/remotes/origin/main", self.commit)
        shutil.rmtree(self.export)
        self.export.mkdir()
        archive = subprocess.run(
            self.git + ["archive", f"--mtime=@{EPOCH}", "HEAD"],
            check=True, capture_output=True,
        ).stdout
        subprocess.run(["tar", "-x", "-C", str(self.export)], input=archive, check=True)

    def _real_tools(self):
        # Real flock and sleep, so the per-VM and shared locks are exclusive and the
        # 30 s grace is a real pause the demo's trap can use.
        for name in ("flock", "sleep"):
            if (self.stubs / name).exists():
                (self.stubs / name).unlink()

    def _start(self, profile="baseline", **env):
        e = self.capture_env(**env)
        self.err = self.root / "script.err"
        self._err_fh = open(self.err, "w")
        return subprocess.Popen(
            ["bash", str(self.export / SCRIPT), profile],
            cwd=self.root, env=e,
            stdout=subprocess.DEVNULL, stderr=self._err_fh,
            start_new_session=True,
        )

    # Any non-zombie process that still carries STUB_LOG in its environment is a
    # leftover from the script's demo (across sessions, so a setsid guest counts too).
    def _leftover(self):
        key = f"STUB_LOG={self.log}".encode()
        out = []
        for d in os.listdir("/proc"):
            if not d.isdigit() or int(d) == os.getpid():
                continue
            try:
                stat = Path(f"/proc/{d}/stat").read_text()
                if stat.rsplit(")", 1)[1].split()[0] == "Z":
                    continue
                if key in Path(f"/proc/{d}/environ").read_bytes().split(b"\0"):
                    out.append(int(d))
            except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
                pass
        return out

    def _kill_leftover(self, *guests):
        for pid in self._leftover():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for g in guests:
            if g:
                try:
                    os.kill(g, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def _lock_free(self):
        return subprocess.run(["flock", "-n", str(self.root / "lock"), "true"]).returncode == 0

    def _vm_lock_free(self):
        return subprocess.run(
            ["flock", "-n", str(self.root / "vm" / ".signet-capture.lock"), "true"]
        ).returncode == 0

    def _wait_guest(self, profile="baseline"):
        pidfile = self.root / "vm" / profile / "output" / "qemu.pid"
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if pidfile.exists() and pidfile.read_text().strip():
                return int(pidfile.read_text().strip())
            time.sleep(0.05)
        return None

    def _run_signal(self, sig, target, profile="baseline", settle=0.3, timeout=20, **env):
        for d in ("vm", "evidence"):
            shutil.rmtree(self.root / d, ignore_errors=True)
        proc = self._start(profile, **env)
        guest = self._wait_guest(profile)
        if guest is None:
            self._kill_leftover()
            self.fail("guest pidfile never appeared")
        time.sleep(settle)
        (os.killpg if target == "group" else os.kill)(proc.pid, sig)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self._kill_leftover(guest)
            self.fail("script did not exit promptly")
        result = dict(
            rc=proc.returncode,
            left=self._leftover(),
            locks=(self._lock_free(), self._vm_lock_free()),
            err=self.err.read_text() if self.err.exists() else "",
        )
        self._err_fh.close()
        self._kill_leftover(guest)
        return result

    def _assert_clean(self, result):
        self.assertEqual(result["left"], [], f"a process outlived the script: {result}")
        self.assertTrue(result["locks"][0], "the shared lock stayed held")
        self.assertTrue(result["locks"][1], "the per-VM lock stayed held")

    def test_timeout_child_is_reaped(self):
        self._install_probes()
        self._real_tools()
        result = self._run_signal(signal.SIGTERM, "pid", PROBE_FG="timeout-sleep")
        self.assertEqual(result["rc"], 143)
        self._assert_clean(result)

    def test_trapping_demo_is_reaped_not_killed(self):
        self._install_probes()
        self._real_tools()
        result = self._run_signal(
            signal.SIGTERM, "pid",
            PROBE_FG="timeout-tail", PROBE_GUEST="setsid",
            PROBE_TRAP="1", PROBE_TRAP_DELAY="5",
        )
        self.assertEqual(result["rc"], 143)
        self._assert_clean(result)
        self.assertIn("demo-trap", self.stub_log(), "the demo's own trap did not run")

    def test_vtpm_supervisor_dead_reports_the_guest(self):
        self._install_probes()
        self._real_tools()
        result = self._run_signal(
            signal.SIGTERM, "pid", profile="vtpm", PROBE_VFG="1", PROBE_SUP="0",
            SIGNET_VTPM_PORT="23299", SIGNET_ARM_TOOLS="/opt/arm",
        )
        self.assertEqual(result["rc"], 1)
        self.assertIn("FAILURE: a vTPM daemon is still running", result["err"])

    def test_repeat_ssh_shape(self):
        self._install_probes(stop_wait=True)
        self._real_tools()
        n = int(os.environ.get("SIGNET_REPEAT", "6"))
        bad = 0
        for label, sig, target in (
            ("TERM->pid", signal.SIGTERM, "pid"),
            ("HUP->pid", signal.SIGHUP, "pid"),
            ("INT->group", signal.SIGINT, "group"),
        ):
            for _ in range(n):
                result = self._run_signal(
                    sig, target, PROBE_FG="timeout-fifo", PROBE_GUEST="fifo"
                )
                if result["left"] or not result["locks"][0] or not result["locks"][1]:
                    bad += 1
        self.assertEqual(bad, 0, f"{bad} of {3 * n} runs left a process or a held lock")

    def test_failed_demo_reaps_a_background_child(self):
        self._install_probes()
        self._real_tools()
        proc = self._start(PROBE_RC="7", PROBE_BGCHILD="1")
        self.assertEqual(proc.wait(timeout=20), 7)
        self._err_fh.close()
        time.sleep(0.2)
        self.assertEqual(self._leftover(), [], "a background child outlived the failed demo")
        self.assertTrue(self._lock_free())
        self.assertTrue(self._vm_lock_free())
        self._kill_leftover()

    def test_no_guest_starts_after_the_script_exits(self):
        self._install_probes()
        self._real_tools()
        proc = self._start(PROBE_LATE="1")
        vm = self.root / "vm" / "baseline"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (vm / "output").exists():
            time.sleep(0.05)
        os.kill(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.fail("script did not exit")
        self._err_fh.close()
        time.sleep(5)
        self.assertEqual(self._leftover(), [], "a late guest outlived the script")
        self.assertTrue(self._lock_free())
        self.assertTrue(self._vm_lock_free())
        self._kill_leftover()

    def test_success_then_clean(self):
        r1 = self.run_script("baseline")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        out = self.root / "evidence" / "baseline"
        vm = self.root / "vm" / "baseline"
        private = self.root / "vm" / "private-baseline"
        self.assertFalse((out / ".signet-owned").exists(), "a verified bundle must have no marker")
        r2 = self.run_script("clean")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertTrue(out.exists(), "the verified bundle is kept")
        self.assertFalse(vm.exists(), "the marked VM directory is removed")
        self.assertFalse(private.exists(), "the marked private directory is removed")

    def test_rejected_output_keeps_its_marker(self):
        rej = self.root / "evidence" / "baseline.rejected"
        rej.mkdir(parents=True)
        (rej / "keep").write_text("x")
        r1 = self.run_script("baseline", STUB_PACK="extra")
        self.assertEqual(r1.returncode, 1)
        self.assertIn("already exists", r1.stderr)
        out = self.root / "evidence" / "baseline"
        self.assertTrue(out.exists())
        self.assertTrue((out / ".signet-owned").exists(), "unpublishable OUT must keep its marker")
        shutil.rmtree(rej)
        r2 = self.run_script("clean")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertFalse(out.exists())
        self.assertFalse((self.root / "vm" / "baseline").exists())

    def test_ssh_key_must_be_absolute(self):
        result = self.run_script("baseline", SIGNET_SSH_KEY="ssh-key")
        self.assertEqual(result.returncode, 2)
        self.assertIn("SIGNET_SSH_KEY must be an absolute path", result.stderr)
        self.assertFalse((self.root / "evidence").exists())
        self.assertEqual(self.stub_log(), [])

    def test_staged_ident_reaches_the_demo_and_is_published(self):
        self._install_probes()
        result = self.run_script("baseline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "ident local/build-ssh-ident.pub", self.stub_log(),
            "the demo received the relative ident",
        )
        staged = self.root / "vm" / "baseline" / "local" / "build-ssh-ident.pub"
        published = self.root / "evidence" / "baseline" / "build-ssh-ident.pub"
        key_pub = (self.root / "ssh-key.pub").read_bytes()
        self.assertEqual(staged.read_bytes(), key_pub, "the staged ident is not the evidence .pub")
        self.assertEqual(published.read_bytes(), staged.read_bytes(), "the published pub is not the staged file")


if __name__ == "__main__":
    unittest.main()

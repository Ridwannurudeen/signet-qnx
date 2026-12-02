import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
BINARIES = (
    "devc-tpm",
    "tpmprobe",
    "libtss2-tcti-device.so.0",
    "signet-measure",
    "signet-tpm",
    "signet-controller",
)
ARTIFACTS = (*BINARIES, *(name + ".debug" for name in BINARIES), "release.efi", "reference.pcrs")
# The archived demo and stop script invoke this process instead of building or booting.
ACTOR = r"""
import json
import os
from pathlib import Path
import sys

env = os.environ
src = Path(sys.argv[1]).resolve().parents[1]
action = sys.argv[2] if len(sys.argv) > 2 else "stop"
log = Path(env["TEST_LOG"])
rows = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
second = bool(rows and rows[0]["source"] != str(src))
vm, work = Path(env["SIGNET_VM"]), Path(env["SIGNET_WORK"])
arch = env["SIGNET_ARCH"]
row = dict(action=action, source=str(src), revision=(src/"version").read_text(),
           epoch=int((src/"version").stat().st_mtime), build_epoch=env["SOURCE_DATE_EPOCH"],
           arch=arch, mode=env["SIGNET_BOOT_MODE"], base=env.get("SIGNET_TPM_BASE"),
           work=str(work), vm=str(vm), has_git=(src/".git").exists())
with log.open("a") as stream:
    print(json.dumps(row), file=stream)
def artifact(path, data):
    if second and env.get("TEST_DIFFER") in (path.name, "*"):
        data = bytes([data[0] ^ 1]) + data[1:]
    path.write_bytes(data)
pid = vm/"output/qemu.pid"
if action == "build":
    if env.get("TEST_CONTENDER_PID"):
        import subprocess
        other = Path(env["TEST_CONTENDER_PID"])
        other.parent.mkdir(parents=True, exist_ok=True)
        other.write_text("ordinary-fixture")
        result = subprocess.run(["bash", str(src/"host/stop-vm.sh")])
        assert result.returncode == 0  # The private allocation has no daemon pidfiles.
        sys.exit(43)  # The ordinary launcher already owns the forwarded port.
    assert not pid.exists()
    pid.parent.mkdir(parents=True, exist_ok=True)
    pid.write_text("fixture")
    if env.get("TEST_FAIL") == "build":
        sys.exit(41)
    work.mkdir(parents=True, exist_ok=True)
    out = src/"build"/arch
    out.mkdir(parents=True)
    for name in env["TEST_BINARIES"].split():
        artifact(out/name, name.encode())
    (out/"debug").mkdir()
    for name in env["TEST_BINARIES"].split():
        artifact(out/"debug"/(name + ".debug"),
                 env.get("TEST_LEAK_PATH", str(vm)).encode()
                 if env.get("TEST_LEAK") == name else name.encode())
    if arch == "aarch64le" and row["mode"] == "uefi":
        (vm/"debug").mkdir(exist_ok=True)
        artifact(vm/"debug/arm-uefi.debug", b"arm wrapper")
    artifact(pid.parent/"ifs.bin", b"boot")
    if row["mode"] == "uefi":
        artifact(work/"release.efi", b"boot")
elif action == "reference":
    assert pid.read_text() == "fixture"
    if env.get("TEST_FAIL") == "reference":
        sys.exit(42)
    length = 128 if row["mode"] == "uefi" else 96
    artifact(work/"reference.pcrs", bytes(length - int("TEST_SHORT_REFERENCE" in env)))
else:
    assert action == "stop" and pid.read_text() == "fixture"
    pid.unlink()
"""


class ReproCheckTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.repo = root / "source"
        host = self.repo / "host"
        host.mkdir(parents=True)
        self.script = host / "repro-check.sh"
        shutil.copyfile(REPO / "host/repro-check.sh", self.script)
        for name in ("demo.sh", "stop-vm.sh"):
            (host / name).write_text('exec python3 "$TEST_ACTOR" "$0" "$@"\n')
        (self.repo / "version").write_text("committed")
        actor = root / "actor.py"
        actor.write_text(ACTOR)
        self.log = root / "calls"
        self.work = root / "work with spaces"
        self.vm = root / "vm"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.env = dict(
            os.environ,
            TEST_ACTOR=str(actor),
            TEST_BINARIES=" ".join(BINARIES),
            TEST_LOG=str(self.log),
            SIGNET_VM=str(self.vm),
            SIGNET_PORT="2232",
            SIGNET_WORK=str(self.work),
            PATH=f"{self.bin}:{os.environ['PATH']}",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
        )
        for key in (
            "SIGNET_ARCH",
            "SIGNET_BOOT_MODE",
            "SIGNET_TPM_BASE",
            "SOURCE_DATE_EPOCH",
        ):
            self.env.pop(key, None)
        self.command(
            "df",
            'printf "Filesystem blocks used available capacity mount\\nfs 50000000 0 %s 0 /\\n" "${TEST_FREE:-50000000}"',
        )
        self.command("ss", 'printf "%s" "${TEST_LISTENER:-}"')
        self.git("init", "-q")
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit",
            "-qm",
            "Release fixture",
        )

    def command(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args], env=self.env, text=True
        ).strip()

    def check(self, *args, expect_clean=True, **env):
        self.log.unlink(missing_ok=True)
        result = subprocess.run(
            ["bash", str(self.script), *args],
            env=dict(self.env, **env),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if expect_clean:
            self.assertFalse(self.work.exists() and list(self.work.iterdir()))
        calls = (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )
        return result, calls

    def test_independent_archives_fixed_time_and_sequential_boots(self):
        result, calls = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("match "), len(ARTIFACTS))
        self.assertEqual(
            [c["action"] for c in calls], ["build", "reference", "stop"] * 2
        )
        first, second = (Path(calls[i]["source"]) for i in (0, 3))
        self.assertNotEqual(len(first.parts), len(second.parts))
        self.assertNotEqual(calls[0]["work"], calls[3]["work"])
        self.assertNotEqual(calls[0]["vm"], calls[3]["vm"])
        self.assertTrue(
            all(
                not c["has_git"]
                and c["revision"] == "committed"
                and c["epoch"] == 946684800
                and c["build_epoch"] == "946684800"
                and c["arch"] == "x86_64"
                and c["mode"] == "uefi"
                for c in calls
            )
        )

    def test_staged_tree_and_explicit_arm_profile(self):
        (self.repo / "version").write_text("staged")
        self.git("add", "version")
        tree = self.git("write-tree")
        (self.repo / "version").write_text("untracked change")
        result, calls = self.check(
            tree,
            SIGNET_ARCH="aarch64le",
            SIGNET_BOOT_MODE="raw",
            SIGNET_TPM_BASE="0x1234",
            SIGNET_PORT="2233",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("match ifs.bin", result.stdout)
        self.assertTrue(
            all(
                c["revision"] == "staged"
                and c["arch"] == "aarch64le"
                and c["base"] == "0x1234"
                for c in calls
            )
        )

    def test_caller_epoch_matches_archive_and_build_including_pe_boundaries(self):
        for supplied, epoch in (("0", 0), ("0008", 8), ("4294967295", 4294967295)):
            with self.subTest(supplied=supplied):
                result, calls = self.check(SOURCE_DATE_EPOCH=supplied)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(
                    all(
                        c["epoch"] == epoch and int(c["build_epoch"]) == epoch
                        for c in calls
                    )
                )
        for supplied in ("-1", "12x", "4294967296", "18446744073709551616"):
            with self.subTest(supplied=supplied):
                result, calls = self.check(SOURCE_DATE_EPOCH=supplied)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("SOURCE_DATE_EPOCH", result.stderr)
                self.assertEqual(calls, [])

    def test_cleanup_refuses_redirected_or_missing_scratch(self):
        self.work.mkdir()
        target = self.work.parent / "repro.abcdef"
        target.mkdir()
        sentinel = target / "preserve"
        sentinel.write_text("untouched")
        scratch = self.work / target.name
        scratch.symlink_to(target, target_is_directory=True)
        pid = self.vm / "output/qemu.pid"
        pid.parent.mkdir(parents=True)
        pid.write_text("other")
        self.command("mktemp", 'printf "%s\\n" "$TEST_SCRATCH"')
        for path in (scratch, self.work / "repro.missing"):
            with self.subTest(path=path):
                result, calls = self.check(TEST_SCRATCH=str(path), expect_clean=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refusing scratch cleanup", result.stderr)
                self.assertEqual(calls, [])
                self.assertTrue(scratch.is_symlink())
                self.assertEqual(sentinel.read_text(), "untouched")

    def test_windows_git_pointer_stays_unchanged(self):
        pointer = self.repo / ".git"
        metadata = self.repo.parent / "git directory"
        pointer.rename(metadata)
        original = "gitdir: C:/project/git directory\r\n"
        pointer.write_text(original)
        self.command(
            "wslpath",
            'test "$1" = -u && test "$2" = "C:/project/git directory" && printf "%s\\n" "$TEST_GITDIR"',
        )
        result, _ = self.check(TEST_GITDIR=str(metadata))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(pointer.read_bytes(), original.encode())

    def test_exports_cannot_live_in_the_image_builders_output(self):
        result, calls = self.check(SIGNET_WORK=str(self.vm / "output" / "work"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside the disposable VM output", result.stderr)
        self.assertEqual(calls, [])

    def test_each_artifact_mismatch_fails_and_all_are_reported(self):
        for changed in (*ARTIFACTS, "*"):
            with self.subTest(changed=changed):
                result, _ = self.check(TEST_DIFFER=changed)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                failures = [
                    line[5:]
                    for line in result.stderr.splitlines()
                    if line.startswith("FAIL ")
                ]
                self.assertEqual(
                    failures, list(ARTIFACTS) if changed == "*" else [changed]
                )

    def test_failure_after_launch_stops_only_that_guest(self):
        for step, status in (("build", 41), ("reference", 42)):
            with self.subTest(step=step):
                result, calls = self.check(TEST_FAIL=step)
                self.assertEqual(
                    result.returncode, status, result.stdout + result.stderr
                )
                self.assertEqual(
                    [c["action"] for c in calls],
                    ["build", "stop"]
                    if step == "build"
                    else ["build", "reference", "stop"],
                )
                self.assertFalse((self.vm / "output/qemu.pid").exists())

    def test_truncated_reference_fails_even_if_both_exports_would_match(self):
        result, calls = self.check(TEST_SHORT_REFERENCE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid reference.pcrs size", result.stderr)
        self.assertEqual([c["action"] for c in calls], ["build", "reference", "stop"])

    def test_existing_pidfiles_and_port_are_untouched(self):
        for name in ("output/qemu.pid", "tpm/swtpm.pid"):
            with self.subTest(name=name):
                pid = self.vm / name
                pid.parent.mkdir(parents=True, exist_ok=True)
                pid.write_text("other")
                result, calls = self.check()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
                self.assertEqual(pid.read_text(), "other")
                pid.unlink()
        result, calls = self.check(TEST_LISTENER="occupied")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_ordinary_launcher_claims_the_port_after_preflight(self):
        shutil.copyfile(REPO / "host/stop-vm.sh", self.repo / "host/stop-vm.sh")
        shutil.copyfile(REPO / "host/stop-vm.py", self.repo / "host/stop-vm.py")
        self.git("add", "host/stop-vm.sh", "host/stop-vm.py")
        tree = self.git("write-tree")
        foreign = self.vm / "output/qemu.pid"
        contacted = self.vm / "contacted"
        self.command("ssh", 'touch "$TEST_CONTACTED"')
        result, calls = self.check(
            tree, TEST_CONTENDER_PID=str(foreign), TEST_CONTACTED=str(contacted)
        )
        self.assertEqual(result.returncode, 43, result.stdout + result.stderr)
        self.assertEqual(foreign.read_text(), "ordinary-fixture")
        self.assertFalse(contacted.exists())
        self.assertEqual([c["action"] for c in calls], ["build"])

    def test_debug_paths_are_rejected(self):
        result, _ = self.check(TEST_LEAK="devc-tpm", TEST_LEAK_PATH="/fixture/toolchain",
                               QNX_HOST="/fixture/toolchain")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL devc-tpm.debug", result.stderr)

    def test_arm_uefi_debug_is_compared(self):
        result, _ = self.check(SIGNET_ARCH="aarch64le", SIGNET_BOOT_MODE="uefi",
                               SIGNET_TPM_BASE="0xc000000", TEST_DIFFER="arm-uefi.debug")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL arm-uefi.debug", result.stderr)

    def test_space_limits_stop_before_build(self):
        result, calls = self.check(TEST_FREE="1048575")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("1 GiB", result.stderr)
        self.assertEqual(calls, [])
        self.command("du", 'printf "10737418240\\ttotal\\n"')
        result, _ = self.check(TEST_FREE="1048576")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

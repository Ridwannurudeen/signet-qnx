import importlib.util
import io
import os
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

HOST = Path(__file__).resolve().parents[1] / "host"
spec = importlib.util.spec_from_file_location(
    "firmware_image", HOST / "firmware-image.py"
)
firmware = importlib.util.module_from_spec(spec)
spec.loader.exec_module(firmware)


def release_image():
    blob = bytearray(1024)
    blob[:2] = b"MZ"
    struct.pack_into("<I", blob, 60, 128)
    blob[128:132] = b"PE\0\0"
    struct.pack_into("<H", blob, 134, 1)
    struct.pack_into("<H", blob, 148, 240)
    struct.pack_into("<H", blob, 152, 0x20B)
    struct.pack_into("<Q", blob, 176, 0x2000000)
    struct.pack_into("<IIII", blob, 400, 512, 0x1000, 512, 512)
    blob[600:616] = b"\x7fELF\x02\x01" + bytes(10)
    return bytes(blob)


def disk_image():
    blob = bytearray(32 * 512)
    blob[512:520] = b"EFI PART"
    struct.pack_into("<QII", blob, 584, 2, 4, 128)
    blob[1024:1040] = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
    struct.pack_into("<QQ", blob, 1056, 8, 9)
    return bytes(blob)


LISTING = "2001058 10 ---- proc/boot/procnto-smp-instr\n"

SIGNAL_CHILD = r"""
import importlib.util
from pathlib import Path
import signal
import sys

spec = importlib.util.spec_from_file_location("firmware", sys.argv[1])
firmware = importlib.util.module_from_spec(spec)
spec.loader.exec_module(firmware)
vm, mode, failure, custom = Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] == "custom"
image, disk = vm / "output/ifs.bin", vm / "output/disk-qemu"
before = image.read_bytes()
after = bytearray(before)
after[615] ^= 1
expected = before if failure != "none" else bytes(after)
firmware.target_offset = lambda blob: 615

def build(args, **kwargs):
    source = Path(args[-2]).read_text().strip().split("=", 1)[1]
    Path(args[-1]).write_bytes(Path(source).read_bytes())

firmware.subprocess.run = build

def checkpoint():
    (vm / "ready").write_text("ready")
    assert sys.stdin.readline() == "continue\n"

original_open, original_replace = Path.open, Path.replace

class Disk:
    def __init__(self, stream):
        self.stream, self.writes = stream, 0
    def __enter__(self):
        return self
    def __exit__(self, *args):
        self.stream.close()
    def __getattr__(self, name):
        return getattr(self.stream, name)
    def write(self, data):
        self.writes += 1
        if failure == "rollback" and self.writes == 2:
            checkpoint()
        return self.stream.write(data)

def open_path(path, *args, **kwargs):
    stream = original_open(path, *args, **kwargs)
    return Disk(stream) if path == disk and args == ("r+b",) else stream

def replace(path, target):
    if path.name == "ifs.bin" and Path(target) == image:
        if failure != "rollback":
            checkpoint()
        if failure != "none":
            raise OSError("synthetic EFI publication failure")
    return original_replace(path, target)

Path.open, Path.replace = open_path, replace
if custom:
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    def handler(number, frame):
        assert image.read_bytes() == expected
        assert disk.read_bytes()[4096:5120] == expected
        (vm / "handled").write_text(str(number))
    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGHUP, handler)
previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
previous_handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
try:
    firmware.change(mode, vm, vm / "release.efi")
except OSError:
    assert failure != "none"
assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == previous_mask
assert {number: signal.getsignal(number) for number in previous_handlers} == previous_handlers
"""


class FirmwareImageTests(unittest.TestCase):
    def test_arm_embedded_raw_ifs_maps_only_its_kernel_padding(self):
        blob = bytearray(release_image())
        struct.pack_into("<H", blob, 132, 0xAA64)
        struct.pack_into("<Q", blob, 176, 0x50000000)
        blob[392:400] = b".ifs\0\0\0\0"
        listing = "40080058 10 ---- proc/boot/procnto-smp-instr\n"
        self.assertEqual(firmware.target_offset(blob, listing), 615)
        with self.assertRaisesRegex(ValueError, "outside"):
            firmware.target_offset(blob, "40080200 10 ---- proc/boot/procnto-smp-instr\n")
        blob[392:400] = b".other\0\0"
        with self.assertRaisesRegex(ValueError, "one embedded"):
            firmware.target_offset(blob, listing)

    def test_arm_listing_reads_the_embedded_raw_image(self):
        blob = bytearray(release_image())
        struct.pack_into("<H", blob, 132, 0xAA64)
        blob[392:400] = b".ifs\0\0\0\0"
        listing = "40080058 10 ---- proc/boot/procnto-smp-instr\n"

        def inspect(args, **kwargs):
            self.assertEqual(args[:2], ["dumpifs", "-v"])
            self.assertEqual(Path(args[2]).read_bytes(), blob[512:])
            return listing

        with patch.object(firmware.subprocess, "check_output", side_effect=inspect):
            self.assertEqual(firmware.target_offset(blob), 615)

    def test_discovers_ifs_target_and_rejects_unmeasured_target(self):
        self.assertEqual(firmware.target_offset(release_image(), LISTING), 615)
        with self.assertRaisesRegex(ValueError, "outside"):
            firmware.target_offset(
                release_image(), "2000100 4 ---- proc/boot/procnto-smp-instr"
            )
        self.assertEqual(release_image()[600:606], b"\x7fELF\x02\x01")
        blob = bytearray(release_image())
        blob[615] = 1
        with self.assertRaisesRegex(ValueError, "padding"):
            firmware.target_offset(blob, LISTING)
        with self.assertRaisesRegex(ValueError, "exactly one"):
            firmware.target_offset(release_image(), LISTING * 2)

    def test_gpt_discovery_bounds_and_overlaps(self):
        blob = bytearray(disk_image())
        self.assertEqual(firmware.esp_range(io.BytesIO(blob)), (4096, 1024))
        struct.pack_into("<Q", blob, 1064, 40)
        with self.assertRaisesRegex(ValueError, "bounds"):
            firmware.esp_range(io.BytesIO(blob))
        blob = bytearray(disk_image())
        blob[1152:1168] = bytes([1]) * 16
        struct.pack_into("<QQ", blob, 1184, 9, 12)
        with self.assertRaisesRegex(ValueError, "overlap"):
            firmware.esp_range(io.BytesIO(blob))

    def test_flip_restore_and_failures_preserve_other_disk_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm = Path(tmp)
            output = vm / "output"
            output.mkdir()
            (output / "build").mkdir()
            (output / "build/boot_part.build").write_text(
                "EFI/BOOT/BOOTX64.EFI=output/ifs.bin\n"
            )
            release = vm / "release.efi"
            release.write_bytes(release_image())
            image = output / "ifs.bin"
            image.write_bytes(release_image())
            disk = output / "disk-qemu"
            disk.write_bytes(disk_image())

            def build_part(args, **kwargs):
                self.assertEqual(args[:2], ["mkfatfsimg", "-nn"])
                source = (vm / args[-2]).read_text().strip().split("=", 1)[1]
                Path(args[-1]).write_bytes((vm / source).read_bytes())

            with (
                patch.object(firmware.subprocess, "check_output", return_value=LISTING),
                patch.object(firmware.subprocess, "run", side_effect=build_part),
            ):
                firmware.change("flip", vm, release)
                self.assertEqual(image.read_bytes()[615], 1)
                changed = disk.read_bytes()
                self.assertEqual(changed[:4096], disk_image()[:4096])
                self.assertEqual(changed[5120:], disk_image()[5120:])
                self.assertEqual(changed[4096:5120], image.read_bytes())
                with self.assertRaisesRegex(ValueError, "current EFI"):
                    firmware.change("flip", vm, release)
                firmware.change("restore", vm, release)
                self.assertEqual(image.read_bytes(), release.read_bytes())
                self.assertEqual(disk.read_bytes()[4096:5120], release.read_bytes())
                (output / "qemu.pid").write_text("123")
                with self.assertRaisesRegex(ValueError, "pidfile"):
                    firmware.change("flip", vm, release)
                (output / "qemu.pid").unlink()
            before = disk.read_bytes()
            with (
                patch.object(firmware.subprocess, "check_output", return_value=LISTING),
                patch.object(
                    firmware.subprocess,
                    "run",
                    side_effect=subprocess.CalledProcessError(1, "mkfatfsimg"),
                ),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    firmware.change("flip", vm, release)
            self.assertEqual(image.read_bytes(), release.read_bytes())
            self.assertEqual(disk.read_bytes(), before)


class FirmwareTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vm = Path(self.tmp.name)
        self.output = self.vm / "output"
        (self.output / "build").mkdir(parents=True)
        self.recipe = self.output / "build/boot_part.build"
        self.recipe.write_text("EFI/BOOT/BOOTX64.EFI=output/ifs.bin\n")
        self.release = self.vm / "release.efi"
        self.release.write_bytes(release_image())
        self.image = self.output / "ifs.bin"
        self.disk = self.output / "disk-qemu"
        self.addCleanup(patch.stopall)
        patch.object(firmware.subprocess, "check_output", return_value=LISTING).start()

    def prepare(self, mode):
        flipped = bytearray(release_image())
        flipped[615] ^= 1
        self.before, self.after = (
            (release_image(), bytes(flipped)) if mode == "flip"
            else (bytes(flipped), release_image())
        )
        self.image.write_bytes(self.before)
        self.disk.write_bytes(disk_image())

    def build_part(self, args, **kwargs):
        source = (self.vm / args[-2]).read_text().strip().split("=", 1)[1]
        Path(args[-1]).write_bytes((self.vm / source).read_bytes())

    def assert_preserved(self):
        self.assertEqual(self.image.read_bytes(), self.before)
        self.assertEqual(self.disk.read_bytes(), disk_image())
        self.assertEqual(self.release.read_bytes(), release_image())
        self.assertEqual(self.recipe.read_text(), "EFI/BOOT/BOOTX64.EFI=output/ifs.bin\n")
        self.assertEqual(sorted(path.name for path in self.output.iterdir()),
                         ["build", "disk-qemu", "ifs.bin"])

    def test_mkfatfsimg_interrupt_preserves_both_modes(self):
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)
                with patch.object(firmware.subprocess, "run", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        firmware.change(mode, self.vm, self.release)
                self.assert_preserved()

    def test_late_pidfile_writes_neither_image_nor_disk(self):
        original_open = Path.open
        original_write = Path.write_bytes
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)
                writes = []

                class TrackedDisk:
                    def __init__(self, stream):
                        self.stream = stream

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        self.stream.close()

                    def __getattr__(self, name):
                        return getattr(self.stream, name)

                    def write(self, data):
                        writes.append("disk")
                        return self.stream.write(data)

                def open_path(path, *args, **kwargs):
                    stream = original_open(path, *args, **kwargs)
                    return TrackedDisk(stream) if path == self.disk and args == ("r+b",) else stream

                def write_path(path, data):
                    if path == self.image:
                        writes.append("image")
                    return original_write(path, data)

                def late_pid(args, **kwargs):
                    self.build_part(args, **kwargs)
                    (self.output / "qemu.pid").write_text("123")

                with (
                    patch.object(firmware.subprocess, "run", side_effect=late_pid),
                    patch.object(Path, "open", open_path),
                    patch.object(Path, "write_bytes", write_path),
                ):
                    with self.assertRaisesRegex(ValueError, "pidfile appeared"):
                        firmware.change(mode, self.vm, self.release)
                (self.output / "qemu.pid").unlink()
                self.assertEqual(writes, [])
                self.assert_preserved()

    def test_preparation_failures_preserve_both_modes(self):
        for mode in ("flip", "restore"):
            for failure in ("mkfatfsimg", "size", "stage"):
                with self.subTest(mode=mode, failure=failure):
                    self.prepare(mode)

                    def fail(args, **kwargs):
                        if failure == "mkfatfsimg":
                            raise subprocess.CalledProcessError(1, "mkfatfsimg")
                        if failure == "stage":
                            self.assertEqual(self.image.read_bytes(), self.before)
                            raise OSError("staged ESP failed")
                        Path(args[-1]).write_bytes(b"short")

                    with patch.object(firmware.subprocess, "run", side_effect=fail):
                        with self.assertRaises((OSError, ValueError, subprocess.CalledProcessError)):
                            firmware.change(mode, self.vm, self.release)
                    self.assert_preserved()

    def test_efi_publication_failure_rolls_back_only_disk(self):
        original_replace = Path.replace
        for mode in ("flip", "restore"):
            for error in (OSError("publish failed"), KeyboardInterrupt()):
                with self.subTest(mode=mode, error=type(error).__name__):
                    self.prepare(mode)

                    def fail(path, target):
                        if Path(target) == self.image:
                            raise error
                        return original_replace(path, target)

                    with (
                        patch.object(firmware.subprocess, "run", side_effect=self.build_part),
                        patch.object(Path, "replace", fail),
                    ):
                        with self.assertRaises(type(error)):
                            firmware.change(mode, self.vm, self.release)
                    self.assert_preserved()

    def test_staging_write_failure_does_not_publish(self):
        original_write = Path.write_bytes
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)

                def fail(path, data):
                    if path.name == "ifs.bin" and path != self.image:
                        original_write(path, data[:16])
                        raise OSError("staging failed")
                    return original_write(path, data)

                with (
                    patch.object(Path, "write_bytes", fail),
                    patch.object(firmware.subprocess, "run") as build,
                ):
                    with self.assertRaisesRegex(OSError, "staging failed"):
                        firmware.change(mode, self.vm, self.release)
                build.assert_not_called()
                self.assert_preserved()

    def test_partial_disk_write_rolls_back_on_error_and_interrupt(self):
        original_open = Path.open
        for mode in ("flip", "restore"):
            for error in (OSError("disk failed"), KeyboardInterrupt()):
                with self.subTest(mode=mode, error=type(error).__name__):
                    self.prepare(mode)

                    class PartialDisk:
                        def __init__(self, stream):
                            self.stream = stream
                            self.failed = False

                        def __enter__(self):
                            return self

                        def __exit__(self, *args):
                            self.stream.close()

                        def __getattr__(self, name):
                            return getattr(self.stream, name)

                        def write(self, data):
                            if not self.failed:
                                self.failed = True
                                self.stream.write(data[:len(data) // 2])
                                raise error
                            return self.stream.write(data)

                    def open_path(path, *args, **kwargs):
                        stream = original_open(path, *args, **kwargs)
                        return PartialDisk(stream) if path == self.disk and args == ("r+b",) else stream

                    with (
                        patch.object(Path, "open", open_path),
                        patch.object(firmware.subprocess, "run", side_effect=self.build_part),
                    ):
                        with self.assertRaises(type(error)):
                            firmware.change(mode, self.vm, self.release)
                    self.assert_preserved()

    def test_interrupt_at_disk_write_entry_does_not_write_rollback(self):
        original_open = Path.open
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)
                writes = []

                class InterruptedDisk:
                    def __init__(self, stream):
                        self.stream = stream

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        self.stream.close()

                    def __getattr__(self, name):
                        return getattr(self.stream, name)

                    def write(self, data):
                        writes.append(data)
                        if len(writes) == 1:
                            raise KeyboardInterrupt()
                        return self.stream.write(data)

                def open_path(path, *args, **kwargs):
                    stream = original_open(path, *args, **kwargs)
                    return InterruptedDisk(stream) if path == self.disk and args == ("r+b",) else stream

                with (
                    patch.object(Path, "open", open_path),
                    patch.object(firmware.subprocess, "run", side_effect=self.build_part),
                ):
                    with self.assertRaises(KeyboardInterrupt):
                        firmware.change(mode, self.vm, self.release)
                self.assertEqual(writes, [self.after])
                self.assert_preserved()

    def test_disk_sync_failure_rolls_back_before_efi_publication(self):
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)
                with (
                    patch.object(firmware.subprocess, "run", side_effect=self.build_part),
                    patch.object(firmware.os, "fsync", side_effect=[OSError("sync failed"), None]),
                ):
                    with self.assertRaisesRegex(OSError, "sync failed"):
                        firmware.change(mode, self.vm, self.release)
                self.assert_preserved()

    def test_interrupt_after_efi_replace_restores_both_resources(self):
        original_replace = Path.replace
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)

                def interrupt(path, target):
                    result = original_replace(path, target)
                    if path.name == "ifs.bin":
                        raise KeyboardInterrupt()
                    return result

                with (
                    patch.object(firmware.subprocess, "run", side_effect=self.build_part),
                    patch.object(Path, "replace", interrupt),
                ):
                    with self.assertRaises(KeyboardInterrupt):
                        firmware.change(mode, self.vm, self.release)
                self.assert_preserved()

    def test_prepared_esp_uses_staged_efi_before_publication(self):
        for mode in ("flip", "restore"):
            with self.subTest(mode=mode):
                self.prepare(mode)

                def inspect(args, **kwargs):
                    self.assertEqual(self.image.read_bytes(), self.before)
                    self.assertEqual(self.disk.read_bytes(), disk_image())
                    self.assertNotEqual(Path(args[-2]), self.recipe)
                    self.build_part(args, **kwargs)
                    self.assertEqual(Path(args[-1]).read_bytes(), self.after)

                with patch.object(firmware.subprocess, "run", side_effect=inspect):
                    firmware.change(mode, self.vm, self.release)
                self.assertEqual(self.image.read_bytes(), self.after)
                expected = bytearray(disk_image())
                expected[4096:5120] = self.after
                self.assertEqual(self.disk.read_bytes(), expected)
                self.assertEqual(self.release.read_bytes(), release_image())

    def signal_trial(self, mode, number, failure="none", custom=False):
        self.prepare(mode)
        initial = bytearray(disk_image())
        initial[4096:5120] = self.before
        self.disk.write_bytes(initial)
        for name in ("ready", "handled"):
            (self.vm / name).unlink(missing_ok=True)
        child_source = self.vm / "signal-child.py"
        child_source.write_text(SIGNAL_CHILD)
        with subprocess.Popen(
            ["python3", str(child_source), str(HOST / "firmware-image.py"), str(self.vm),
             mode, failure, "custom" if custom else "default"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as child:
            try:
                deadline = time.monotonic() + 5
                while not (self.vm / "ready").exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue((self.vm / "ready").exists(), "synthetic child did not reach publication boundary")
                child.send_signal(number)
                output, error = child.communicate("continue\n", timeout=5)
                self.assertEqual(child.returncode, 0 if custom else -number, output + error)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)
        expected = self.after if failure == "none" else self.before
        self.assertEqual(self.image.read_bytes(), expected)
        expected_disk = bytearray(initial)
        expected_disk[4096:5120] = expected
        self.assertEqual(self.disk.read_bytes(), expected_disk)
        self.assertEqual(self.release.read_bytes(), release_image())
        if custom:
            self.assertEqual((self.vm / "handled").read_text(), str(number))
            for staging in self.output.glob("signet-esp-*"):
                self.fail(f"staging directory survived handled signal: {staging}")

    def test_termination_between_publications_keeps_pair_consistent(self):
        for mode in ("flip", "restore"):
            for number in (signal.SIGTERM, signal.SIGHUP):
                with self.subTest(mode=mode, signal=number):
                    self.signal_trial(mode, number)

    def test_termination_during_pending_failure_and_rollback_keeps_pair_consistent(self):
        for mode in ("flip", "restore"):
            for number in (signal.SIGTERM, signal.SIGHUP):
                for failure in ("publish", "rollback"):
                    with self.subTest(mode=mode, signal=number, failure=failure):
                        self.signal_trial(mode, number, failure)

    def test_transaction_restores_prior_signal_mask_and_handlers(self):
        for mode in ("flip", "restore"):
            for number in (signal.SIGTERM, signal.SIGHUP):
                for failure in ("none", "publish"):
                    with self.subTest(mode=mode, signal=number, failure=failure):
                        self.signal_trial(mode, number, failure, custom=True)


class DemoFailureTests(unittest.TestCase):
    def run_function(self, body):
        source = (HOST / "demo.sh").read_text().split('\nmkdir -p "$WORK"\ncase ')[0]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SIGNET_VM=tmp, SIGNET_WORK=tmp, SIGNET_PORT="2232")
            result = subprocess.run(
                ["bash", "-c", source + '\nWORK="$1"\n' + body, "demo-test", tmp],
                capture_output=True,
                text=True,
                env=env,
            )
        return result

    def test_quote_acquisition_error_is_not_a_verifier_rejection(self):
        result = self.run_function("""
push() { return 0; }
guest() { return 1; }
fetch() { return 0; }
VERIFY=false
reject_quote 'PCR 9 differs from the release reference'
""")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_reference_reads_directly_without_shell_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = (
                (HOST / "demo.sh").read_text().split('\nmkdir -p "$WORK"\ncase ')[0]
            )
            command = Path(tmp) / "command"
            env = dict(os.environ, SIGNET_VM=tmp, SIGNET_WORK=tmp, SIGNET_PORT="2232")
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    source
                    + '\nWORK="$1"\nguest() { printf "%s" "$*" > "$WORK/command"; return 1; }\nreference "$WORK/reference"',
                    "demo-test",
                    tmp,
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread", command.read_text()
            )

    def test_only_verifier_exit_one_counts_as_rejection(self):
        for rc, expected in ((0, False), (1, True), (2, False), (255, False)):
            result = self.run_function(
                "guest() { :; }\nVERIFY=local_verifier\n"
                "local_verifier() { echo 'verdict: FAIL, PCR 9 differs from the release reference' >&2; "
                f"return {rc}; }}\nreject_quote 'PCR 9 differs from the release reference'\n"
            )
            self.assertEqual(
                result.returncode == 0, expected, result.stdout + result.stderr
            )

    def test_gate_checks_require_controller_absence_and_presence(self):
        result = self.run_function("""
VM="$WORK"
mkdir -p "$VM/output"
printf '%s\n' 'signet-gate: key stays sealed' 'signet-controller: armed' > "$VM/output/serial.log"
gate_closed
""")
        self.assertNotEqual(result.returncode, 0)
        result = self.run_function("""
VM="$WORK"
mkdir -p "$VM/output"
printf '%s\n' 'signet-gate: key unsealed; starting signet-controller' > "$VM/output/serial.log"
gate_open
""")
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

import filecmp
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest

from test_firmware_image import disk_image, release_image


REPO = Path(__file__).resolve().parents[1]
RELEASE = ("devc-tpm", "tpmprobe", "libtss2-tcti-device.so.0",
           "signet-measure", "signet-tpm", "signet-controller")


@unittest.skipUnless(os.environ.get("QNX_TARGET") and shutil.which("qcc"),
                     "source the QNX SDP to cross-build the release")
class ReleaseBuildTests(unittest.TestCase):
    def test_relocated_builds_have_matching_stripped_binaries_and_debug_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            roots = [Path(tmp) / "one", Path(tmp) / "two" / "deeper" / "checkout"]
            for root in roots:
                root.mkdir(parents=True)
                shutil.copy2(REPO / "Makefile", root)
                shutil.copytree(REPO / "src", root / "src")
            for arch in ("x86_64", "aarch64le"):
                for root in roots:
                    subprocess.run(["make", "-s", "-j2", f"ARCH={arch}",
                                    "CFLAGS=-Wall -Wextra -Werror -O2 -g -std=gnu11"],
                                   cwd=root, check=True)
                for name in RELEASE:
                    with self.subTest(arch=arch, name=name):
                        release = roots[0] / "build" / arch / name
                        debug = release.parent / "debug" / (name + ".debug")
                        headers = subprocess.check_output(
                            ["readelf", "-lW", release], text=True)
                        self.assertRegex(headers, r"(?m)^\s*GNU_STACK\s.*\sRW\s+0x")
                        sections = subprocess.check_output(
                            ["readelf", "-SW", release], text=True)
                        self.assertNotIn(".symtab", sections)
                        self.assertNotIn(".debug_", sections)
                        other = roots[1] / "build" / arch / name
                        self.assertTrue(filecmp.cmp(release, other, shallow=False))
                        self.assertTrue(filecmp.cmp(debug, other.parent / "debug" /
                                                   (name + ".debug"), shallow=False))
                        debug_sections = subprocess.check_output(
                            ["readelf", "-SW", debug], text=True)
                        self.assertIn(".debug_info", debug_sections)
                        self.assertIn(".symtab", debug_sections)
                        ids = []
                        for binary in (release, debug):
                            notes = subprocess.check_output(["readelf", "-nW", binary], text=True)
                            ids.extend(re.findall(r"Build ID: ([0-9a-f]+)", notes))
                            data = binary.read_bytes()
                            for path in (roots[0], roots[1], os.environ["QNX_TARGET"],
                                         os.environ["QNX_HOST"]):
                                self.assertFalse(os.fsencode(path) in data, f"{path} in {binary}")
                        self.assertEqual(len(ids), 2)
                        self.assertEqual(ids[0], ids[1])
                measure = roots[0] / "build" / arch / "signet-measure"
                imports = subprocess.check_output(["readelf", "--dyn-syms", "-W", measure],
                                                  text=True)
                with self.subTest(arch=arch, fortify=True):
                    self.assertRegex(imports, r"\bUND\s+__snprintf_chk\b")

    def test_relocated_arm_wrapper_has_matching_debug_and_no_build_paths(self):
        verify = runpy.run_path(str(REPO / "host/signet-verify"))
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            roots = [scratch / "one", scratch / "two/deeper/checkout"]
            for index, root in enumerate(roots):
                (root / "image").mkdir(parents=True)
                (root / "host").mkdir()
                for name in ("arm-uefi.c", "arm-uefi.ld", "build-arm-uefi.sh"):
                    shutil.copy2(REPO / "image" / name, root / "image" / name)
                shutil.copy2(REPO / "host/firmware-image.py", root / "host")
                vm = root / "vm"
                output = vm / "output"
                (output / "build").mkdir(parents=True)
                (output / "build/boot_part.build").write_text(
                    "EFI/BOOT/BOOTAA64.EFI=output/ifs.bin\n")
                (output / "ifs.bin").write_bytes(b"raw IFS fixture\n")
                (output / "disk-qemu").write_bytes(disk_image())
                fixture = root / "fat.part"
                fixture.write_bytes(release_image())
                commands = root / "bin"
                commands.mkdir()
                fat = commands / "mkfatfsimg"
                fat.write_text('#!/bin/sh\ncp "$SIGNET_TEST_FAT" "$3"\n')
                fat.chmod(0o755)
                checkout_alias = scratch / f"checkout-{index}"
                checkout_alias.symlink_to(root, target_is_directory=True)
                vm_alias = root / "vm-alias"
                vm_alias.symlink_to(vm, target_is_directory=True)
                env = dict(os.environ, SIGNET_VM=str(vm_alias), SIGNET_TEST_FAT=str(fixture),
                           PATH=str(commands) + os.pathsep + os.environ["PATH"])
                result = subprocess.run(["bash", str(checkout_alias / "image/build-arm-uefi.sh")],
                                        env=env, check=True, capture_output=True)
                data = (output / "ifs.bin").read_bytes()
                self.assertEqual(len(verify["pe_authenticode_sha256"](data)), 32)
                self.assertEqual(result.stderr, b"")
                pe = struct.unpack_from("<I", data, 60)[0]
                count = struct.unpack_from("<H", data, pe + 6)[0]
                table = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
                for section in range(count):
                    flags = struct.unpack_from("<I", data, table + section * 40 + 36)[0]
                    self.assertNotEqual(flags & 0xa0000000, 0xa0000000)
            for name in ("output/ifs.bin", "debug/arm-uefi.debug"):
                with self.subTest(name=name):
                    binaries = [root / "vm" / name for root in roots]
                    self.assertTrue(filecmp.cmp(*binaries, shallow=False))
                    for binary in binaries:
                        data = binary.read_bytes()
                        for path in (scratch, os.environ["QNX_HOST"], os.environ["QNX_TARGET"]):
                            self.assertNotIn(os.fsencode(path), data)


if __name__ == "__main__":
    unittest.main()

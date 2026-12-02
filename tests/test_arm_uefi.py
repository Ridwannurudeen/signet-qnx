import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_firmware_image import disk_image, release_image


REPO = Path(__file__).resolve().parents[1]
STUB = """#!/usr/bin/python3
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["SIGNET_TEST_LOG"], "a") as stream:
    stream.write(json.dumps([name, *args]) + "\\n")
    stream.write(json.dumps(["environment", str(Path.cwd()),
                            os.environ.get("LC_ALL"), os.environ.get("TZ"),
                            os.environ.get("SOURCE_DATE_EPOCH")]) + "\\n")
if name == "qcc" or name == "ntoaarch64-ld":
    Path(args[args.index("-o") + 1]).touch()
elif name == "ntoaarch64-objcopy":
    if os.environ.get("SIGNET_TEST_FAIL_LINK"):
        sys.exit(7)
    Path(args[-1]).write_bytes(Path(os.environ["SIGNET_TEST_EFI"]).read_bytes())
elif name == "mkfatfsimg":
    if os.environ.get("SIGNET_TEST_FAIL_FAT"):
        sys.exit(8)
    mapping = next(line for line in Path(args[-2]).read_text().splitlines()
                   if line.startswith("EFI/BOOT/BOOTAA64.EFI="))
    source = Path(mapping.split("=", 1)[1])
    data = source.read_bytes()
    if os.environ.get("SIGNET_TEST_SHORT_FAT"):
        data = data[:-1]
    Path(args[-1]).write_bytes(data)
    if os.environ.get("SIGNET_TEST_FAIL_PUBLISH"):
        source.unlink()
"""


class ArmUefiTests(unittest.TestCase):
    def test_efi_rejects_el2_and_limits_calls_after_exit_boot_services(self):
        harness = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
__asm__(".pushsection .rodata\nraw_start: .byte 42\nraw_end:\n.popsection");
#define __asm__(...)
#include "arm-uefi.c"
#undef __asm__

static int scenario, allocations, maps, exits, messages, frees;
static uint8_t copy;
static const uint64_t error_bit = 1ULL << 63;
uint64_t arm_current_el(void) { return scenario == 0 ? 8 : 4; }
void arm_enter_raw(void *dtb, uint64_t target, uint64_t length)
{
    assert(dtb == &copy && target == (uintptr_t)&copy && length == 1 && copy == 42);
    printf("entered %d %d %d %d %d\n", allocations, maps, exits, messages, frees);
    exit(0);
}
static efi_status_t allocate(uint32_t type, uint32_t memory, uint64_t pages, uint64_t *target)
{
    assert(type == 2 && memory == 1 && pages == 1 && *target == 0x40080000);
    allocations++;
    if (scenario == 6)
        return error_bit | 9;
    *target = (uintptr_t)&copy;
    return 0;
}
static efi_status_t release_pages(uint64_t target, uint64_t pages)
{
    assert(target == (uintptr_t)&copy && pages == 1);
    frees++;
    return 0;
}
static efi_status_t get_map(uint64_t *size, void *map, uint64_t *key, uint64_t *stride, uint32_t *ver)
{
    assert(*size && map && stride && ver);
    *key = ++maps;
    return scenario == 5 || (scenario == 2 && maps == 2) ? error_bit | 5 : 0;
}
static efi_status_t finish(void *handle, uint64_t key)
{
    assert(handle == &copy && key == (uint64_t)maps);
    exits++;
    if (scenario == 3)
        return error_bit | 7;
    return scenario == 1 && exits == 2 ? 0 : error_bit | 2;
}
static efi_status_t say(void *self, const uint16_t *message)
{
    assert(self && message);
    messages++;
    return 0;
}
int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = atoi(argv[1]);
    efi_configuration_t fdt = {{{0xd5, 0x21, 0xb6, 0xb1, 0x9c, 0xf1, 0xa5, 0x41,
                                  0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0}}, &copy};
    efi_boot_t boot = {.allocate_pages = allocate, .free_pages = release_pages,
                       .get_memory_map = get_map, .exit_boot_services = finish};
    efi_console_t con = {.output_string = say};
    efi_system_t system = {.output = &con, .boot = &boot, .table_count = 1, .tables = &fdt};
    efi_status_t status = efi_main(&copy, &system);
    assert(status & error_bit);
    printf("%llu %d %d %d %d %d\n", (unsigned long long)(status & ~error_bit),
           allocations, maps, exits, messages, frees);
    return 0;
}
"""
        expected = (
            "3 0 0 0 1 0",     # Unsupported EL2 returns before allocation or EBS.
            "entered 1 2 2 0 0",  # A stale map key can be refreshed once.
            "5 1 2 1 0 0",     # The retried map call fails after partial shutdown.
            "7 1 1 1 0 0",     # A device error cannot be corrected by refreshing the map.
            "2 1 2 2 0 0",     # Two stale keys exhaust the retry.
            "5 1 1 0 1 1",     # The console is still available before the first EBS.
            "9 1 0 0 1 0",     # A refused allocation acquired no pages to free.
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "test.c"
            source.write_text(harness)
            exe = root / "test"
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                            "-Wframe-larger-than=8192",
                            "-I", str(REPO / "image"), str(source), "-o", str(exe)], check=True)
            for scenario, outcome in enumerate(expected):
                with self.subTest(scenario=scenario):
                    actual = subprocess.check_output([str(exe), str(scenario)], text=True)
                    self.assertEqual(actual.strip(), outcome)

    def test_packaging_preserves_raw_ifs_and_other_gpt_partitions(self):
        expected_status = {"": 0, "link": 7, "fat": 8, "size": 1, "publish": 1, "debug": 1}
        for failure, status in expected_status.items():
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                vm = root / "vm"
                output = vm / "output"
                (output / "build").mkdir(parents=True)
                recipe = "EFI/BOOT/BOOTAA64.EFI=output/ifs.bin\n"
                (output / "build/boot_part.build").write_text(recipe)
                raw = b"raw IFS fixture\n"
                (output / "ifs.bin").write_bytes(raw)
                (output / "disk-qemu").write_bytes(disk_image())
                vm_alias = root / "vm-alias"
                vm_alias.symlink_to(vm, target_is_directory=True)
                repo_alias = root / "checkout-alias"
                repo_alias.symlink_to(REPO, target_is_directory=True)
                fixture = root / "release.efi"
                fixture.write_bytes(release_image())
                commands = root / "bin"
                commands.mkdir()
                log = root / "calls"
                for name in ("qcc", "ntoaarch64-ld", "ntoaarch64-objcopy", "mkfatfsimg"):
                    stub = commands / name
                    stub.write_text(STUB)
                    stub.chmod(0o755)
                env = dict(
                    os.environ,
                    PATH=str(commands) + os.pathsep + os.environ["PATH"],
                    QNX_HOST=str(root / "sdk/host"),
                    QNX_TARGET=str(root / "sdk/target"),
                    SIGNET_VM=str(vm_alias),
                    SIGNET_PORT="2233",
                    SIGNET_WORK=str(root / "work"),
                    SIGNET_TEST_LOG=str(log),
                    SIGNET_TEST_EFI=str(fixture),
                    LC_ALL="C.UTF-8",
                    TZ="Asia/Tokyo",
                )
                env.pop("SOURCE_DATE_EPOCH", None)
                if failure == "link":
                    env["SIGNET_TEST_FAIL_LINK"] = "1"
                elif failure == "fat":
                    env["SIGNET_TEST_FAIL_FAT"] = "1"
                elif failure == "size":
                    env["SIGNET_TEST_SHORT_FAT"] = "1"
                elif failure == "publish":
                    env["SIGNET_TEST_FAIL_PUBLISH"] = "1"
                elif failure == "debug":
                    (vm / "debug/arm-uefi.debug").mkdir(parents=True)
                command = ["bash", str(repo_alias / "image/build-arm-uefi.sh")]
                result = subprocess.run(
                    command, env=env, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                if failure == "publish":
                    self.assertIn("FileNotFoundError", result.stderr)
                self.assertEqual((output / "build/boot_part.build").read_text(), recipe)
                self.assertEqual((output / "ifs.raw").read_bytes(), raw)
                self.assertEqual(list((output / "build").iterdir()), [output / "build/boot_part.build"])
                disk = (output / "disk-qemu").read_bytes()
                if failure:
                    self.assertEqual(disk, disk_image())
                    self.assertEqual((output / "ifs.bin").read_bytes(), raw)
                else:
                    self.assertEqual((output / "ifs.bin").read_bytes(), fixture.read_bytes())
                    self.assertTrue((vm / "debug/arm-uefi.debug").is_file())
                    self.assertEqual(disk[:4096], disk_image()[:4096])
                    self.assertEqual(disk[4096:5120], fixture.read_bytes())
                    self.assertEqual(disk[5120:], disk_image()[5120:])
                    subprocess.run(command, env=env, check=True, capture_output=True)
                    self.assertEqual((output / "ifs.raw").read_bytes(), raw)
                    self.assertEqual((output / "disk-qemu").read_bytes(), disk)
                    fresh_raw = b"next clean image build\n"
                    (output / "ifs.bin").write_bytes(fresh_raw)
                    subprocess.run(command, env=env, check=True, capture_output=True)
                    self.assertEqual((output / "ifs.raw").read_bytes(), fresh_raw)
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                compile_call = next(call for call in calls if call[0] == "qcc")
                self.assertIn("-Vgcc_ntoaarch64le", compile_call)
                self.assertIn("-Werror", compile_call)
                self.assertTrue(any(arg.startswith("-ffile-prefix-map=") for arg in compile_call))
                self.assertTrue(any(arg.startswith("-fdebug-prefix-map=") for arg in compile_call))
                self.assertIn(str(REPO / "image/arm-uefi.c"), compile_call)
                assembly_call = next(call for call in calls if call[0] == "qcc"
                                     and any(arg.endswith("payload.S") for arg in call))
                self.assertIn("payload.S", assembly_call)
                for call in (compile_call, assembly_call):
                    for kind in ("file", "debug"):
                        self.assertIn(f"-f{kind}-prefix-map={vm}=.", call)
                self.assertTrue(any(arg.startswith("-Wa,--debug-prefix-map,")
                                    for arg in assembly_call))
                for call in calls:
                    if call[0] == "environment":
                        self.assertEqual(call[2:], ["C", "UTC", "946684800"])
                for kind in ("file", "debug"):
                    for side in ("host", "target"):
                        self.assertIn(f"-f{kind}-prefix-map={root}/sdk/{side}=/qnx/{side}", compile_call)


if __name__ == "__main__":
    unittest.main()

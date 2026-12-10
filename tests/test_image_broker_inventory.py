"""The broker's installed name, not the SDP source name, belongs in PCR 9."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BROKER = "9 /system/bin/tabrm"
PCR_TOKENS = (
    ("9", True), ("09", True), ("0" * 256 + "9", True),
    ("9.0", False), ("9e0", False), ("+9", False), ("-9", False),
    ("", False), ("7", False), ("11", False), ("16", False),
    ("4294967305", False), ("-4294967287", False),
    ("18446744073709551625", False), ("9" * 256, False),
    ("0x9", False), ("9x", False),
)


class BrokerInventoryTests(unittest.TestCase):
    def test_build_checks_the_manifest_it_installs_before_it_runs_image_tools(self):
        base = (ROOT / "image/etc/signet/measure.list").read_text()
        self.assertEqual(base.splitlines().count(BROKER), 1)
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            image = work / "repo/image"
            shutil.copytree(ROOT / "image", image)
            manifest = image / "etc/signet/measure.list"
            sdp = work / "sdp"
            sdp.mkdir()
            (sdp / "qnxsdp-env.sh").write_text('export QNX_TARGET="$QNX_SDP/target"\n')
            tools = sdp / "target/x86_64/usr/bin"
            tools.mkdir(parents=True)
            (tools / "tpm2_getrandom").touch()
            fake = work / "bin"
            fake.mkdir()
            called = work / "packaged"
            tool = fake / "mkqnximage"
            tool.write_text('#!/bin/sh\n: > "$TEST_PACKAGED"\n')
            tool.chmod(0o755)
            cases = [
                ("listed", BROKER, True),
                ("absent", "", False),
                ("source path", "9 /sbin/tabrm", False),
                ("wrong register", "10 /system/bin/tabrm", False),
                ("excluded", BROKER + "\n!\t/system/bin/tabrm", False),
                ("duplicated", BROKER + "\n" + BROKER, False),
                ("CRLF record", BROKER + "\r", True),
                ("CRLF exclusion", BROKER + "\n!\t/system/bin/tabrm\r", False),
                ("whitespace record", "\t9\v/system/bin/tabrm\f\r", True),
                ("whitespace exclusion", BROKER + "\n!\v/system/bin/tabrm\f\r", False),
            ]
            cases = [(name, BROKER, row, good) for name, row, good in cases]
            cases.extend(("PCR token " + token, BROKER, token + " /system/bin/tabrm", good)
                         for token, good in PCR_TOKENS)
            cases.extend(("configuration PCR " + token, "10 /system/etc/tabrm.cfg",
                          token + " /system/etc/tabrm.cfg", good)
                         for token, good in (("10", True), ("010", True), ("10.0", False),
                                             ("10e0", False), ("+10", False)))
            for path, pcr in (
                ("lib/libtss2-mu.so.1", 9),
                ("lib/libtss2-sys.so.1", 9),
                ("lib/libtss2-rc.so.1", 9),
                ("lib/libtss2-esys.so.1", 9),
                ("lib/libtss2-tctildr.so.1", 9),
                ("lib/libtss2_helper.so.1", 9),
                ("lib/libtcti_tabrm.so.1", 9),
                ("lib/libtss2-tcti-tabrm.so.0", 9),
                ("lib/dll/tabrm_rm_mod_intel.so", 9),
                ("lib/libtss2-tcti-device.so.0", 9),
                ("etc/tabrm.cfg", 10),
            ):
                record = f"{pcr} /system/{path}"
                self.assertIn(record + "\n", base)
                for name, row in (
                    ("absent", ""),
                    ("excluded", record + f"\n! /system/{path}\r"),
                    ("wrong register", f"{10 if pcr == 9 else 9} /system/{path}"),
                    ("duplicated", record + "\n" + record),
                ):
                    cases.append((path + " " + name, record, row, False))
            for index, (name, record, row, good) in enumerate(cases):
                with self.subTest(name=name):
                    manifest.write_bytes(base.replace(record + "\n", row + "\n").encode())
                    called.unlink(missing_ok=True)
                    vm = work / f"vm-{index}"
                    env = dict(os.environ, PATH=str(fake) + ":" + os.environ["PATH"],
                               QNX_SDP=str(sdp), SIGNET_VM=str(vm), SIGNET_ARCH="x86_64",
                               SIGNET_BOOT_MODE="uefi", SIGNET_SECPOL="secure", TEST_PACKAGED=str(called))
                    run = subprocess.run(["bash", image / "build-image.sh"], env=env,
                                         capture_output=True, text=True, timeout=30)
                    self.assertEqual(run.returncode == 0, good, run.stderr)
                    self.assertEqual(called.exists(), good)
                    if good:
                        self.assertIn("[perms=0755] bin/tabrm=sbin/tabrm",
                                      (vm / "local/snippets/system_files.custom").read_text().splitlines())
                    else:
                        self.assertIn(record.split()[1], run.stderr)

"""The broker's installed name, not the SDP source name, belongs in PCR 9."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BROKER = "9 /system/bin/tabrm"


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
            for name, row, good in (
                ("listed", BROKER, True),
                ("absent", "", False),
                ("source path", "9 /sbin/tabrm", False),
                ("wrong register", "10 /system/bin/tabrm", False),
                ("excluded", BROKER + "\n!\t/system/bin/tabrm", False),
                ("duplicated", BROKER + "\n" + BROKER, False),
            ):
                with self.subTest(name=name):
                    manifest.write_text(base.replace(BROKER + "\n", row + "\n"))
                    called.unlink(missing_ok=True)
                    vm = work / ("vm-" + name.replace(" ", "-"))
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
                        self.assertIn("tabrm", run.stderr)

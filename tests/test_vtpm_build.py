import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
STUB = r'''#!/usr/bin/python3
import json
import os
from pathlib import Path
import shutil
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["SIGNET_TEST_LOG"], "a") as log:
    log.write(json.dumps([name, *args]) + "\n")
repo = Path(os.environ["SIGNET_TEST_REPO"])
if name == "make" and "-C" not in args:
    options = dict(arg.split("=", 1) for arg in args if "=" in arg)
    output = repo / options["OUT"]
    output.mkdir(parents=True)
    for artifact in ("devc-tpm", "tpmprobe", "libtss2-tcti-device.so.0",
                     "signet-measure", "signet-tpm", "signet-controller"):
        (output / artifact).write_text(options.get("ARCH", "x86_64") + ":" + artifact)
elif name == "ntoaarch64-strip":
    shutil.copyfile(args[-1], args[args.index("-o") + 1])
elif name == "mkqnximage":
    output = Path("output/build")
    output.mkdir(parents=True)
    (output / "ifs.build").write_text("[+script] startup-script = {\n    original\n}\n")
elif name == "mkifs":
    Path(args[-1]).write_bytes(b"synthetic image fixture")
elif name == "dumpifs":
    output = Path(args[args.index("-d") + 1])
    for index, arg in enumerate(args):
        if arg == "-f":
            shutil.copyfile(repo / "build/vtpm-release" / args[index + 1],
                            output / args[index + 1])
elif name == "df":
    print("Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 9999999 0 9999999 0% .")
'''


class VtpmBuildTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.repo = self.root / "checkout"
        (self.repo / "image").mkdir(parents=True)
        for name in ("build-vtpm-images.sh", "vtpm-guest.sh"):
            shutil.copy2(REPO / "image" / name, self.repo / "image" / name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("make", "ntoaarch64-strip", "mkqnximage", "mkifs", "dumpifs", "df"):
            tool = self.bin / name
            tool.write_text(STUB)
            tool.chmod(0o755)
        sdp = self.root / "sdp"
        sdp.mkdir()
        (sdp / "qnxsdp-env.sh").write_text(
            'export QNX_HOST="$QNX_SDP/host" QNX_TARGET="$QNX_SDP/target"\n')
        self.work = self.root / "work"
        self.log = self.root / "calls.jsonl"
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        QNX_SDP=str(sdp), SIGNET_VM=str(self.root / "vm"),
                        SIGNET_PORT="2235", SIGNET_WORK=str(self.work),
                        SIGNET_TEST_REPO=str(self.repo), SIGNET_TEST_LOG=str(self.log))

    def build(self):
        result = subprocess.run(["bash", str(self.repo / "image/build-vtpm-images.sh")],
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_build_uses_explicit_arm_release_and_makefile_strip(self):
        calls = self.build()
        self.assertEqual(calls[0], ["make", "-B", "ARCH=aarch64le", "OUT=build/vtpm-release"])
        self.assertEqual(calls[1], ["make", "-C", "vdev/vdev-tpm-tis", "ARCH=aarch64le"])
        self.assertFalse(any(call[0].endswith("-strip") for call in calls))

    def test_guest_packages_arm_release_paths_and_predicts_packaged_bytes(self):
        self.build()
        text = (self.work / "inner.build").read_text()
        manifest = ((8, "devc-tpm"), (9, "libtss2-tcti-device.so.0"),
                    (9, "signet-measure"), (10, "vtpm-guest.sh"))
        values = {pcr: bytes(32) for pcr in (8, 9, 10)}
        for pcr, name in manifest:
            path = (self.repo / "image" / name if name.endswith(".sh") else
                    self.repo / "build/vtpm-release" / name)
            self.assertIn(f"[perms=0555] {name}={path}\n", text)
            if not name.endswith(".sh"):
                self.assertEqual(path.read_text(), "aarch64le:" + name)
            # Event log v2: the extended value binds the guest path to the file digest.
            digest = hashlib.sha256(path.read_bytes()).digest()
            extended = hashlib.sha256(b"signet-file-v1\x00" + f"/proc/boot/{name}".encode()
                                      + b"\x00" + digest).digest()
            values[pcr] = hashlib.sha256(values[pcr] + extended).digest()
        self.assertEqual((self.work / "expected.pcrs").read_bytes(), b"".join(values.values()))
        self.assertEqual((self.work / "vtpm-measure.list").read_text(),
                         "".join(f"{pcr} /proc/boot/{name}\n" for pcr, name in manifest))
        self.assertNotIn("vtpm-debug", text)

    def test_demo_replays_and_verifies_the_v2_log(self):
        demo = (REPO / "host/demo-vtpm.sh").read_text()
        for command in ("reference", "verify"):
            self.assertIn(f'signet-verify" {command} --log-format 2 ', demo)


if __name__ == "__main__":
    unittest.main()

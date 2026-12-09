import hashlib
import json
import os
from pathlib import Path
import re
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
    # A same-length message string the tampered image rewrites.
    with open(output / "signet-measure", "a") as measure:
        measure.write(os.environ.get("SIGNET_TEST_MEASURE_MESSAGE", "\nsignet-measure: excluded %s\n"))
        if os.environ.get("SIGNET_TEST_MEASURE_V2"):
            measure.write("\n# signet-eventlog-v2\n")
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
            source = repo / "build/vtpm-release" / args[index + 1]
            if args[-1].endswith("inner-tampered.ifs") and args[index + 1] == "signet-measure":
                source = Path(os.environ["SIGNET_WORK"]) / "tampered-signet-measure"
            shutil.copyfile(source, output / args[index + 1])
            (output / args[index + 1]).chmod(0o444)
    if output.name == "tampered":
        output.chmod(0o555)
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
                        SIGNET_TEST_REPO=str(self.repo), SIGNET_TEST_LOG=str(self.log),
                        SIGNET_TEST_MEASURE_V2="1")

    def predicted(self, version):
        manifest = ((8, "devc-tpm"), (9, "libtss2-tcti-device.so.0"),
                    (9, "signet-measure"), (10, "vtpm-guest.sh"))
        values = {pcr: bytes(32) for pcr in (8, 9, 10)}
        for pcr, name in manifest:
            path = (self.repo / "image" / name if name.endswith(".sh") else
                    self.repo / "build/vtpm-release" / name)
            value = hashlib.sha256(path.read_bytes()).digest()
            if version == 2:
                value = hashlib.sha256(
                    b"signet-file-v1\0" + f"/proc/boot/{name}".encode() + b"\0" + value).digest()
            values[pcr] = hashlib.sha256(values[pcr] + value).digest()
        return b"".join(values.values())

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

    def test_a_v1_measurer_fails_the_build(self):
        del self.env["SIGNET_TEST_MEASURE_V2"]
        result = subprocess.run(["bash", str(self.repo / "image/build-vtpm-images.sh")],
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not write event log v2", result.stdout + result.stderr)
    def test_scratch_tree_is_removed_without_prompting(self):
        # The dumpifs stub leaves read-only files and a read-only directory.
        self.build()
        self.assertEqual(list(self.work.glob("embedded.*")), [])
        script = (REPO / "image/build-vtpm-images.sh").read_text()
        self.assertNotIn('rm -r "$embedded"', script)

    def test_a_v2_measurer_predicts_the_path_bound_extend(self):
        self.build()
        self.assertEqual((self.work / "expected.log-format").read_text(), "2\n")
        self.assertEqual((self.work / "expected.pcrs").read_bytes(), self.predicted(2))
        self.assertNotEqual(self.predicted(2), self.predicted(1))

    def test_the_tamper_does_not_depend_on_one_message_string(self):
        self.env["SIGNET_TEST_MEASURE_MESSAGE"] = "\nsignet-measure: cannot open %s\n"
        self.build()
        release = (self.repo / "build/vtpm-release/signet-measure").read_bytes()
        tampered = (self.work / "tampered-signet-measure").read_bytes()
        self.assertEqual(len(tampered), len(release))
        self.assertEqual(tampered, release.replace(b"cannot", b"CANNOT"))

    def test_guest_packages_arm_release_paths_and_predicts_packaged_bytes(self):
        self.build()
        text = (self.work / "inner-genuine.build").read_text()
        manifest = ((8, "devc-tpm"), (9, "libtss2-tcti-device.so.0"),
                    (9, "signet-measure"), (10, "vtpm-guest.sh"))
        for pcr, name in manifest:
            path = (self.repo / "image" / name if name.endswith(".sh") else
                    self.repo / "build/vtpm-release" / name)
            self.assertIn(f"[perms=0555] {name}={path}\n", text)
            if not name.endswith(".sh"):
                self.assertTrue(path.read_text().startswith("aarch64le:" + name))
        self.assertEqual((self.work / "expected.pcrs").read_bytes(), self.predicted(2))
        self.assertEqual((self.work / "vtpm-measure.list").read_text(),
                         "".join(f"{pcr} /proc/boot/{name}\n" for pcr, name in manifest))
        self.assertNotIn("vtpm-debug", text)
        # The split guest is driven by a baked /proc/boot/vtpm-input data file, with
        # four phase images (provision/genuine/tampered/restored), three fresh nonces,
        # and the tampered image carrying a modified signet-measure.
        for phase in ("provision", "genuine", "tampered", "restored"):
            phase_build = self.work / f"inner-{phase}.build"
            self.assertTrue(phase_build.exists())
            self.assertNotIn("tpmprobe", phase_build.read_text())
        for phase in ("genuine", "tampered", "restored"):
            self.assertTrue(re.match(r"[0-9a-f]{64}\n", (self.work / f"nonce-{phase}.hex").read_text()))
        self.assertIn("vtpm-input", (self.work / "inner-genuine.build").read_text())
        self.assertIn("tampered-signet-measure", (self.work / "inner-tampered.build").read_text())
        release = (self.repo / "build/vtpm-release/signet-measure").read_bytes()
        tampered = (self.work / "tampered-signet-measure").read_bytes()
        self.assertEqual(len(tampered), len(release))
        self.assertEqual(tampered, release.replace(b"excluded", b"EXCLUDED"))
        self.assertNotEqual((self.work / "inner-tampered.build").read_text(),
                            (self.work / "inner-genuine.build").read_text())

    def test_demo_replays_and_verifies_the_v2_log(self):
        demo = (REPO / "host/demo-vtpm.sh").read_text()
        self.assertIn('signet-verify" reference --log-format 2 ', demo)
        # Both the quote check of a phase and the two-guest loop pin the verifier to 2.
        self.assertIn("quote_args=(--require-signet-pcrs --log-format 2 ", demo)
        self.assertIn('--log-format 2 --ak "$dir/ak.pem"', demo)
        self.assertNotIn("log_format()", demo)


if __name__ == "__main__":
    unittest.main()

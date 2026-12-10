"""Exercise the actual guest script with only an inert TPM command toolchain."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "image/vtpm-guest.sh"
NONCE = "ab" * 32
STUB = r"""
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as log:
    print(json.dumps([name, *args]), file=log)
if name == "signet-measure":
    if os.environ["FAIL_MEASURE"] == "1":
        sys.exit(7)
    Path(args[args.index("-l") + 1]).write_text("fixture")
outputs = {
    "tpm2_pcrread": ("pcrs.bin",),
    "tpm2_quote": ("quote.msg", "quote.sig"),
    "tpm2_createak": ("ak.name",),
    "tpm2_readpublic": ("ak.pem", "ak.qname"),
}
for output in outputs.get(name, ()):
    Path(output).write_text("fixture")
"""


class VtpmGuestInitTests(unittest.TestCase):
    def run_guest(self, action, *, fail=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("boot", "shmem", "bin"):
                (root / name).mkdir()
            (root / "boot/vtpm-input").write_text(action + "\n")
            script = SCRIPT.read_text().replace("/proc/boot", str(root / "boot"))
            script = script.replace("/dev/shmem", str(root / "shmem"))
            source = root / "guest.sh"
            source.write_text(script)
            for name in ("devc-tpm", "signet-measure", "tpm2_createek", "tpm2_evictcontrol",
                         "tpm2_flushcontext", "tpm2_createak", "tpm2_readpublic",
                         "tpm2_pcrread", "tpm2_quote", "sleep", "tpmprobe"):
                tool = root / "bin" / name
                tool.write_text(f"#!{sys.executable}\n" + STUB)
                tool.chmod(0o700)
            log = root / "calls"
            env = dict(os.environ, PATH=f"{root / 'bin'}:/usr/bin:/bin",
                       CALLS=str(log), FAIL_MEASURE=str(int(fail)))
            result = subprocess.run(["sh", source], capture_output=True, text=True,
                                    timeout=10, env=env)
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
            return result, calls

    def test_startup_measurement_precedes_provision_and_attestation(self):
        for action, operation, marker in (
            ("provision - 20", "tpm2_createek", "PROVISION"),
            (f"attest {NONCE} 20", "tpm2_pcrread", "QUOTE"),
        ):
            with self.subTest(operation=operation):
                result, calls = self.run_guest(action)
                self.assertEqual(result.returncode, 0, result.stderr)
                names = [call[0] for call in calls]
                self.assertEqual(names[:4], ["sleep", "devc-tpm", "signet-measure", operation])
                self.assertEqual(names.count("signet-measure"), 1)
                self.assertNotIn("tpmprobe", names)
                self.assertEqual(calls[2][1:5], ["-S", "-T", "device:/dev/tpm0", "-l"])
                if marker == "PROVISION":
                    self.assertEqual(calls[2][-1], "/dev/null")
                else:
                    self.assertTrue(calls[2][-1].endswith("/boot/vtpm-measure.list"))
                self.assertIn(f"SIGNET VTPM {marker} READY", result.stdout)

    def test_failed_measurer_blocks_tpm_actions_and_ready_marker(self):
        for action in ("provision", f"attest {NONCE}"):
            with self.subTest(action=action.split()[0]):
                result, calls = self.run_guest(action, fail=True)
                self.assertEqual(result.returncode, 7)
                self.assertEqual([call[0] for call in calls], ["devc-tpm", "signet-measure"])
                self.assertIn("SIGNET VTPM FAILED 7", result.stdout)
                self.assertNotIn(" READY", result.stdout)
                self.assertNotIn("SIGNET_ARTIFACT", result.stdout)

    def test_invalid_inputs_do_not_touch_tpm(self):
        for action in ("unknown", "attest ab", f"attest {NONCE.upper()}"):
            with self.subTest(action=action):
                result, calls = self.run_guest(action)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
                self.assertNotIn(" READY", result.stdout)

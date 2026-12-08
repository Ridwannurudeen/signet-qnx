"""The verify_phase step of host/demo-vtpm.sh, run on synthetic phase files.

The function is lifted out of the script and sourced, so these tests run the demo's own
host-side check: the verifier pinned to event log format 2, a rejection that must be the verifier's FAIL
verdict (not a usage error), and a tampered quote that must still be a genuine signed
quote of the replayed state.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_evidence_profiles as profiles  # noqa: E402

ROOT = profiles.ROOT
SCRIPT = (ROOT / "host/demo-vtpm.sh").read_text()
START = SCRIPT.index("# Every log this build produces is event log v2")
END = SCRIPT.index("verify_phase genuine pass")
FUNCTIONS = SCRIPT[START:END]


class VerifyPhaseTests(unittest.TestCase):
    LOG_VERSION = 2

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.work = Path(self.directory.name)
        self.key = profiles.rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self.key.public_key().public_bytes(
            profiles.serialization.Encoding.PEM,
            profiles.serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (self.work / "ak.pem").write_bytes(public)
        entries = profiles.versioned(
            [
                (8, hashlib.sha256(b"devc").digest(), "/proc/boot/devc-tpm"),
                (9, hashlib.sha256(b"tcti").digest(), "/proc/boot/libtss2-tcti-device.so.0"),
                (9, hashlib.sha256(b"measure").digest(), "/proc/boot/signet-measure"),
                (10, hashlib.sha256(b"script").digest(), "/proc/boot/vtpm-guest.sh"),
            ],
            self.LOG_VERSION,
        )
        tampered = profiles.versioned(list(entries), self.LOG_VERSION)
        tampered[2] = (9, hashlib.sha256(b"tampered").digest(), tampered[2][2])
        api = profiles.VERIFY_API
        values = api["replay"](entries)
        (self.work / "expected.pcrs").write_bytes(values[8] + values[9] + values[10])
        (self.work / "expected.log-format").write_text(f"{self.LOG_VERSION}\n")
        for index, (phase, phase_entries) in enumerate(
            (("genuine", entries), ("tampered", tampered)), 1
        ):
            directory = self.work / f"phase-{phase}"
            directory.mkdir()
            replayed = api["replay"](phase_entries)
            live = replayed[8] + replayed[9] + replayed[10]
            (directory / "eventlog").write_text(profiles.log(phase_entries), encoding="ascii")
            (directory / "pcrs.bin").write_bytes(live)
            profiles.sign_quote(
                directory, self.key, bytes([index]) * 32, (8, 9, 10), hashlib.sha256(live).digest()
            )
            (self.work / f"nonce-{phase}.hex").write_text(bytes([index]).hex() * 32 + "\n")

    def run_phase(self, phase, expect):
        script = (
            "set -euo pipefail\n" + FUNCTIONS +
            f'verify_phase {phase} {expect}\n'
        )
        env = dict(os.environ)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        env["REPO"] = str(ROOT)
        env["SIGNET_WORK"] = str(self.work)
        return subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=60, env=env
        )

    def test_genuine_passes_and_tampered_is_rejected_as_expected(self):
        result = self.run_phase("genuine", "pass")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("genuine: PASS", result.stdout)
        result = self.run_phase("tampered", "fail")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("tampered: FAIL", result.stdout)

    def test_a_tampered_phase_with_a_zero_signature_is_not_accepted(self):
        (self.work / "phase-tampered/quote.sig").write_bytes(bytes(6))
        result = self.run_phase("tampered", "fail")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_a_tampered_phase_with_a_copied_genuine_quote_is_not_accepted(self):
        for name in ("quote.msg", "quote.sig"):
            shutil.copy(self.work / "phase-genuine" / name, self.work / "phase-tampered" / name)
        result = self.run_phase("tampered", "fail")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_a_tampered_phase_with_the_wrong_nonce_is_not_accepted(self):
        (self.work / "nonce-tampered.hex").write_text("ab" * 32 + "\n")
        result = self.run_phase("tampered", "fail")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_a_tampered_phase_with_a_mismatched_log_is_not_accepted(self):
        path = self.work / "phase-tampered/eventlog"
        lines = path.read_text().splitlines()
        first = next(i for i, line in enumerate(lines) if not line.startswith("#"))
        pcr, _, name = lines[first].split(" ", 2)
        lines[first] = f"{pcr} {'0' * 64} {name}"
        path.write_text("\n".join(lines) + "\n")
        result = self.run_phase("tampered", "fail")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_the_build_must_have_recorded_format_2(self):
        (self.work / "expected.log-format").write_text("1\n")
        result = self.run_phase("genuine", "pass")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not record event log format 2", result.stderr)

    def test_a_missing_format_record_is_refused(self):
        (self.work / "expected.log-format").unlink()
        result = self.run_phase("genuine", "pass")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not record event log format 2", result.stderr)

    def test_a_log_rewritten_as_v1_is_refused(self):
        # The v1 log whose digests are the path-bound values replays to the same PCRs, but
        # the verifier is pinned to v2 and rejects it.
        for phase in ("genuine", "tampered"):
            profiles.to_v1_digests(self.work / f"phase-{phase}" / "eventlog")
        for phase, expect in (("genuine", "pass"), ("tampered", "fail")):
            result = self.run_phase(phase, expect)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("event log does not replay to the quoted PCRs", result.stderr)

    def test_a_genuine_phase_with_a_zero_signature_fails(self):
        (self.work / "phase-genuine/quote.sig").write_bytes(bytes(6))
        result = self.run_phase("genuine", "pass")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

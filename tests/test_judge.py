"""host/judge.sh checks exactly the five expected bundles and never reports success early.

The verifier here is a stub that records each call: these tests cover the judge command's own
logic (which bundles it checks, with which profile, and how failures add up), not the
verifier, which test_evidence_profiles.py covers.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
EXPECTED = {
    "baseline": "signet-baseline-pcr8-10-v1",
    "firmware-root": "signet-firmware-root-v1",
    "vtpm": "signet-vtpm-stage2-v1",
    "host-chain": "signet-vtpm-host-chain-v1",
    "two-guest": "signet-vtpm-two-guest-v1",
}
STUB = """\
import json, sys
from pathlib import Path
args = sys.argv[1:]
bundle = Path(args[1])
with open(Path(__file__).parents[1] / "calls.log", "a") as log:
    log.write(json.dumps(args) + "\\n")
if (bundle.parent / "reject").exists():
    print("verify-evidence: FAIL, stub rejection", file=sys.stderr)
    sys.exit(1)
if "--json" in args and not (bundle.parent / "no-report").exists():
    Path(args[args.index("--json") + 1]).write_text('{"schema": "signet-report-v1"}\\n')
print("PASS: stub")
"""


class JudgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "host").mkdir()
        shutil.copy(REPO / "host/judge.sh", self.root / "host/judge.sh")
        (self.root / "host/verify_evidence.py").write_text(STUB)
        for name, profile in EXPECTED.items():
            self.bundle(name, profile)
        self.report = self.root / "build/host-chain-report.json"

    def bundle(self, name, profile):
        directory = self.root / "evidence" / name
        (directory / "bundle").mkdir(parents=True)
        (directory / "pins.txt").write_text(
            f"--commit {'a' * 40} --profile {profile} --ak-sha256 {'b' * 64} \n"
            f"# git -c tar.umask=0002 archive --format=tar {'a' * 40} | sha256sum: {'c' * 64}\n"
        )

    def judge(self):
        return subprocess.run(
            ["bash", str(self.root / "host/judge.sh")],
            cwd=self.temp.name,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def calls(self):
        log = self.root / "calls.log"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def test_all_five_verify_under_their_profiles_and_write_the_report(self):
        result = self.judge()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertEqual([Path(call[1]).parent.name for call in calls], list(EXPECTED))
        for call, profile in zip(calls, EXPECTED.values()):
            self.assertEqual(call[0], "verify")
            self.assertEqual(call[call.index("--source") + 1], str(self.root))
            # The expected profile is the last --profile, so it is the one the verifier uses.
            last = len(call) - 1 - call[::-1].index("--profile")
            self.assertEqual(call[last + 1], profile)
        self.assertEqual(
            [Path(call[1]).parent.name for call in calls if "--json" in call],
            ["host-chain"],
        )
        self.assertEqual(
            json.loads(self.report.read_text())["schema"], "signet-report-v1"
        )
        self.assertIn("PASS: all five bundles verify", result.stdout)
        self.assertIn("host/inspect.html", result.stdout)
        self.assertIn("CHANGED PCR 8 /data/vdev-tpm-tis.so", result.stdout)
        self.assertIn("Gate: NA on both phases", result.stdout)
        self.assertIn("no restored phase", result.stdout)
        for name in EXPECTED:
            digest = subprocess.run(
                ["sha256sum", str(self.root / "evidence" / name / "pins.txt")],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.split()[0]
            self.assertIn(
                f"PASS {name}: {EXPECTED[name]}; pins.txt sha256 {digest}",
                result.stdout,
            )

    def test_missing_profile_fails_after_checking_the_others(self):
        shutil.rmtree(self.root / "evidence/two-guest")
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL two-guest: evidence/two-guest/bundle or", result.stdout)
        self.assertEqual(
            [Path(call[1]).parent.name for call in self.calls()],
            ["baseline", "firmware-root", "vtpm", "host-chain"],
        )
        self.assertNotIn("PASS: all five", result.stdout)
        self.assertNotIn("host/inspect.html", result.stdout)

    def test_missing_pins_fails(self):
        (self.root / "evidence/vtpm/pins.txt").unlink()
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL vtpm:", result.stdout)
        self.assertNotIn("vtpm", [Path(call[1]).parent.name for call in self.calls()])

    def test_no_bundles_at_all_fails(self):
        shutil.rmtree(self.root / "evidence")
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count("FAIL "), 5)
        self.assertEqual(self.calls(), [])

    def test_earlier_failure_is_not_hidden_by_later_passes(self):
        (self.root / "evidence/baseline/reject").touch()
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL baseline: host/verify_evidence.py rejected", result.stdout)
        self.assertEqual(
            [Path(call[1]).parent.name for call in self.calls()], list(EXPECTED)
        )
        self.assertIn("PASS two-guest:", result.stdout)
        self.assertIn("FAIL: 1 problem(s)", result.stdout)
        self.assertNotIn("PASS: all five", result.stdout)

    def test_bundle_carrying_another_profile_fails_without_verifying(self):
        shutil.rmtree(self.root / "evidence/vtpm")
        self.bundle("vtpm", EXPECTED["two-guest"])
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "FAIL vtpm: pins.txt must name exactly one profile", result.stdout
        )
        self.assertNotIn("vtpm", [Path(call[1]).parent.name for call in self.calls()])

    def test_pins_naming_two_profiles_fail(self):
        pins = self.root / "evidence/baseline/pins.txt"
        pins.write_text(
            pins.read_text().replace(
                " --ak-sha256", f" --profile {EXPECTED['vtpm']} --ak-sha256", 1
            )
        )
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "FAIL baseline: pins.txt must name exactly one profile", result.stdout
        )

    def test_unexpected_bundle_fails(self):
        self.bundle("extra", EXPECTED["vtpm"])
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "FAIL extra: evidence/extra/bundle is not one of the five", result.stdout
        )

    def test_unexpected_bundle_matching_a_name_as_a_pattern_fails(self):
        self.bundle("base.ine", EXPECTED["baseline"])
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "FAIL base.ine: evidence/base.ine/bundle is not one of the five",
            result.stdout,
        )

    def test_host_chain_passing_without_writing_the_report_fails(self):
        (self.root / "evidence/host-chain/no-report").touch()
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertIn("PASS host-chain:", result.stdout)
        self.assertIn("FAIL: the host-chain report was not written", result.stdout)
        self.assertNotIn("PASS: all five", result.stdout)

    def test_cdpath_does_not_change_the_repo_path(self):
        result = subprocess.run(
            ["bash", "host/judge.sh"],
            cwd=self.root,
            env={**os.environ, "CDPATH": str(self.root)},
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.report.exists())

    def test_failed_host_chain_leaves_no_stale_report(self):
        self.report.parent.mkdir()
        self.report.write_text('{"schema": "signet-report-v1", "stale": true}\n')
        (self.root / "evidence/host-chain/reject").touch()
        result = self.judge()
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.report.exists())

    def test_report_path_argument(self):
        target = self.root / "out/report.json"
        result = subprocess.run(
            ["bash", str(self.root / "host/judge.sh"), str(target)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.exists())
        self.assertFalse(self.report.exists())
        self.assertIn(f"Host-chain report: {target}", result.stdout)


if __name__ == "__main__":
    unittest.main()

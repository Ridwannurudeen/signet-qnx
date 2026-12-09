"""host/verify-host-chain.sh builds and verifies the host-chain bundle from a demo's files.

The files here are synthetic: signed with an in-memory key, never from a VM run. The
script must take its host reference from the build host's prediction (not replay the
run's own log), use a fresh nonce for each host quote, and carry the guest quote with
its signature and key.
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

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

ROOT = profiles.ROOT
EVIDENCE = profiles.EVIDENCE
SCRIPT = ROOT / "host/verify-host-chain.sh"


class HostChainScriptTests(unittest.TestCase):
    LOG_VERSION = 2

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="hcscript-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (cls.env, cls.flags, cls.commit, cls.api, cls.key, cls.public, _) = (
            profiles.repository_setup(cls.shared, cls.LOG_VERSION)
        )
        inventory = list(profiles.HOST_CHAIN_INVENTORY)
        entries = profiles.versioned(
            [
                (pcr, hashlib.sha256(("host " + path).encode()).digest(), path)
                for pcr, path in inventory
            ],
            cls.LOG_VERSION,
        )
        tampered = profiles.versioned(list(entries), cls.LOG_VERSION)
        index = next(i for i, e in enumerate(tampered) if e[2] == "/data/vdev-tpm-tis.so")
        tampered[index] = (8, hashlib.sha256(b"tampered").digest(), tampered[index][2])
        values = cls.api["replay"](entries)
        cls.reference = values[8] + values[9] + values[10]
        guest_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.guest_public = guest_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cls.guest_ak_name = "000b" + "11" * 32
        guest_quote, guest_sig = profiles.build_guest_quote(
            guest_key, bytes.fromhex(cls.guest_ak_name)
        )
        nonces = {"genuine": "01" * 32, "tampered": "02" * 32}
        work = cls.shared / "work"
        host = work / "host-chain"
        host.mkdir(parents=True)
        (work / "phase-genuine").mkdir()
        (work / "phase-genuine/quote.msg").write_bytes(guest_quote)
        (work / "phase-genuine/quote.sig").write_bytes(guest_sig)
        (work / "ak.pem").write_bytes(cls.guest_public)
        (work / "expected.pcrs").write_bytes(profiles.GUEST_REFERENCE)
        (host / "host-ak.pem").write_bytes(cls.public)
        lines = [f"SIGNET_GUEST_AK_NAME {cls.guest_ak_name}"]
        for phase, phase_entries, suffix in (
            ("genuine", entries, ""),
            ("tampered", tampered, ".tampered"),
        ):
            replayed = cls.api["replay"](phase_entries)
            live = replayed[8] + replayed[9] + replayed[10]
            bind = EVIDENCE["compute_bind_digest"](
                nonces[phase], "guest-a", cls.guest_ak_name, guest_quote
            )
            lines.append(f"SIGNET_HOST_BIND_{phase} {bind}")
            quote_dir = cls.shared / ("quote-" + phase)
            quote_dir.mkdir()
            profiles.sign_quote(
                quote_dir, cls.key, bytes.fromhex(bind), (8, 9, 10),
                hashlib.sha256(live).digest(),
            )
            (host / f"host-eventlog{suffix}").write_text(
                profiles.log(phase_entries), encoding="ascii"
            )
            (host / f"host-pcrs{suffix}.bin").write_bytes(live)
            shutil.copy(quote_dir / "quote.msg", host / f"host-quote{suffix}.msg")
            shutil.copy(quote_dir / "quote.sig", host / f"host-quote{suffix}.sig")
        (host / "host-chain.log").write_text("\n".join(lines) + "\n")
        (work / "host-reference.pcrs").write_bytes(cls.reference)
        (work / "host-reference.format").write_text(f"{cls.LOG_VERSION}\n")
        (work / "host-bind-nonce.hex").write_text(nonces["genuine"] + "\n")
        (work / "host-bind-nonce-tampered.hex").write_text(nonces["tampered"] + "\n")
        cls.base = work

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="case-", dir=self.shared)
        self.addCleanup(self.case.cleanup)
        self.work = Path(self.case.name) / "work"
        shutil.copytree(self.base, self.work)

    def run_script(self):
        env = dict(self.env)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        return subprocess.run(
            ["bash", str(SCRIPT), profiles.source_of(self.shared), self.commit, str(self.work)],
            capture_output=True, text=True, timeout=300, env=env,
        )

    def test_the_bundle_verifies(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("host-chain bundle verified", result.stdout)
        bundle = self.work / "host-chain/bundle"
        for name in ("bind-quote.msg", "bind-quote.sig", "bind-ak.pem", "bind-reference.pcrs"):
            self.assertTrue((bundle / name).is_file(), name)

    def test_the_pins_file_reruns_the_published_check(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = (self.work / "host-chain/pins.txt").read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertNotIn("--source", lines[0])
        self.assertTrue(lines[1].startswith("# git -c tar.umask=0002 archive --format=tar "))
        env = dict(self.env)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        rerun = subprocess.run(
            ["bash", "-c",
             'python3 -I "$0" verify "$1" --source "$2" $(head -n 1 "$3")',
             str(ROOT / "host/verify_evidence.py"), str(self.work / "host-chain/bundle"),
             profiles.source_of(self.shared), str(self.work / "host-chain/pins.txt")],
            capture_output=True, text=True, timeout=300, env=env,
        )
        self.assertEqual(rerun.returncode, 0, rerun.stdout + rerun.stderr)

    def test_the_reference_is_the_pinned_prediction_not_the_runs_replay(self):
        # A host compromised before measurement produces a self-consistent log; the
        # prediction made from the built files does not match it.
        (self.work / "host-reference.pcrs").write_bytes(b"\x01" * 96)
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("differs from the predicted reference", result.stderr)

    def test_the_predicted_log_format_must_be_2(self):
        (self.work / "host-reference.format").write_text("1\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("the build predicted v1, expected v2", result.stderr)

    def test_every_host_log_must_declare_format_2(self):
        # The tampered host log is checked as well as the genuine one.
        for name in ("host-eventlog", "host-eventlog.tampered"):
            with self.subTest(log=name):
                path = self.work / "host-chain" / name
                original = path.read_text()
                path.write_text(original.split("\n", 1)[1])
                result = self.run_script()
                path.write_text(original)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("is not event log format v2", result.stderr)

    def test_the_two_host_quotes_need_different_nonces(self):
        (self.work / "host-bind-nonce-tampered.hex").write_text("01" * 32 + "\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("different nonces", result.stderr)

    def test_a_missing_tampered_bind_is_refused(self):
        path = self.work / "host-chain/host-chain.log"
        path.write_text(
            "".join(l for l in path.read_text().splitlines(True) if "BIND_tampered" not in l)
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("missing bind digest", result.stderr)

    def test_a_guest_quote_that_the_host_did_not_bind_is_refused(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        message, signature = profiles.build_guest_quote(
            other, bytes.fromhex(self.guest_ak_name), nonce=bytes([5]) * 32
        )
        (self.work / "phase-genuine/quote.msg").write_bytes(message)
        (self.work / "phase-genuine/quote.sig").write_bytes(signature)
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("bundle verified", result.stdout)

    def test_a_guest_quote_of_another_state_than_the_guest_reference_is_refused(self):
        (self.work / "expected.pcrs").write_bytes(b"\x07" * 96)
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("not a quote of the genuine guest state", result.stderr)


if __name__ == "__main__":
    unittest.main()

import argparse
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

loader = importlib.machinery.SourceFileLoader(
    "signet_verify", str(Path(__file__).resolve().parents[1] / "host/signet-verify"))
spec = importlib.util.spec_from_loader(loader.name, loader)
verify = importlib.util.module_from_spec(spec)
loader.exec_module(verify)


class RequiredSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def run_quote(self, selections, challenge=b"fresh challenge", expected=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "eventlog"
            log.write_text("".join(f"{p} {hashlib.sha256(bytes([p])).hexdigest()} /file{p}\n"
                                   for p in (8, 9, 10)))
            values = verify.replay(verify.read_eventlog(log))
            digest = hashlib.sha256(b"".join(values[p] for _, pcrs in selections for p in pcrs)).digest()
            msg = struct.pack(">IH", 0xff544347, 0x8018) + b"\0\0"
            msg += struct.pack(">H", len(challenge)) + challenge + bytes(25)
            msg += struct.pack(">I", len(selections))
            for alg, pcrs in selections:
                bitmap = sum(1 << p for p in pcrs).to_bytes(3, "little")
                msg += struct.pack(">HB", alg, len(bitmap)) + bitmap
            msg += struct.pack(">H", len(digest)) + digest
            signed = self.key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
            (root / "quote").write_bytes(msg)
            (root / "sig").write_bytes(struct.pack(">HHH", 0x14, 0xb, len(signed)) + signed)
            (root / "ak.pem").write_bytes(self.key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            (root / "expected").write_bytes(expected or b"".join(values.values()))
            args = argparse.Namespace(
                nonce=b"fresh challenge".hex(), nonce_file=None, ak=root / "ak.pem",
                quote=root / "quote", sig=root / "sig", eventlog=log,
                expected=root / "expected", efi=None, require_signet_pcrs=True)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return verify.cmd_verify(args)

    def test_complete_selection_passes(self):
        self.assertEqual(self.run_quote([(0xb, [8, 9, 10])]), 0)

    def test_signed_subset_is_rejected(self):
        for pcrs in ([8], [8, 9], [9, 10]):
            with self.subTest(pcrs=pcrs):
                self.assertEqual(self.run_quote([(0xb, pcrs)]), 1)

    def test_signed_empty_selection_is_rejected(self):
        for selections in ([], [(0xb, [])]):
            with self.subTest(selections=selections):
                self.assertEqual(self.run_quote(selections), 1)

    def test_signed_duplicate_banks_are_rejected(self):
        self.assertEqual(self.run_quote([(0xb, [8, 9, 10]), (0xb, [8, 9, 10])]), 1)

    def test_wrong_bank_nonce_and_reference_are_rejected(self):
        self.assertEqual(self.run_quote([(4, [8, 9, 10])]), 1)
        self.assertEqual(self.run_quote([(0xb, [8, 9, 10])], challenge=b"old challenge"), 1)
        self.assertEqual(self.run_quote([(0xb, [8, 9, 10])], expected=bytes(96)), 1)

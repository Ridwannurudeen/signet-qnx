import argparse
import builtins
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


LOADER = importlib.machinery.SourceFileLoader(
    "signet_verify", str(Path(__file__).resolve().parents[1] / "host/signet-verify"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
verify = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(verify)


def release():
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x8664, 1)
    struct.pack_into("<H", data, 0x94, 240)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<I", data, opt + 60, 512)
    struct.pack_into("<H", data, opt + 68, 10)
    struct.pack_into("<I", data, opt + 108, 16)
    data[0x188:0x190] = b"image\0\0\0"
    struct.pack_into("<IIII", data, 0x190, 512, 512, 512, 512)
    data[512:] = bytes(range(256)) * 2
    return data


class FirmwareHashTests(unittest.TestCase):
    def test_authenticode_and_profile_independent_vector(self):
        for machine in (0x8664, 0xaa64):
            with self.subTest(machine=machine):
                data = release()
                struct.pack_into("<H", data, 0x84, machine)
                digest = hashlib.sha256(data[:0xd8] + data[0xdc:0x128] +
                                        data[0x130:]).digest()
                self.assertEqual(verify.pe_authenticode_sha256(data), digest)
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "release.efi"
                    path.write_bytes(data)
                    value = bytes(32)
                    for event in (hashlib.sha256(b"Calling EFI Application from Boot Option").digest(),
                                  hashlib.sha256(bytes(4)).digest(), digest):
                        value = hashlib.sha256(value + event).digest()
                    self.assertEqual(verify.predict_firmware_pcr4(path), value)

    def test_checksum_excluded_but_kernel_and_headers_covered(self):
        data = release()
        original = verify.pe_authenticode_sha256(data)
        data[0xd8:0xdc] = b"abcd"
        self.assertEqual(verify.pe_authenticode_sha256(data), original)
        for offset in (0x88, 0x100, 0x1ff, 0x200, 0x3ff):
            changed = bytearray(data)
            changed[offset] ^= 1
            self.assertNotEqual(verify.pe_authenticode_sha256(changed), original)

    def test_reject_unsupported_or_ambiguous_layout(self):
        mutations = [
            (0, b"XX"), (0x3c, struct.pack("<I", 0xffff)),
            (0x80, b"XX\0\0"), (0x84, b"\0\0"), (0x86, b"\0\0"),
            (0x94, struct.pack("<H", 100)), (0x98, b"\x0b\x01"),
            (0xd4, struct.pack("<I", 256)), (0xdc, b"\0\0"),
            (0x104, struct.pack("<I", 4)), (0x128, struct.pack("<II", 1024, 8)),
            (0x128, struct.pack("<II", 1, 0)),
            (0x198, struct.pack("<I", 1024)),
            (0x19c, struct.pack("<I", 256)),
            (0x19c, struct.pack("<I", 513)),
        ]
        for offset, replacement in mutations:
            with self.subTest(offset=offset, replacement=replacement):
                data = release()
                data[offset:offset + len(replacement)] = replacement
                with self.assertRaises(verify.Malformed):
                    verify.pe_authenticode_sha256(data)
        for data in (b"", release()[:100], release()[:-1], release() + b"x"):
            with self.subTest(length=len(data)), self.assertRaises(verify.Malformed):
                verify.pe_authenticode_sha256(data)

    def test_sections_are_hashed_in_raw_order_and_overlap_rejects(self):
        data = release()
        struct.pack_into("<H", data, 0x86, 2)
        struct.pack_into("<II", data, 0x198, 256, 768)
        struct.pack_into("<II", data, 0x1c0, 256, 512)
        expected = hashlib.sha256(data[:0xd8] + data[0xdc:0x128] + data[0x130:]).digest()
        self.assertEqual(verify.pe_authenticode_sha256(data), expected)
        struct.pack_into("<I", data, 0x1c4, 768)
        with self.assertRaises(verify.Malformed):
            verify.pe_authenticode_sha256(data)

    def test_unsupported_machine_is_rejected(self):
        for machine in (0, 0x14c, 0x1c2, 0xebc, 0xffff):
            with self.subTest(machine=machine):
                data = release()
                struct.pack_into("<H", data, 0x84, machine)
                with self.assertRaises(verify.Malformed):
                    verify.pe_authenticode_sha256(data)


class QuoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.efi = self.root / "release.efi"
        self.efi.write_bytes(release())
        self.log = self.root / "eventlog"
        self.log.write_text("".join(f"{p} {hashlib.sha256(bytes([p])).hexdigest()} /file{p}\n"
                                    for p in (8, 9, 10)))
        self.values = verify.replay(verify.read_eventlog(self.log))
        self.ak = self.root / "ak.pem"
        self.ak.write_bytes(self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def args(self, firmware=True, selection=None, nonce=b"challenge", digest=None):
        values = dict(self.values)
        if firmware:
            values[4] = verify.predict_firmware_pcr4(self.efi)
        expected = self.root / "expected"
        expected.write_bytes(b"".join(values[p] for p in sorted(values)))
        selections = selection if selection is not None else [(11, sorted(values))]
        if digest is None:
            digest = verify.pcr_digest(selections, values)
        msg = struct.pack(">IH", 0xff544347, 0x8018) + b"\0\0"
        msg += struct.pack(">H", len(nonce)) + nonce + bytes(25)
        msg += struct.pack(">I", len(selections))
        for alg, pcrs in selections:
            bitmap = sum(1 << p for p in pcrs).to_bytes(3, "little")
            msg += struct.pack(">HB", alg, 3) + bitmap
        msg += struct.pack(">H", len(digest)) + digest
        quote = self.root / "quote"
        quote.write_bytes(msg)
        signature = self.key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        sig = self.root / "sig"
        sig.write_bytes(struct.pack(">HHH", 0x14, 11, len(signature)) + signature)
        return argparse.Namespace(ak=self.ak, nonce=b"challenge".hex(), nonce_file=None,
                                  quote=quote, sig=sig, eventlog=self.log,
                                  expected=expected, efi=self.efi if firmware else None)

    def run_verify(self, args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return verify.cmd_verify(args)

    def test_legacy_quote(self):
        self.assertEqual(self.run_verify(self.args(False)), 0)

    def test_signature_import_contract_and_wrong_ak_cli(self):
        args = self.args(False)
        self.assertIsNone(verify.verify_signature(
            args.ak, args.sig.read_bytes(), args.quote.read_bytes(), args.quote, args.sig))
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        args.ak.write_bytes(other_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        with self.assertRaises(InvalidSignature):
            verify.verify_signature(args.ak, args.sig.read_bytes(), args.quote.read_bytes(),
                                    args.quote, args.sig)
        result = subprocess.run(
            [sys.executable, LOADER.path, "verify", "--ak", str(args.ak),
             "--nonce", args.nonce, "--quote", str(args.quote), "--sig", str(args.sig),
             "--eventlog", str(args.eventlog), "--expected", str(args.expected)],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "verdict: FAIL, signature does not verify\n")

    def test_pcr_selections_reference_and_quote_cli(self):
        for measured, firmware in (((8, 9, 10), False), ((8, 9, 10, 11), False),
                                   ((8, 9, 10), True), ((8, 9, 10, 11), True),
                                   ((8, 10, 15), False), (tuple(range(8, 16)), False),
                                   (tuple(range(8, 16)), True), ((15,), True)):
            with self.subTest(measured=measured, firmware=firmware):
                self.log.write_text("".join(
                    f"{p} {hashlib.sha256(bytes([p])).hexdigest()} /file{p}\n"
                    for p in measured))
                self.values = verify.replay(verify.read_eventlog(self.log))
                args = self.args(firmware)
                selection = ([4] if firmware else []) + list(measured)
                explicit = list(measured) != list(range(8, 8 + len(measured)))
                flags = ["--pcrs-selection", ",".join(map(str, selection))] if explicit else []
                if firmware:
                    flags += ["--efi", str(self.efi)]
                output = self.root / "reference"
                reference = subprocess.run(
                    [sys.executable, LOADER.path, "reference", "--eventlog", str(self.log),
                     "--pcrs", str(args.expected), "-o", str(output)] + flags,
                    capture_output=True, text=True)
                self.assertEqual(reference.returncode, 0, reference.stdout + reference.stderr)
                self.assertEqual(output.read_bytes(), args.expected.read_bytes())
                result = subprocess.run(
                    [sys.executable, LOADER.path, "verify", "--ak", str(args.ak),
                     "--nonce", args.nonce, "--quote", str(args.quote), "--sig", str(args.sig),
                     "--eventlog", str(self.log), "--expected", str(output)] + flags,
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_master_reference_is_contiguous_from_pcr8(self):
        path = self.root / "master-reference"
        path.write_bytes(b"".join(bytes([p]) * 32 for p in range(8, 12)))
        self.assertEqual(verify.load_expected(path),
                         {p: bytes([p]) * 32 for p in range(8, 12)})

    def test_firmware_quote(self):
        self.assertEqual(self.run_verify(self.args()), 0)

    def test_aarch64_firmware_quote_and_tampered_release(self):
        data = release()
        struct.pack_into("<H", data, 0x84, 0xaa64)
        self.efi.write_bytes(data)
        args = self.args()
        self.assertEqual(self.run_verify(args), 0)
        data[800] ^= 1
        self.efi.write_bytes(data)
        self.assertEqual(self.run_verify(args), 1)

    def test_firmware_reference_requires_release_file(self):
        for measured in ((8, 9, 10), (8, 9, 10, 11), tuple(range(8, 16))):
            with self.subTest(measured=measured):
                self.values = {p: bytes([p]) * 32 for p in measured}
                args = self.args()
                args.efi = None
                with self.assertRaisesRegex(verify.Malformed, "firmware reference requires --efi"):
                    self.run_verify(args)
                result = subprocess.run(
                    [sys.executable, LOADER.path, "verify", "--ak", str(args.ak),
                     "--nonce", args.nonce, "--quote", str(args.quote), "--sig", str(args.sig),
                     "--eventlog", str(args.eventlog), "--expected", str(args.expected)],
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("firmware reference requires --efi", result.stderr)

    def test_legacy_reference_cannot_enable_firmware(self):
        args = self.args(False)
        args.efi = self.efi
        self.assertEqual(self.run_verify(args), 1)

    def test_pinned_authenticode_digest_replaces_release_file(self):
        args = self.args()
        application = verify.pe_authenticode_sha256(self.efi.read_bytes()).hex()
        digest = subprocess.run([sys.executable, LOADER.path, "efi-digest", str(self.efi)],
                                capture_output=True, text=True)
        self.assertEqual((digest.returncode, digest.stdout), (0, application + "\n"))
        output = self.root / "reference"
        reference = subprocess.run(
            [sys.executable, LOADER.path, "reference", "--eventlog", str(self.log),
             "--pcrs", str(args.expected), "--efi-authenticode", application,
             "-o", str(output)], capture_output=True, text=True)
        self.assertEqual(reference.returncode, 0, reference.stderr)
        self.assertEqual(output.read_bytes(), args.expected.read_bytes())
        quote = [sys.executable, LOADER.path, "verify", "--ak", str(args.ak),
                 "--nonce", args.nonce, "--quote", str(args.quote), "--sig", str(args.sig),
                 "--eventlog", str(self.log), "--expected", str(args.expected)]
        result = subprocess.run(quote + ["--efi-authenticode", application],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        other = ("0" if application[0] != "0" else "1") + application[1:]
        result = subprocess.run(quote + ["--efi-authenticode", other],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.splitlines()[0], "verdict: FAIL, the firmware PCR 4 "
                         "prediction does not match the quoted PCR digest")
        for bad in (application.upper(), application[:-2], application + "00", "g" * 64):
            with self.subTest(bad=bad):
                result = subprocess.run(quote + ["--efi-authenticode", bad],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result.stderr)
        result = subprocess.run(quote + ["--efi", str(self.efi),
                                         "--efi-authenticode", application],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        args.efi = None
        args.efi_authenticode = bytes.fromhex(application)
        self.assertEqual(self.run_verify(args), 0)

    def test_signature_and_attestation_boundaries(self):
        args = self.args()
        msg = args.quote.read_bytes()
        for length in range(len(msg)):
            with self.subTest(length=length), self.assertRaises(verify.Malformed):
                verify.parse_attest(msg[:length])
        with self.assertRaises(verify.Malformed):
            verify.parse_attest(msg + b"x")
        for change in (b"x", args.sig.read_bytes() + b"x", bytes(262)):
            with self.subTest(signature=change[:6]):
                args.sig.write_bytes(change)
                with self.assertRaises(verify.Malformed):
                    self.run_verify(args)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_signature_fallback(self):
        args = self.args()
        original_import = builtins.__import__

        def without_cryptography(name, *positional, **keywords):
            if name.startswith("cryptography"):
                raise ImportError("exercise the openssl verification path")
            return original_import(name, *positional, **keywords)

        with mock.patch("builtins.__import__", side_effect=without_cryptography):
            self.assertIsNone(verify.verify_signature(
                args.ak, args.sig.read_bytes(), args.quote.read_bytes(), args.quote, args.sig))
            self.assertEqual(self.run_verify(args), 0)
            signature = bytearray(args.sig.read_bytes())
            signature[-1] ^= 1
            args.sig.write_bytes(signature)
            with self.assertRaisesRegex(verify.Malformed, "^signature does not verify: "):
                verify.verify_signature(args.ak, args.sig.read_bytes(), args.quote.read_bytes(),
                                        args.quote, args.sig)
            self.assertEqual(self.run_verify(args), 1)
            args.ak.write_bytes(b"invalid PEM")
            with self.assertRaisesRegex(verify.Malformed, "malformed.*key"):
                self.run_verify(args)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_fallback_rejects_a_non_rsa_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        args = self.args()
        original_import = builtins.__import__

        def without_cryptography(name, *positional, **keywords):
            if name.startswith("cryptography"):
                raise ImportError("exercise the openssl verification path")
            return original_import(name, *positional, **keywords)

        ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        args.ak.write_bytes(ec_pem)
        with mock.patch("builtins.__import__", side_effect=without_cryptography):
            with self.assertRaisesRegex(verify.Malformed, "is not an RSA key"):
                verify.verify_signature(args.ak, args.sig.read_bytes(), args.quote.read_bytes(),
                                        args.quote, args.sig)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_fallback_rejects_rsa_pss(self):
        args = self.args()
        msg = args.quote.read_bytes()
        original_import = builtins.__import__

        def without_cryptography(name, *positional, **keywords):
            if name.startswith("cryptography"):
                raise ImportError("exercise the openssl verification path")
            return original_import(name, *positional, **keywords)

        def pss_blob(signature):
            return struct.pack(">HHH", 0x14, 11, len(signature)) + signature

        # An RSA-PSS signature over the quote, made with the same plain RSA key.
        pss = self.key.sign(msg, padding.PSS(padding.MGF1(hashes.SHA256()),
                                             padding.PSS.DIGEST_LENGTH), hashes.SHA256())
        with mock.patch("builtins.__import__", side_effect=without_cryptography):
            with self.assertRaisesRegex(verify.Malformed, "^signature does not verify: "):
                verify.verify_signature(args.ak, pss_blob(pss), msg, args.quote, args.sig)
        # An RSA-PSS typed key (id-RSASSA-PSS SPKI) with a PSS signature.
        pss_key = self.root / "pss-key.pem"
        pss_pub = self.root / "pss-pub.pem"
        for command in (["genpkey", "-algorithm", "RSA-PSS", "-out", str(pss_key)],
                        ["pkey", "-in", str(pss_key), "-pubout", "-out", str(pss_pub)]):
            if subprocess.run(["openssl"] + command, capture_output=True).returncode != 0:
                self.skipTest("openssl cannot create an RSA-PSS key")
        message = self.root / "pss-msg"
        message.write_bytes(msg)
        signed = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(pss_key), "-sigopt",
             "rsa_padding_mode:pss", str(message)], capture_output=True)
        if signed.returncode != 0:
            self.skipTest("openssl cannot sign with an RSA-PSS key")
        with mock.patch("builtins.__import__", side_effect=without_cryptography):
            with self.assertRaises(verify.Malformed):
                verify.verify_signature(pss_pub, pss_blob(signed.stdout), msg, args.quote, args.sig)

    def test_bad_signature_rejects_and_bad_pem_is_malformed(self):
        args = self.args()
        original = args.sig.read_bytes()
        changed = bytearray(original)
        changed[-1] ^= 1
        args.sig.write_bytes(changed)
        self.assertEqual(self.run_verify(args), 1)
        argv = ["signet-verify", "verify", "--ak", str(args.ak), "--nonce", args.nonce,
                "--quote", str(args.quote), "--sig", str(args.sig),
                "--eventlog", str(args.eventlog), "--expected", str(args.expected),
                "--efi", str(args.efi)]
        with mock.patch("sys.argv", argv), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(verify.main(), 1)
        args.sig.write_bytes(original)
        args.ak.write_bytes(b"invalid PEM")
        with self.assertRaisesRegex(verify.Malformed, "malformed.*key"):
            self.run_verify(args)
        with mock.patch("sys.argv", argv), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(verify.main(), 2)

    def test_firmware_digest_mismatch_identifies_prediction(self):
        args = self.args(digest=bytes(32))
        error = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(error):
            self.assertEqual(verify.cmd_verify(args), 1)
        self.assertIn("PCR 4 prediction", error.getvalue())
        self.assertNotIn("event log", error.getvalue())

    def test_requires_pcrs_before_prediction(self):
        args = argparse.Namespace(eventlog=self.log, pcrs=None,
                                  output=self.root / "reference", efi=self.efi)
        with mock.patch.object(verify, "predict_firmware_pcr4") as predict:
            with self.assertRaises(verify.Malformed):
                verify.cmd_reference(args)
        predict.assert_not_called()

    def test_reference_sizes_reject(self):
        for size in (0, 95, 97, 127, 129, 288):
            path = self.root / "wrong"
            path.write_bytes(bytes(size))
            with self.subTest(size=size), self.assertRaises(verify.Malformed):
                verify.load_expected(path)

    def test_explicit_selection_rejects_ambiguous_or_out_of_range_values(self):
        args = self.args(False)
        for selection in ([8, 8, 10], [10, 9, 8], [4, 8, 9], [8, 9, 16], [8, 9]):
            with self.subTest(selection=selection), self.assertRaises(verify.Malformed):
                verify.load_expected(args.expected, selection)
        for value in ("", "8,8,10", "10,9,8", "8,9,16", "8,9,x"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                verify.parse_pcr_selection(value)

    def test_sparse_reference_requires_explicit_selection(self):
        self.log.write_text(f"15 {bytes(32).hex()} /file15\n")
        args = argparse.Namespace(eventlog=self.log, pcrs=None,
                                  output=self.root / "reference", efi=None)
        with self.assertRaisesRegex(verify.Malformed, "requires --pcrs-selection"):
            verify.cmd_reference(args)
        self.assertFalse(args.output.exists())

    def test_event_log_cannot_supply_firmware_pcr(self):
        args = self.args()
        self.log.write_text(self.log.read_text() + f"4 {bytes(32).hex()} /forged\n")
        with self.assertRaises(verify.Malformed):
            self.run_verify(args)

    def test_replayed_pcr_inventory_must_match_signed_reference_selection(self):
        for measured in ((8, 9, 10), (8, 10, 15)):
            for firmware in (False, True):
                for change in ("extra", "missing"):
                    with self.subTest(measured=measured, firmware=firmware, change=change):
                        lines = [f"{p} {hashlib.sha256(bytes([p])).hexdigest()} /file{p}\n"
                                 for p in measured]
                        self.log.write_text("".join(lines))
                        self.values = verify.replay(verify.read_eventlog(self.log))
                        args = self.args(firmware)
                        if measured != (8, 9, 10):
                            args.pcrs_selection = ([4] if firmware else []) + list(measured)
                        self.assertEqual(self.run_verify(args), 0)
                        if change == "extra":
                            lines.append(f"11 {bytes(32).hex()} /unsigned\n")
                        else:
                            lines.pop()
                        self.log.write_text("".join(lines))
                        error = io.StringIO()
                        output = io.StringIO()
                        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                            self.assertEqual(verify.cmd_verify(args), 1)
                        self.assertIn("event log and --efi must cover exactly the reference PCRs",
                                      error.getvalue())
                        self.assertNotIn("verdict: PASS", output.getvalue())

    def test_legacy_selection_must_cover_all_reference_values(self):
        for selection in ([], [(11, [8])], [(11, [8, 9])]):
            with self.subTest(selection=selection):
                self.assertNotEqual(self.run_verify(self.args(False, selection)), 0)

    def test_full_reference_cannot_omit_final_pcr(self):
        for measured in (tuple(range(8, 12)), tuple(range(8, 16))):
            for firmware in (False, True):
                with self.subTest(measured=measured, firmware=firmware):
                    self.values = {p: bytes([p]) * 32 for p in measured}
                    selection = ([4] if firmware else []) + list(measured[:-1])
                    args = self.args(firmware, [(11, selection)])
                    error = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(error):
                        self.assertEqual(verify.cmd_verify(args), 1)
                    self.assertIn("quote must select exactly SHA-256 PCRs", error.getvalue())

    def test_bad_nonce_is_malformed_at_cli(self):
        args = self.args()
        for nonce in ("xyz", ""):
            argv = ["signet-verify", "verify", "--ak", str(args.ak), "--nonce", nonce,
                    "--quote", str(args.quote), "--sig", str(args.sig),
                    "--eventlog", str(args.eventlog), "--expected", str(args.expected),
                    "--efi", str(args.efi)]
            with self.subTest(nonce=nonce), mock.patch("sys.argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(verify.main(), 2)

    def test_invalid_utf8_eventlog_is_malformed_at_cli(self):
        self.log.write_bytes(b"\xff")
        argv = ["signet-verify", "reference", "--eventlog", str(self.log),
                "-o", str(self.root / "reference")]
        with mock.patch("sys.argv", argv), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(verify.main(), 2)
        self.assertFalse((self.root / "reference").exists())

    def test_firmware_quote_cannot_drop_pcr4_or_add_bank(self):
        for selections in ([], [(11, [8, 9, 10])], [(11, [4])],
                           [(11, [4, 8, 9, 10]), (11, [])],
                           [(11, [4, 8, 9, 10]), (11, [4])]):
            with self.subTest(selections=selections):
                args = self.args(selection=selections)
                self.assertNotEqual(self.run_verify(args), 0)

    def test_tampered_release_and_log_reference_and_nonce_reject(self):
        for target in ("release", "log", "reference", "nonce", "digest"):
            with self.subTest(target=target):
                self.setUp()
                args = self.args(nonce=b"old" if target == "nonce" else b"challenge",
                                 digest=bytes(32) if target == "digest" else None)
                if target == "release":
                    data = release()
                    data[600] ^= 1
                    self.efi.write_bytes(data)
                if target == "log":
                    self.log.write_text(self.log.read_text().replace("/file", "/name") +
                                        f"8 {bytes(32).hex()} /extra\n")
                if target == "reference":
                    data = bytearray(args.expected.read_bytes())
                    data[0] ^= 1
                    args.expected.write_bytes(data)
                self.assertNotEqual(self.run_verify(args), 0)

    def test_reference_compares_independent_prediction_with_guest(self):
        values = {4: verify.predict_firmware_pcr4(self.efi), **self.values}
        guest = self.root / "guest"
        guest.write_bytes(b"".join(values[p] for p in sorted(values)))
        output = self.root / "reference"
        args = argparse.Namespace(eventlog=self.log, pcrs=guest, output=output, efi=self.efi)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.cmd_reference(args), 0)
        self.assertEqual(output.read_bytes(), guest.read_bytes())
        output.unlink()
        guest.write_bytes(bytes(32) + guest.read_bytes()[32:])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(verify.cmd_reference(args), 1)
        self.assertFalse(output.exists())

    def test_firmware_reference_requires_guest_values(self):
        args = argparse.Namespace(eventlog=self.log, pcrs=None,
                                  output=self.root / "reference", efi=self.efi)
        with self.assertRaises(verify.Malformed):
            verify.cmd_reference(args)

    def test_legacy_reference(self):
        guest = self.root / "guest"
        guest.write_bytes(b"".join(self.values[p] for p in sorted(self.values)))
        output = self.root / "reference"
        args = argparse.Namespace(eventlog=self.log, pcrs=guest, output=output, efi=None)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.cmd_reference(args), 0)
        self.assertEqual(output.read_bytes(), guest.read_bytes())


FILES = (("/bin/a", 8), ("/bin/b", 8), ("/etc/c", 9), ("/etc/d", 10))


def file_digest(path):
    return hashlib.sha256(path.encode()).digest()


def write_log(path, files, v2=True, digests=None):
    digests = digests or {}
    lines = ["# signet-eventlog-v2\n"] if v2 else []
    lines += [f"{pcr} {digests.get(name, file_digest(name)).hex()} {name}\n"
              for name, pcr in files]
    Path(path).write_text("".join(lines))


class EventLogVersionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def log(self, name, files=FILES, **kw):
        path = self.root / name
        write_log(path, files, **kw)
        return path

    def test_v1_log_replays_the_raw_digest(self):
        entries = verify.read_eventlog(self.log("v1", v2=False))
        self.assertEqual(entries.version, 1)
        expected = hashlib.sha256(
            hashlib.sha256(bytes(32) + file_digest("/bin/a")).digest() +
            file_digest("/bin/b")).digest()
        self.assertEqual(verify.replay(entries)[8], expected)

    def test_v2_log_replays_path_bound_digest(self):
        entries = verify.read_eventlog(self.log("v2"))
        self.assertEqual(entries.version, 2)

        def bound(name):
            return hashlib.sha256(b"signet-file-v1\x00" + name.encode("utf-8") + b"\x00" +
                                  file_digest(name)).digest()
        expected = hashlib.sha256(
            hashlib.sha256(bytes(32) + bound("/bin/a")).digest() + bound("/bin/b")).digest()
        self.assertEqual(verify.replay(entries)[8], expected)
        self.assertNotEqual(expected, verify.replay(verify.read_eventlog(self.log("v1", v2=False)))[8])

    def test_v2_binds_non_ascii_paths_as_utf8(self):
        entry = verify.event_digest(2, bytes(32), "/b\u00e9")
        self.assertEqual(entry, hashlib.sha256(
            b"signet-file-v1\x00/b\xc3\xa9\x00" + bytes(32)).digest())

    def test_header_after_a_measurement_is_malformed(self):
        path = self.root / "late"
        path.write_text(f"8 {file_digest('/a').hex()} /a\n# signet-eventlog-v2\n")
        with self.assertRaises(verify.Malformed):
            verify.read_eventlog(path)

    def test_other_comments_do_not_select_v2(self):
        path = self.root / "comment"
        path.write_text(f"# signet-eventlog-v3\n8 {file_digest('/a').hex()} /a\n")
        self.assertEqual(verify.read_eventlog(path).version, 1)

    def test_reference_save_eventlog_copies_the_log(self):
        log = self.log("log")
        values = verify.replay(verify.read_eventlog(log))
        guest = self.root / "guest"
        guest.write_bytes(b"".join(values[p] for p in sorted(values)))
        saved = self.root / "saved"
        args = argparse.Namespace(eventlog=log, pcrs=guest, output=self.root / "ref",
                                  efi=None, save_eventlog=saved, log_format=2)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.cmd_reference(args), 0)
        self.assertEqual(saved.read_bytes(), log.read_bytes())


class FileDiffTests:
    """Diff tests, run once for v1 logs and once for v2 logs (see the subclasses)."""
    V2 = True

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    args = QuoteTests.args
    run_verify = QuoteTests.run_verify

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.efi = self.root / "release.efi"
        self.efi.write_bytes(release())
        self.reference_log = self.root / "reference-eventlog"
        write_log(self.reference_log, FILES, v2=self.V2)
        self.log = self.root / "eventlog"
        self.values = verify.replay(verify.read_eventlog(self.reference_log))
        self.ak = self.root / "ak.pem"
        self.ak.write_bytes(self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def verdict(self, files, digests=None, v2=None, reference=True, signed_log=False,
                log_format=None):
        """Verify a log against the reference. By default the quote covers the reference
        (the quoted digest and the log disagree); with signed_log the quote covers the log
        and only the release reference disagrees."""
        v2 = self.V2 if v2 is None else v2
        write_log(self.log, files, v2=v2, digests=digests)
        reference_values = self.values
        if signed_log:
            self.values = verify.replay(verify.read_eventlog(self.log))
        args = self.args(False)
        args.log_format = (2 if self.V2 else 1) if log_format is None else log_format
        if signed_log:
            args.expected.write_bytes(b"".join(reference_values[p] for p in sorted(reference_values)))
        if reference:
            args.reference_eventlog = self.reference_log
        error = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(error):
            code = verify.cmd_verify(args)
        return code, error.getvalue()
    def test_unchanged_log_passes_without_diagnostics(self):
        code, err = self.verdict(FILES)
        self.assertEqual((code, err), (0, ""))

    def test_changed_file(self):
        changed = file_digest("/bin/b")[::-1]
        code, err = self.verdict(FILES, {"/bin/b": changed})
        self.assertEqual(code, 1)
        self.assertIn("  CHANGED PCR 8 /bin/b (expected %s..., got %s...)" %
                      (file_digest("/bin/b").hex()[:16], changed.hex()[:16]), err)
        self.assertNotIn("PCR 9", err.split("differs")[-1])

    def test_missing_file(self):
        code, err = self.verdict(tuple(f for f in FILES if f[0] != "/etc/c"))
        self.assertEqual(code, 1)
        self.assertIn("\n  MISSING PCR 9 /etc/c\n", err)

    def test_unexpected_file(self):
        code, err = self.verdict(FILES + (("/etc/new", 10),))
        self.assertEqual(code, 1)
        self.assertIn("\n  UNEXPECTED PCR 10 /etc/new\n", err)

    def test_same_slot_rename_fails_and_is_named(self):
        renamed = (("/bin/a", 8), ("/bin/renamed", 8), ("/etc/c", 9), ("/etc/d", 10))
        code, err = self.verdict(renamed, {"/bin/renamed": file_digest("/bin/b")})
        if not self.V2:
            # v1 does not bind paths, so a rename inside one PCR replays to the same value.
            self.assertEqual((code, err), (0, ""))
            return
        self.assertEqual(code, 1)
        self.assertIn("MISSING PCR 8 /bin/b", err)
        self.assertIn("UNEXPECTED PCR 8 /bin/renamed", err)

    def test_v1_same_slot_rename_is_not_caught_but_v2_is(self):
        renamed = (("/bin/a", 8), ("/bin/renamed", 8), ("/etc/c", 9), ("/etc/d", 10))
        digests = {"/bin/renamed": file_digest("/bin/b")}
        write_log(self.root / "v1a", FILES, v2=False)
        write_log(self.root / "v1b", renamed, v2=False, digests=digests)
        self.assertEqual(verify.replay(verify.read_eventlog(self.root / "v1a")),
                         verify.replay(verify.read_eventlog(self.root / "v1b")))
        write_log(self.root / "v2a", FILES)
        write_log(self.root / "v2b", renamed, digests=digests)
        self.assertNotEqual(verify.replay(verify.read_eventlog(self.root / "v2a")),
                            verify.replay(verify.read_eventlog(self.root / "v2b")))

    def test_signed_log_that_differs_from_the_reference_is_diffed(self):
        code, err = self.verdict(FILES + (("/etc/new", 10),), signed_log=True)
        self.assertEqual(code, 1)
        self.assertIn("differs from the release reference", err)
        self.assertIn("\n  UNEXPECTED PCR 10 /etc/new\n", err)
        self.assertNotIn("unverified", err)

    def test_diff_is_labelled_unverified_when_the_log_does_not_match_the_quote(self):
        code, err = self.verdict(FILES + (("/etc/new", 10),))
        self.assertEqual(code, 1)
        self.assertIn("file diff (unverified: the log does not match the quote):\n", err)
        self.assertLess(err.index("unverified"), err.index("UNEXPECTED PCR 10 /etc/new"))

    def test_pinned_version_rejects_a_log_of_the_other_version(self):
        with self.assertRaises(verify.Malformed) as caught:
            self.verdict(FILES, v2=not self.V2)
        self.assertIn("pinned to v%d" % (2 if self.V2 else 1), str(caught.exception))

    def test_no_diagnostics_without_reference_eventlog(self):
        code, err = self.verdict(FILES + (("/etc/new", 10),), reference=False)
        self.assertEqual(code, 1)
        self.assertNotIn("UNEXPECTED", err)

    def test_diff_eventlogs_reports_each_kind_once(self):
        reference = verify.read_eventlog(self.reference_log)
        write_log(self.log, (("/bin/a", 8), ("/etc/c", 9), ("/etc/x", 9), ("/etc/d", 10)),
                  v2=self.V2, digests={"/etc/c": bytes(32)})
        lines = verify.diff_eventlogs(reference, verify.read_eventlog(self.log), [8, 9, 10])
        self.assertEqual(lines, [
            "  MISSING PCR 8 /bin/b",
            "  CHANGED PCR 9 /etc/c (expected %s..., got %s...)" %
            (file_digest("/etc/c").hex()[:16], bytes(8).hex()),
            "  UNEXPECTED PCR 9 /etc/x"])

class FileDiffV2Tests(FileDiffTests, unittest.TestCase):
    V2 = True


class FileDiffV1Tests(FileDiffTests, unittest.TestCase):
    V2 = False


class LogFormatPinTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_v2_log_downgraded_to_v1_is_rejected_when_v2_is_pinned(self):
        # The same files with the header removed replay to a different, path-blind value.
        write_log(self.root / "v2", FILES)
        write_log(self.root / "v1", FILES, v2=False)
        self.assertEqual(verify.read_eventlog(self.root / "v2", 2).version, 2)
        with self.assertRaises(verify.Malformed):
            verify.read_eventlog(self.root / "v1", 2)

    def test_v2_log_is_rejected_when_v1_is_pinned_or_by_default(self):
        write_log(self.root / "v2", FILES)
        with self.assertRaises(verify.Malformed):
            verify.read_eventlog(self.root / "v2", 1)
        self.assertEqual(verify.read_eventlog(self.root / "v2").version, 2)

    def test_reference_command_pins_the_version_too(self):
        write_log(self.root / "v2", FILES)
        args = argparse.Namespace(eventlog=self.root / "v2", pcrs=None, output=self.root / "ref",
                                  efi=None, save_eventlog=None)
        with self.assertRaises(verify.Malformed):
            verify.cmd_reference(args)


if __name__ == "__main__":
    unittest.main()

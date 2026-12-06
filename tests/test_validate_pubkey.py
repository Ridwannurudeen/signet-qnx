"""Tests for host/validate-pubkey.py: parses the SSH wire format, not text heuristics."""

import base64
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "host" / "validate-pubkey.py"


def _s(data: bytes) -> bytes:
    """An SSH string field: uint32-be length then the bytes."""
    return struct.pack(">I", len(data)) + data


def _ed25519(key: bytes = b"\x00" * 32) -> bytes:
    return _s(b"ssh-ed25519") + _s(key)


def _rsa() -> bytes:
    return _s(b"ssh-rsa") + _s((65537).to_bytes(3, "big")) + _s(b"\xff" * 256)


def _ecdsa(curve: str = "nistp256") -> bytes:
    typ = f"ecdsa-sha2-{curve}".encode()
    return _s(typ) + _s(curve.encode()) + _s(b"\x04" + b"\x00" * 64)


def _priv_body(cipher: str = "none") -> bytes:
    """An OpenSSH private-key body: the `openssh-key-v1\\0` magic string comes first."""
    return _s(b"openssh-key-v1\x00") + _s(cipher.encode()) + _s(b"none") + _s(b"")


def _line(typ: str, blob: bytes, comment: str = "", sep: str = " ",
          newline: str = "\n") -> str:
    b64 = base64.b64encode(blob).decode()
    tail = f"{sep}{comment}" if comment else ""
    return f"{typ}{sep}{b64}{tail}{newline}"


def _base64(blob: bytes) -> str:
    return base64.b64encode(blob).decode()


class ValidatePubkeyTests(unittest.TestCase):
    def check(self, content: bytes) -> int:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "key.pub"
            path.write_bytes(content)
            return subprocess.run(
                [sys.executable, str(BIN), str(path)], capture_output=True
            ).returncode

    def accept(self, content: bytes):
        self.assertEqual(self.check(content), 0, f"expected accept, got reject: {content!r}")

    def reject(self, content: bytes):
        self.assertNotEqual(self.check(content), 0, f"expected reject, got accept: {content!r}")

    # The valid shapes every capture uses.
    def test_ed25519_with_comment(self):
        self.accept(_line("ssh-ed25519", _ed25519(), "signet@example").encode())

    def test_ed25519_no_comment(self):
        self.accept(_line("ssh-ed25519", _ed25519()).encode())

    def test_rsa_key(self):
        self.accept(_line("ssh-rsa", _rsa(), "root@host").encode())

    def test_ecdsa_nistp256(self):
        self.accept(_line("ecdsa-sha2-nistp256", _ecdsa(), "u@host").encode())

    def test_crlf_ending(self):
        self.accept(_line("ssh-ed25519", _ed25519(), "c", newline="\r\n").encode())

    def test_no_final_newline(self):
        self.accept(_line("ssh-ed25519", _ed25519(), "c", newline="").encode())

    def test_utf8_comment(self):
        self.accept(
            f"ssh-ed25519 {_base64(_ed25519())} jos\u00e9@host\n".encode("utf-8")
        )

    def test_comment_holding_private_key_words(self):
        self.accept(_line("ssh-ed25519", _ed25519(), "not a PRIVATE KEY").encode())

    def test_tab_separator(self):
        self.accept(_line("ssh-ed25519", _ed25519(), "t", sep="\t").encode())

    def test_double_space_separator(self):
        self.accept(f"ssh-ed25519  {_base64(_ed25519())}\n".encode())

    def test_comment_with_quotes_and_hash(self):
        self.accept(_line("ssh-ed25519", _ed25519(), 'say "hi" # ok').encode())

    # Every accidental form the parser must refuse.
    def test_private_key_body_under_ed25519(self):
        self.reject(_line("ssh-ed25519", _priv_body(), "c").encode())

    def test_encrypted_private_key_body_under_ed25519(self):
        self.reject(_line("ssh-ed25519", _priv_body("aes256-ctr"), "c").encode())

    def test_type_mismatch_rsa_with_ed25519_blob(self):
        self.reject(_line("ssh-rsa", _ed25519(), "c").encode())

    def test_ed25519_trailing_bytes(self):
        self.reject(_line("ssh-ed25519", _ed25519() + b"\x00", "c").encode())

    def test_ed25519_wrong_key_length(self):
        self.reject(_line("ssh-ed25519", _ed25519(b"\x00" * 16), "c").encode())

    def test_bad_base64(self):
        self.reject(b"ssh-ed25519 !!!!not-base64!!!! c\n")

    def test_two_keys_in_one_file(self):
        first = _line("ssh-ed25519", _ed25519(), "a", newline="")
        second = _line("ssh-ed25519", _ed25519(b"\x01" * 32), "b", newline="")
        self.reject((first + "\n" + second).encode())

    def test_bom(self):
        self.reject(b"\xef\xbb\xbf" + _line("ssh-ed25519", _ed25519(), "c").encode())

    def test_empty_file(self):
        self.reject(b"")

    def test_authorized_keys_options_line(self):
        self.reject(
            f"no-port-forwarding ssh-ed25519 {_base64(_ed25519())} c\n".encode()
        )

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            rc = subprocess.run(
                [sys.executable, str(BIN), str(Path(td) / "absent.pub")],
                capture_output=True,
            ).returncode
        self.assertNotEqual(rc, 0)

    def test_full_private_key_text(self):
        body = base64.b64encode(_priv_body()).decode()
        content = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + body
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        self.reject(content.encode())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Validate that a file is exactly one OpenSSH public key of an accepted type.

Usage: validate-pubkey.py PATH

Exits 0 when PATH holds one public key; otherwise prints a message to stderr and
exits 1. Standard library only. The key body is parsed as the SSH wire format, so
a private-key body pasted under a public type is rejected, while the comment is
never inspected (UTF-8, and the words "PRIVATE KEY", are allowed there).
"""
import base64
import struct
import sys

# type -> (key kind, expected curve identifier)
ACCEPTED = {
    "ssh-ed25519": ("ed25519", None),
    "ssh-rsa": ("rsa", None),
    "ecdsa-sha2-nistp256": ("ecdsa", "nistp256"),
    "ecdsa-sha2-nistp384": ("ecdsa", "nistp384"),
    "ecdsa-sha2-nistp521": ("ecdsa", "nistp521"),
}


def _string(blob, offset):
    """Read a uint32-length-prefixed string; return (bytes, next offset)."""
    if offset + 4 > len(blob):
        raise ValueError("truncated length")
    (length,) = struct.unpack_from(">I", blob, offset)
    offset += 4
    end = offset + length
    if end > len(blob):
        raise ValueError("truncated value")
    return blob[offset:end], end


def validate(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit("the ident is not a UTF-8 line")
    lines = text.splitlines()
    if len(lines) != 1 or not lines[0].strip():
        sys.exit("the ident is not a single non-empty line")
    fields = lines[0].split()
    if len(fields) < 2:
        sys.exit("the ident is missing its key")
    typ, key_b64 = fields[0], fields[1]
    if typ not in ACCEPTED:
        sys.exit("unsupported public-key type")
    kind, curve = ACCEPTED[typ]
    try:
        blob = base64.b64decode(key_b64, validate=True)
    except ValueError:
        sys.exit("the ident key is not valid base64")
    try:
        inner, offset = _string(blob, 0)
    except ValueError:
        sys.exit("the ident key does not parse")
    if inner != typ.encode("ascii"):
        sys.exit("the ident key type does not match")
    try:
        if kind == "ed25519":
            key, offset = _string(blob, offset)
            if len(key) != 32:
                sys.exit("the ed25519 key is not 32 bytes")
        elif kind == "rsa":
            exponent, offset = _string(blob, offset)
            modulus, offset = _string(blob, offset)
            if not exponent or not modulus:
                sys.exit("the rsa key is empty")
        else:
            identifier, offset = _string(blob, offset)
            point, offset = _string(blob, offset)
            if identifier != curve.encode("ascii"):
                sys.exit("the ecdsa curve does not match")
            if not point:
                sys.exit("the ecdsa key point is empty")
    except ValueError:
        sys.exit("the ident key does not parse")
    if offset != len(blob):
        sys.exit("the ident key has trailing bytes")


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: validate-pubkey.py PATH\n")
        return 2
    try:
        validate(argv[1])
    except FileNotFoundError:
        sys.exit("the ident file is missing")
    except OSError as exc:
        sys.exit(f"cannot read the ident: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

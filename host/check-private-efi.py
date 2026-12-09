"""Reject a firmware publication containing its private image hash, without printing it."""
import os
from pathlib import Path
import re
import stat
import sys


def check(directory, digest_file):
    value = digest_file.read_bytes()
    if not re.fullmatch(rb"[0-9a-f]{64}\n", value):
        raise ValueError
    hex_digest = value[:-1]
    raw_digest = bytes.fromhex(hex_digest.decode("ascii"))

    def reject_if_present(data):
        if hex_digest in data.lower() or raw_digest in data:
            raise ValueError

    def fail(error):
        raise error

    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError
    for root, dirs, files in os.walk(directory, onerror=fail):
        for name in dirs + files:
            reject_if_present(os.fsencode(name))
            entry = Path(root) / name
            mode = entry.lstat().st_mode
            if name in dirs:
                if not stat.S_ISDIR(mode):
                    raise ValueError
                continue
            if not stat.S_ISREG(mode):
                raise ValueError
            # Keep enough overlap for either representation to span two reads.
            tail = b""
            with entry.open("rb") as stream:
                while chunk := stream.read(65536):
                    data = tail + chunk
                    reject_if_present(data)
                    tail = data[-63:]


def install(payload, target):
    """Linux capture host: never replace an existing file, directory or symlink."""
    import ctypes

    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(payload), -100, os.fsencode(target), 1) != 0:
        raise OSError(ctypes.get_errno(), "atomic no-replace rename failed")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--install":
        try:
            install(sys.argv[2], sys.argv[3])
        except (AttributeError, OSError):
            sys.exit("could not atomically install firmware publication; destination preserved")
    elif len(sys.argv) == 3:
        try:
            check(Path(sys.argv[1]), Path(sys.argv[2]))
        except (OSError, ValueError):
            sys.exit("firmware publication failed its private digest check")
    else:
        sys.exit("usage: check-private-efi.py DIRECTORY DIGEST-FILE | --install STAGE DESTINATION")

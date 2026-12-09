#!/usr/bin/env python3
"""Predict measured-boot references from built files, on the build host.

  format BINARY
      Print the event log format (1 or 2) a signet-measure build writes: 2 when the
      binary carries the path-bound format's header text, otherwise 1.

  predict --list MANIFEST --log-format N -o OUT [--file GUEST_PATH=LOCAL_FILE ...]
      Compute the SHA-256 PCR 8, 9 and 10 values (96 raw bytes) that measuring the
      manifest's files in order produces. Each manifest line is '<pcr> <path>'; the
      bytes come from the LOCAL_FILE mapped to that path with --file, so the
      prediction reads the files that are about to be copied to the target, not
      anything the target reports. N selects the extend: 1 extends the file digest,
      2 extends SHA256("signet-file-v1" 0x00 path 0x00 digest).

The reference built this way does not depend on the run being verified. A target
compromised before measurement produces a log and quote that differ from it.
"""
import argparse
import hashlib
import sys
from pathlib import Path

PCRS = (8, 9, 10)
V2_MARKERS = (b"# signet-eventlog-v2", b"signet-file-v1")


def log_format(binary):
    data = Path(binary).read_bytes()
    return 2 if any(marker in data for marker in V2_MARKERS) else 1


def extend_value(version, path, file_digest):
    if version == 1:
        return file_digest
    return hashlib.sha256(
        b"signet-file-v1\x00" + path.encode("utf-8") + b"\x00" + file_digest
    ).digest()


def predict(entries, version):
    """entries: [(pcr, path, file_bytes)] in measurement order -> 96 bytes (PCR 8, 9, 10)."""
    pcrs = {pcr: bytes(32) for pcr in PCRS}
    for pcr, path, data in entries:
        if pcr not in pcrs:
            raise ValueError(f"PCR {pcr} is outside {PCRS}")
        value = extend_value(version, path, hashlib.sha256(data).digest())
        pcrs[pcr] = hashlib.sha256(pcrs[pcr] + value).digest()
    return b"".join(pcrs[pcr] for pcr in PCRS)


def read_manifest(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[0].isdigit():
            raise ValueError(f"{path}: expected '<pcr> <path>', got {line!r}")
        rows.append((int(parts[0]), parts[1]))
    if not rows:
        raise ValueError(f"{path}: no measurements")
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    fmt = sub.add_parser("format")
    fmt.add_argument("binary")
    pre = sub.add_parser("predict")
    pre.add_argument("--list", required=True)
    pre.add_argument("--log-format", type=int, choices=(1, 2), required=True)
    pre.add_argument("--file", action="append", default=[], metavar="PATH=LOCAL")
    pre.add_argument("-o", "--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "format":
            print(log_format(args.binary))
            return 0
        mapping = {}
        for item in args.file:
            guest, sep, local = item.partition("=")
            if not sep or not guest or not local or guest in mapping:
                raise ValueError(f"bad or repeated --file {item!r}")
            mapping[guest] = local
        rows = read_manifest(args.list)
        missing = [path for _, path in rows if path not in mapping]
        extra = sorted(set(mapping) - {path for _, path in rows})
        if missing or extra:
            raise ValueError(f"--file does not match the manifest (missing {missing}, extra {extra})")
        entries = [(pcr, path, Path(mapping[path]).read_bytes()) for pcr, path in rows]
        Path(args.output).write_bytes(predict(entries, args.log_format))
        return 0
    except (OSError, ValueError) as e:
        print(f"vtpm-reference: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

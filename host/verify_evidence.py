#!/usr/bin/env python3
"""Capture, pack and verify offline Signet evidence (no guest, TPM, VM, SSH or port)."""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

PROFILE = "signet-baseline-pcr8-10-v1"
FIRMWARE_PROFILE = "signet-firmware-root-v1"
VTPM_PROFILE = "signet-vtpm-v1"
PROFILES = (PROFILE, FIRMWARE_PROFILE, VTPM_PROFILE)

PHASES = ("genuine", "tampered", "restored")
FIRMWARE_PHASES = ("genuine", "firmware-tampered", "firmware-restored")
VTPM_PHASES = ("genuine",)

INPUTS = {
    "ak.pem": "ak.pem",
    "release.pcrs": "reference-orig.pcrs",
    "eventlog": "quote-eventlog",
    "pcrs.bin": "pcrs.bin",
    "quote.msg": "quote.msg",
    "quote.sig": "quote.sig",
    "nonce.hex": "nonce.hex",
}
# The firmware-root demo exports the same local filenames as the baseline demo.
FIRMWARE_INPUTS = dict(INPUTS)
# The vTPM demo emits ``eventlog`` and a host-predicted ``expected.pcrs``.
VTPM_INPUTS = {
    "ak.pem": "ak.pem",
    "release.pcrs": "expected.pcrs",
    "eventlog": "eventlog",
    "pcrs.bin": "pcrs.bin",
    "quote.msg": "quote.msg",
    "quote.sig": "quote.sig",
    "nonce.hex": "nonce.hex",
}

ARTIFACTS = set(INPUTS) | {"gate.log", "checks.json"}
FIRMWARE_ARTIFACTS = set(FIRMWARE_INPUTS) | {"gate.log", "checks.json"}
VTPM_ARTIFACTS = set(VTPM_INPUTS) | {"checks.json"}

OPEN = "signet-gate: key unsealed; starting signet-controller"
CLOSED = (
    "signet-gate: key stays sealed: measurements do not match the sealed "
    "policy; not starting signet-controller"
)
ARMED = r"signet-controller: armed, key fingerprint ([0-9a-f]{16})"
LIMIT = 4 * 1024 * 1024

# The vTPM inner guest must measure exactly these four entries, in this order.
# This is a tool-defined constant, not read from the pinned commit; a test keeps it
# equal to the ``manifest`` in ``image/build-vtpm-images.sh``.
VTPM_INVENTORY = (
    (8, "/proc/boot/devc-tpm"),
    (9, "/proc/boot/libtss2-tcti-device.so.0"),
    (9, "/proc/boot/signet-measure"),
    (10, "/proc/boot/vtpm-guest.sh"),
)

FW_REFERENCE_PCR4 = "verdict: FAIL, replay disagrees with the TPM on PCR 4\n"
FW_VERIFY_FAIL = (
    "verdict: FAIL, the firmware PCR 4 prediction does not match the quoted "
    "PCR digest\n"
)

PROFILE_PHASES = {
    PROFILE: PHASES,
    FIRMWARE_PROFILE: FIRMWARE_PHASES,
    VTPM_PROFILE: VTPM_PHASES,
}
PROFILE_INPUTS = {
    PROFILE: INPUTS,
    FIRMWARE_PROFILE: FIRMWARE_INPUTS,
    VTPM_PROFILE: VTPM_INPUTS,
}
PROFILE_ARTIFACTS = {
    PROFILE: ARTIFACTS,
    FIRMWARE_PROFILE: FIRMWARE_ARTIFACTS,
    VTPM_PROFILE: VTPM_ARTIFACTS,
}
PROFILE_GATE = {PROFILE: True, FIRMWARE_PROFILE: True, VTPM_PROFILE: False}
PROFILE_MANIFEST_KEYS = {
    PROFILE: {
        "profile",
        "evidence_class",
        "source",
        "ak_sha256",
        "reference_sha256",
        "key_fingerprint",
        "files",
    },
    FIRMWARE_PROFILE: {
        "profile",
        "evidence_class",
        "source",
        "ak_sha256",
        "reference_sha256",
        "efi_authenticode_sha256",
        "key_fingerprint",
        "files",
    },
    VTPM_PROFILE: {
        "profile",
        "evidence_class",
        "source",
        "ak_sha256",
        "reference_sha256",
        "files",
    },
}

PUBLIC_PEM = (
    rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+"
    rb"-----END PUBLIC KEY-----\r?\n?"
)
ABSOLUTE_PATH = r"/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+"


class EvidenceError(ValueError):
    """The evidence does not satisfy the bundle contract."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


EVENTLOG_V2_HEADER = "# signet-eventlog-v2\n"


def eventlog_version(entries):
    # A verifier pinned from an older commit returns a plain list, which is format 1.
    version = getattr(entries, "version", 1)
    require(version in (1, 2), "unsupported event log version")
    return version


def canonical_eventlog(entries):
    """The exact bytes of a log with these entries: v2 logs start with the header line."""
    header = EVENTLOG_V2_HEADER if eventlog_version(entries) == 2 else ""
    return (
        header + "".join(f"{p} {value.hex()} {path}\n" for p, value, path in entries)
    ).encode("ascii")


def log_format_args(entries):
    """Pins the pinned verifier's replay format to the one the log declares."""
    version = eventlog_version(entries)
    return [] if version == 1 else ["--log-format", str(version)]


def regular(path, directory=False):
    info = path.lstat()
    require(
        not path.is_symlink() and not (getattr(info, "st_file_attributes", 0) & 0x400),
        "links/reparse points are forbidden",
    )
    require(
        stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),
        "expected a regular directory" if directory else "expected a regular file",
    )


def read(path, limit=LIMIT):
    regular(path)
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(len(data) <= limit, "artifact exceeds size limit")
    return data


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def read_json(path):
    try:
        value = json.loads(read(path).decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as e:
        raise EvidenceError("invalid, duplicate-key or excessively nested JSON") from e
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        require(depth <= 64, "JSON nesting exceeds 64 levels")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return value


def write_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def inventory(root, files, directories):
    regular(root, directory=True)
    expected = {"": directories | {name for name in files if "/" not in name}}
    for directory in directories:
        expected[directory] = {
            name.split("/", 1)[1] for name in files if name.startswith(directory + "/")
        }
    for directory in ("", *sorted(directories)):
        parent = root / directory
        regular(parent, directory=True)
        seen = set()
        with os.scandir(parent) as entries:
            for entry in entries:
                require(
                    entry.name in expected[directory],
                    "missing or unexpected bundle artifacts/directories",
                )
                regular(
                    parent / entry.name,
                    directory=directory == "" and entry.name in directories,
                )
                seen.add(entry.name)
        require(
            seen == expected[directory],
            "missing or unexpected bundle artifacts/directories",
        )


def git_environment():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="",
        LC_ALL="C",
    )
    return env


def qualify_git(scratch):
    env = git_environment()
    flags = ("--no-replace-objects", "--no-lazy-fetch")
    result = subprocess.run(
        ["git", *flags, "version"],
        cwd=scratch,
        env=env,
        capture_output=True,
        timeout=30,
    )
    if result.returncode == 0 and result.stdout.startswith(b"git version "):
        return flags
    if result.returncode != 129 or not result.stderr.startswith(
        b"unknown option: --no-lazy-fetch\n"
    ):
        raise OSError("cannot qualify offline Git object reads")
    flags = ("--no-replace-objects",)
    with tempfile.TemporaryDirectory(prefix="git-probe-", dir=scratch) as work:
        repository = Path(work) / "probe.git"
        result = subprocess.run(
            ["git", *flags, "init", "--bare", "--template=", str(repository)],
            cwd=work,
            env=env,
            capture_output=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise OSError("cannot initialize offline Git qualification fixture")
        command = [
            "git",
            *flags,
            "-C",
            str(repository),
            "-c",
            "core.repositoryformatversion=1",
            "-c",
            "extensions.partialClone=probe",
            "-c",
            "remote.probe.promisor=true",
            "-c",
            "remote.probe.url=" + str(Path(work) / "nonexistent-local-remote"),
            "cat-file",
            "-e",
            "1" * 40,
        ]
        result = subprocess.run(
            command,
            cwd=work,
            env=dict(env, GIT_TRACE2_EVENT="1"),
            capture_output=True,
            timeout=30,
        )
    warning = b"warning: lazy fetching disabled; some objects may not be available"
    lines = result.stderr.splitlines()
    try:
        events = [json.loads(line) for line in lines if line != warning]
    except (ValueError, UnicodeError, RecursionError) as e:
        raise OSError("inconclusive offline Git qualification trace") from e
    if not events or not all(isinstance(e, dict) for e in events):
        raise OSError("inconclusive offline Git qualification trace")
    starts = [e for e in events if e.get("event") == "start"]
    sid = starts[0].get("sid") if len(starts) == 1 else None
    exits = [e for e in events if e.get("event") == "exit"]
    if not (
        result.returncode > 0
        and result.stdout == b""
        and warning in lines
        and isinstance(sid, str)
        and sid
        and starts[0].get("argv") == command
        and all(e.get("sid") == sid for e in events)
        and any(
            e.get("event") == "cmd_name" and e.get("name") == "cat-file" for e in events
        )
        and len(exits) == 1
        and exits[0].get("code") == result.returncode
        and not any(e.get("event") == "child_start" for e in events)
    ):
        raise OSError("Git runtime did not prove offline object reads")
    return flags


def git(source, *args, flags=("--no-replace-objects", "--no-lazy-fetch")):
    result = subprocess.run(
        ["git", *flags, "-C", str(source), *args],
        env=git_environment(),
        capture_output=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise OSError("cannot read pinned source from the local Git repository")
    return result.stdout


def source_pcr9_paths(source, commit, flags):
    manifest = git(
        source, "show", commit + ":image/etc/signet/measure.list", flags=flags
    ).decode("utf-8")
    lines = [line.split() for line in manifest.splitlines()]
    excluded = {parts[1] for parts in lines if len(parts) == 2 and parts[0] == "!"}
    pcr9_paths = [
        parts[1]
        for parts in lines
        if len(parts) == 2 and parts[0] == "9" and parts[1] not in excluded
    ]
    require(
        pcr9_paths.count("/system/bin/signet-controller") == 1
        and len(pcr9_paths) == len(set(pcr9_paths)),
        "pinned source must define an unambiguous PCR9 controller inventory",
    )
    return pcr9_paths


def source_identity(args, destination, flags, profile):
    require(
        re.fullmatch(r"[0-9a-f]{40}", args.commit) is not None,
        "--commit must be an externally trusted full lowercase commit ID",
    )
    for pin in (args.ak_sha256, args.reference_sha256):
        require(
            re.fullmatch(r"[0-9a-f]{64}", pin) is not None,
            "external AK/reference pins must be lowercase SHA-256",
        )
    if profile == FIRMWARE_PROFILE:
        require(
            re.fullmatch(r"[0-9a-f]{64}", args.efi_authenticode_sha256) is not None,
            "external --efi-authenticode-sha256 pin must be lowercase SHA-256",
        )
    if PROFILE_GATE[profile]:
        require(
            re.fullmatch(r"[0-9a-f]{16}", args.key_fingerprint) is not None,
            "external --key-fingerprint pin must be 16 lowercase hex digits",
        )
    resolved = (
        git(
            args.source, "rev-parse", "--verify", args.commit + "^{commit}", flags=flags
        )
        .decode()
        .strip()
    )
    require(resolved == args.commit, "source commit identity differs")
    tree = (
        git(args.source, "rev-parse", args.commit + "^{tree}", flags=flags)
        .decode()
        .strip()
    )
    verifier = git(
        args.source, "show", args.commit + ":host/signet-verify", flags=flags
    )
    destination.write_bytes(verifier)
    identity = {
        "commit": resolved,
        "tree": tree,
        "verifier_sha256": sha256(verifier),
    }
    if profile in (PROFILE, FIRMWARE_PROFILE):
        identity["pcr9_paths"] = source_pcr9_paths(args.source, args.commit, flags)
    return identity


def gate_lines(serial):
    # Keep only recognized local observations; never package a full serial log.
    result = []
    for line in serial.decode("utf-8", errors="replace").replace("\r", "").splitlines():
        if "signet-gate:" in line or "signet-controller:" in line:
            require(
                line in (OPEN, CLOSED) or re.fullmatch(ARMED, line) is not None,
                "unrecognized gate/controller observation",
            )
            result.append(line)
    return ("\n".join(result) + "\n").encode("ascii")


def check_gate(data, phase, pin, closed_phase="tampered"):
    require(
        gate_lines(data) == data, "gate.log must contain only canonical observations"
    )
    lines = data.decode("ascii").splitlines()
    if phase == closed_phase:
        require(
            lines == [CLOSED],
            "tampered gate log must record refusal without controller start",
        )
        return None
    require(
        len(lines) == 2 and lines[0] == OPEN and re.fullmatch(ARMED, lines[1]),
        "genuine/restored gate log must record one start and one armed controller",
    )
    fingerprint = re.fullmatch(ARMED, lines[1]).group(1)
    require(fingerprint == pin, "controller fingerprint differs from the external pin")
    return fingerprint


def invoke(verifier, phase_dir, arguments, expected):
    result = subprocess.run(
        [sys.executable, "-I", str(verifier), *arguments],
        cwd=phase_dir,
        capture_output=True,
        timeout=30,
    )
    require(
        result.returncode == expected,
        f"{arguments[0]} expected exit {expected}, got {result.returncode}",
    )
    return {
        "argv": arguments,
        "returncode": result.returncode,
        "stdout": result.stdout.decode("utf-8").replace("\r\n", "\n"),
        "stderr": result.stderr.decode("utf-8").replace("\r\n", "\n"),
    }


def check_phase(root, phase, args, identity, verifier, api):
    require(sha256(read(root / "ak.pem")) == args.ak_sha256, "AK pin differs")
    require(
        sha256(read(root / "release.pcrs")) == args.reference_sha256,
        "release reference pin differs",
    )
    require(
        re.fullmatch(PUBLIC_PEM, read(root / "ak.pem")),
        "AK must contain only a public PEM key",
    )
    for name in ("pcrs.bin", "release.pcrs"):
        require(len(read(root / name)) == 96, "baseline requires exactly PCRs 8/9/10")
    require(
        re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", read(root / "nonce.hex")),
        "nonce must be 32 bytes encoded as lowercase hex",
    )
    try:
        entries = api["read_eventlog"](root / "eventlog")
        require(
            {p for p, _, _ in entries} == {8, 9, 10}, "event log PCR selection differs"
        )
        require(
            [path for p, _, path in entries if p == 9] == identity["pcr9_paths"],
            "PCR9 path inventory differs from pinned source measurement manifest",
        )
        require(
            all(re.fullmatch(ABSOLUTE_PATH, path) for _, _, path in entries),
            "event paths must be absolute file names",
        )
        canonical_log = canonical_eventlog(entries)
        require(
            read(root / "eventlog").replace(b"\r\n", b"\n") == canonical_log,
            "event log must contain only canonical measurement lines",
        )
        message = read(root / "quote.msg")
        quoted_nonce, selections, digest = api["parse_attest"](message)
        require(
            selections == [(0x000B, [8, 9, 10])] and len(digest) == 32,
            "quote must select exactly SHA-256 PCRs 8/9/10",
        )
        signer_size = struct.unpack(">H", message[6:8])[0]
        offset = 35 + signer_size + len(quoted_nonce)
        require(
            message[offset : offset + 4] == b"\x00\x00\x00\x01",
            "quote must contain one PCR selection",
        )
        offset += 4
        require(
            message[offset : offset + 6] == b"\x00\x0b\x03\x00\x07\x00",
            "quote must use an exact three-byte PCR 8/9/10 bitmap",
        )
        offset += 6
        require(
            message[offset : offset + 2] == b"\x00\x20"
            and offset + 2 + 32 == len(message),
            "quote has noncanonical framing or trailing bytes",
        )
    except (api["Malformed"], UnicodeError) as e:
        raise EvidenceError("malformed event log or quote") from e
    signature = read(root / "quote.sig")
    require(
        len(signature) >= 6
        and len(signature) == 6 + struct.unpack(">H", signature[4:6])[0],
        "signature has truncated or trailing bytes",
    )
    fingerprint = check_gate(read(root / "gate.log"), phase, args.key_fingerprint)
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        for name in INPUTS:
            (scratch / name).write_bytes(read(root / name))
        reference = invoke(
            verifier,
            scratch,
            [
                "reference",
                *log_format_args(entries),
                "--eventlog",
                "eventlog",
                "--pcrs",
                "pcrs.bin",
                "-o",
                "replayed.pcrs",
            ],
            0,
        )
        replayed = read(scratch / "replayed.pcrs")
        quote = [
            "verify",
            *log_format_args(entries),
            "--ak",
            "ak.pem",
            "--nonce-file",
            "nonce.hex",
            "--quote",
            "quote.msg",
            "--sig",
            "quote.sig",
            "--eventlog",
            "eventlog",
            "--expected",
        ]
        local = invoke(verifier, scratch, quote + ["replayed.pcrs"], 0)
        release = invoke(
            verifier, scratch, quote + ["release.pcrs"], 1 if phase == "tampered" else 0
        )
    if phase == "tampered":
        require(
            "verdict: FAIL, PCR 9 differs from the release reference\n"
            in release["stderr"],
            "tampered rejection must be a PCR 9 release mismatch",
        )
    else:
        require(replayed == read(root / "release.pcrs"), "release replay differs")
    record = {
        "profile": PROFILE,
        "source": identity,
        "phase": phase,
        "reference": reference,
        "verify_local": local,
        "verify_release": release,
    }
    return record, entries, fingerprint


def check_triplet(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    observations = {}
    nonces = set()
    for phase in PHASES:
        path = root / phase
        record, entries, fingerprint = check_phase(
            path, phase, args, identity, verifier, api
        )
        recorded = read_json(path / "checks.json")
        # JSON true must not compare equal to a recorded return code of 1.
        require(
            json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
            "recorded commands, return codes or output contradict independent rerun",
        )
        nonce = read(path / "nonce.hex").strip()
        require(nonce not in nonces, "phase nonces must be distinct")
        nonces.add(nonce)
        observations[phase] = (entries, fingerprint)
    genuine, good_fingerprint = observations["genuine"]
    tampered, _ = observations["tampered"]
    restored, restored_fingerprint = observations["restored"]
    require(
        genuine == restored and good_fingerprint == restored_fingerprint,
        "restored measurements/controller fingerprint differ from genuine",
    )
    require(len(genuine) == len(tampered), "tampered event inventory differs")
    changes = [(a, b) for a, b in zip(genuine, tampered) if a != b]
    require(
        len(changes) == 1
        and changes[0][0][0] == changes[0][1][0] == 9
        and changes[0][0][2] == changes[0][1][2] == "/system/bin/signet-controller"
        and changes[0][0][1] != changes[0][1][1],
        "baseline tamper must change only the PCR 9 controller measurement",
    )


def firmware_check_phase(root, phase, args, identity, verifier, api):
    require(sha256(read(root / "ak.pem")) == args.ak_sha256, "AK pin differs")
    require(
        sha256(read(root / "release.pcrs")) == args.reference_sha256,
        "release reference pin differs",
    )
    require(
        re.fullmatch(PUBLIC_PEM, read(root / "ak.pem")),
        "AK must contain only a public PEM key",
    )
    for name in ("pcrs.bin", "release.pcrs"):
        require(
            len(read(root / name)) == 128, "firmware requires exactly PCRs 4/8/9/10"
        )
    require(
        re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", read(root / "nonce.hex")),
        "nonce must be 32 bytes encoded as lowercase hex",
    )
    try:
        entries = api["read_eventlog"](root / "eventlog")
        require(
            {p for p, _, _ in entries} == {8, 9, 10},
            "firmware event log PCR selection differs",
        )
        require(
            [path for p, _, path in entries if p == 9] == identity["pcr9_paths"],
            "PCR9 path inventory differs from pinned source measurement manifest",
        )
        require(
            all(re.fullmatch(ABSOLUTE_PATH, path) for _, _, path in entries),
            "event paths must be absolute file names",
        )
        canonical_log = canonical_eventlog(entries)
        require(
            read(root / "eventlog").replace(b"\r\n", b"\n") == canonical_log,
            "event log must contain only canonical measurement lines",
        )
        message = read(root / "quote.msg")
        quoted_nonce, selections, digest = api["parse_attest"](message)
        require(
            selections == [(0x000B, [4, 8, 9, 10])] and len(digest) == 32,
            "firmware quote must select exactly SHA-256 PCRs 4/8/9/10",
        )
        signer_size = struct.unpack(">H", message[6:8])[0]
        offset = 35 + signer_size + len(quoted_nonce)
        require(
            message[offset : offset + 4] == b"\x00\x00\x00\x01",
            "quote must contain one PCR selection",
        )
        offset += 4
        require(
            message[offset : offset + 6] == b"\x00\x0b\x03\x10\x07\x00",
            "quote must use an exact three-byte PCR 4/8/9/10 bitmap",
        )
        offset += 6
        require(
            message[offset : offset + 2] == b"\x00\x20"
            and offset + 2 + 32 == len(message),
            "quote has noncanonical framing or trailing bytes",
        )
    except (api["Malformed"], UnicodeError) as e:
        raise EvidenceError("malformed event log or quote") from e
    signature = read(root / "quote.sig")
    require(
        len(signature) >= 6
        and len(signature) == 6 + struct.unpack(">H", signature[4:6])[0],
        "signature has truncated or trailing bytes",
    )
    # The quote's signed digest must equal the guest's own live PCR read, in the
    # same 4/8/9/10 order the TPM hashes. This is the firmware profile's local
    # consistency check and needs no tampered-image prediction.
    live = read(root / "pcrs.bin")
    _, _, signed_digest = api["parse_attest"](read(root / "quote.msg"))
    require(
        sha256(live) == signed_digest.hex(),
        "firmware quote digest differs from the live PCR read",
    )
    fingerprint = check_gate(
        read(root / "gate.log"), phase, args.key_fingerprint, "firmware-tampered"
    )
    # PCR 4 is predicted from the pinned Authenticode digest of the release EFI
    # application; the image itself is never read, copied or required.
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        for name in FIRMWARE_INPUTS:
            (scratch / name).write_bytes(read(root / name))
        reference = invoke(
            verifier,
            scratch,
            [
                "reference",
                *log_format_args(entries),
                "--eventlog",
                "eventlog",
                "--pcrs",
                "pcrs.bin",
                "--efi-authenticode",
                args.efi_authenticode_sha256,
                "-o",
                "replayed.pcrs",
            ],
            1 if phase == "firmware-tampered" else 0,
        )
        quote = [
            "verify",
            *log_format_args(entries),
            "--efi-authenticode",
            args.efi_authenticode_sha256,
            "--ak",
            "ak.pem",
            "--nonce-file",
            "nonce.hex",
            "--quote",
            "quote.msg",
            "--sig",
            "quote.sig",
            "--eventlog",
            "eventlog",
            "--expected",
        ]
        release = invoke(
            verifier,
            scratch,
            quote + ["release.pcrs"],
            1 if phase == "firmware-tampered" else 0,
        )
        replayed = (
            read(scratch / "replayed.pcrs") if phase != "firmware-tampered" else None
        )
    record = {
        "profile": FIRMWARE_PROFILE,
        "source": identity,
        "phase": phase,
        "reference": reference,
        "verify_release": release,
    }
    if phase == "firmware-tampered":
        require(
            FW_REFERENCE_PCR4 in reference["stderr"],
            "firmware tamper must replay-disagree on PCR 4 only",
        )
        require(
            FW_VERIFY_FAIL in release["stderr"],
            "firmware tamper must reject on the PCR 4 prediction",
        )
        require(
            read(root / "pcrs.bin")[32:] == read(root / "release.pcrs")[32:],
            "firmware tamper must not change PCRs 8/9/10",
        )
    else:
        require(
            read(root / "pcrs.bin") == read(root / "release.pcrs"),
            "genuine/restored firmware PCR read differs from the release reference",
        )
        require(replayed == read(root / "release.pcrs"), "firmware replay differs")
    return record, entries, fingerprint


def firmware_check_triplet(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    nonces = set()
    entries_by_phase = {}
    fingerprints = {}
    for phase in FIRMWARE_PHASES:
        path = root / phase
        record, entries, fingerprint = firmware_check_phase(
            path, phase, args, identity, verifier, api
        )
        recorded = read_json(path / "checks.json")
        require(
            json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
            "recorded commands, return codes or output contradict independent rerun",
        )
        nonce = read(path / "nonce.hex").strip()
        require(nonce not in nonces, "phase nonces must be distinct")
        nonces.add(nonce)
        entries_by_phase[phase] = entries
        fingerprints[phase] = fingerprint
    # Firmware measurement covers PCRs 8/9/10; only firmware's PCR 4 value moves.
    genuine = entries_by_phase["genuine"]
    tampered = entries_by_phase["firmware-tampered"]
    restored = entries_by_phase["firmware-restored"]
    require(
        genuine == tampered == restored,
        "firmware tamper must not change the measured PCR 8/9/10 inventory",
    )
    require(
        fingerprints["genuine"] == fingerprints["firmware-restored"],
        "restored controller fingerprint differs from genuine",
    )


def vtpm_check_phase(root, args, identity, verifier, api):
    require(sha256(read(root / "ak.pem")) == args.ak_sha256, "AK pin differs")
    require(
        sha256(read(root / "release.pcrs")) == args.reference_sha256,
        "host-predicted reference pin differs",
    )
    require(
        re.fullmatch(PUBLIC_PEM, read(root / "ak.pem")),
        "AK must contain only a public PEM key",
    )
    for name in ("pcrs.bin", "release.pcrs"):
        require(len(read(root / name)) == 96, "vTPM requires exactly PCRs 8/9/10")
    require(
        re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", read(root / "nonce.hex")),
        "nonce must be 32 bytes encoded as lowercase hex",
    )
    try:
        entries = api["read_eventlog"](root / "eventlog")
        require(
            [(p, path) for p, _, path in entries] == list(VTPM_INVENTORY),
            "vTPM event inventory differs from the tool-defined guest measurement",
        )
        require(
            all(re.fullmatch(ABSOLUTE_PATH, path) for _, _, path in entries),
            "event paths must be absolute file names",
        )
        canonical_log = canonical_eventlog(entries)
        require(
            read(root / "eventlog").replace(b"\r\n", b"\n") == canonical_log,
            "event log must contain only canonical measurement lines",
        )
        message = read(root / "quote.msg")
        quoted_nonce, selections, digest = api["parse_attest"](message)
        require(
            selections == [(0x000B, [8, 9, 10])] and len(digest) == 32,
            "vTPM quote must select exactly SHA-256 PCRs 8/9/10",
        )
        signer_size = struct.unpack(">H", message[6:8])[0]
        offset = 35 + signer_size + len(quoted_nonce)
        require(
            message[offset : offset + 4] == b"\x00\x00\x00\x01",
            "quote must contain one PCR selection",
        )
        offset += 4
        require(
            message[offset : offset + 6] == b"\x00\x0b\x03\x00\x07\x00",
            "quote must use an exact three-byte PCR 8/9/10 bitmap",
        )
        offset += 6
        require(
            message[offset : offset + 2] == b"\x00\x20"
            and offset + 2 + 32 == len(message),
            "quote has noncanonical framing or trailing bytes",
        )
    except (api["Malformed"], UnicodeError) as e:
        raise EvidenceError("malformed event log or quote") from e
    signature = read(root / "quote.sig")
    require(
        len(signature) >= 6
        and len(signature) == 6 + struct.unpack(">H", signature[4:6])[0],
        "signature has truncated or trailing bytes",
    )
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        for name in VTPM_INPUTS:
            (scratch / name).write_bytes(read(root / name))
        reference = invoke(
            verifier,
            scratch,
            [
                "reference",
                *log_format_args(entries),
                "--eventlog",
                "eventlog",
                "--pcrs",
                "pcrs.bin",
                "-o",
                "replayed.pcrs",
            ],
            0,
        )
        replayed = read(scratch / "replayed.pcrs")
        require(
            replayed == read(root / "release.pcrs"),
            "guest replay differs from the host-predicted reference",
        )
        release = invoke(
            verifier,
            scratch,
            [
                "verify",
                *log_format_args(entries),
                "--require-signet-pcrs",
                "--ak",
                "ak.pem",
                "--nonce-file",
                "nonce.hex",
                "--quote",
                "quote.msg",
                "--sig",
                "quote.sig",
                "--eventlog",
                "eventlog",
                "--expected",
                "release.pcrs",
            ],
            0,
        )
    return {
        "profile": VTPM_PROFILE,
        "source": identity,
        "phase": "genuine",
        "reference": reference,
        "verify_release": release,
    }, entries


def vtpm_check_bundle(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    path = root / "genuine"
    record, _ = vtpm_check_phase(path, args, identity, verifier, api)
    recorded = read_json(path / "checks.json")
    require(
        json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
        "recorded commands, return codes or output contradict independent rerun",
    )


def bundle_files(profile=PROFILE, phases=None, artifacts=None):
    phases = PHASES if phases is None else phases
    artifacts = ARTIFACTS if artifacts is None else artifacts
    return {f"{phase}/{name}" for phase in phases for name in artifacts}


def _profile_files(profile):
    return bundle_files(profile, PROFILE_PHASES[profile], PROFILE_ARTIFACTS[profile])


def _profile_directories(profile):
    return set(PROFILE_PHASES[profile])


def _recorded_observation_note(evidence_class, has_gate):
    if not has_gate:
        return "no gate observations are recorded"
    return (
        "synthetic gate observations are unauthenticated"
        if evidence_class == "synthetic"
        else "recorded-local gate observations are unauthenticated"
    )


def _manifest_record(args, profile, identity, files, staged):
    manifest = {
        "profile": profile,
        "evidence_class": args.evidence_class,
        "source": identity,
        "ak_sha256": args.ak_sha256,
        "reference_sha256": args.reference_sha256,
        "files": {
            name: {
                "sha256": sha256(read(staged / name)),
                "size": len(read(staged / name)),
            }
            for name in sorted(files)
        },
    }
    if profile == FIRMWARE_PROFILE:
        manifest["efi_authenticode_sha256"] = args.efi_authenticode_sha256
    if PROFILE_GATE[profile]:
        manifest["key_fingerprint"] = args.key_fingerprint
    return manifest


def verify_bundle(root, args, identity, verifier, profile):
    files = _profile_files(profile)
    inventory(root, files | {"manifest.json"}, _profile_directories(profile))
    manifest = read_json(root / "manifest.json")
    require(
        isinstance(manifest, dict) and set(manifest) == PROFILE_MANIFEST_KEYS[profile],
        "manifest schema differs",
    )
    require(manifest["profile"] == profile, "unsupported bundle profile")
    require(
        manifest["evidence_class"] in ("synthetic", "recorded-local"),
        "unknown evidence class",
    )
    require(
        manifest["source"] == identity,
        "manifest source identity differs from external pin",
    )
    require(
        manifest["ak_sha256"] == args.ak_sha256
        and manifest["reference_sha256"] == args.reference_sha256,
        "manifest external pins differ",
    )
    if profile == FIRMWARE_PROFILE:
        require(
            manifest["efi_authenticode_sha256"] == args.efi_authenticode_sha256,
            "manifest EFI pin differs from external pin",
        )
    if PROFILE_GATE[profile]:
        require(
            manifest["key_fingerprint"] == args.key_fingerprint,
            "manifest key fingerprint differs from external pin",
        )
    require(
        isinstance(manifest["files"], dict) and set(manifest["files"]) == files,
        "manifest inventory differs",
    )
    # Check and snapshot bytes before passing any evidence to the source verifier.
    with tempfile.TemporaryDirectory() as work:
        snapshot = Path(work)
        for phase in PROFILE_PHASES[profile]:
            (snapshot / phase).mkdir()
        for name in sorted(files):
            data = read(root / name)
            metadata = manifest["files"][name]
            require(
                isinstance(metadata, dict)
                and type(metadata.get("size")) is int
                and metadata == {"sha256": sha256(data), "size": len(data)},
                "artifact integrity differs: " + name,
            )
            (snapshot / name).write_bytes(data)
        if profile == PROFILE:
            check_triplet(snapshot, args, identity, verifier)
        elif profile == FIRMWARE_PROFILE:
            firmware_check_triplet(snapshot, args, identity, verifier)
        else:
            vtpm_check_bundle(snapshot, args, identity, verifier)
    return manifest["evidence_class"]


def publish(staged, output):
    regular(output.parent, directory=True)
    payload = Path(
        tempfile.mkdtemp(prefix="." + output.name + ".stage-", dir=output.parent)
    )
    try:
        shutil.copytree(staged, payload, dirs_exist_ok=True)
        try:
            if sys.platform == "win32":
                os.rename(payload, output)
            elif sys.platform == "linux":
                import ctypes

                try:
                    rename = ctypes.CDLL(None, use_errno=True).renameat2
                except AttributeError as e:
                    raise OSError(
                        errno.ENOTSUP,
                        "renameat2 is required for no-overwrite publication",
                    ) from e
                rename.argtypes = [
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_uint,
                ]
                rename.restype = ctypes.c_int
                # AT_FDCWD=-100; RENAME_NOREPLACE=1. Never fall back to rename().
                if (
                    rename(-100, os.fsencode(payload), -100, os.fsencode(output), 1)
                    != 0
                ):
                    code = ctypes.get_errno()
                    raise OSError(code, os.strerror(code), str(output))
            else:
                raise OSError(
                    errno.ENOTSUP,
                    "no-overwrite publication is unsupported on this platform",
                )
        except OSError as e:
            # Windows can report access denied for an occupied directory.
            if not (
                isinstance(e, FileExistsError)
                or (
                    sys.platform == "win32"
                    and isinstance(e, PermissionError)
                    and getattr(e, "winerror", None) == 5
                    and os.path.lexists(output)
                )
            ):
                raise
            raise EvidenceError(
                "output already exists; preserved concurrent destination"
            ) from e
    except BaseException:
        shutil.rmtree(payload)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser(
        "capture", help="snapshot one phase from local files only"
    )
    capture.add_argument(
        "--profile", choices=PROFILES, default=PROFILE, help="bundle profile"
    )
    capture.add_argument("--phase", required=True)
    capture.add_argument("--work", required=True, type=Path)
    capture.add_argument("--serial", type=Path)
    capture.add_argument("--output", required=True, type=Path)
    pack = commands.add_parser(
        "pack", help="validate captures and create a directory bundle"
    )
    pack.add_argument(
        "--profile", choices=PROFILES, default=PROFILE, help="bundle profile"
    )
    pack.add_argument("--captures", required=True, type=Path)
    pack.add_argument("--output", required=True, type=Path)
    pack.add_argument(
        "--evidence-class", required=True, choices=("synthetic", "recorded-local")
    )
    verify = commands.add_parser(
        "verify", help="independently verify a directory bundle"
    )
    verify.add_argument("bundle", type=Path)
    verify.add_argument(
        "--profile",
        choices=PROFILES,
        required=True,
        help="profile the caller expects; the bundle's manifest must match it",
    )
    for command in (capture, pack, verify):
        command.add_argument(
            "--source", required=True, type=Path, help="trusted local Git repository"
        )
        command.add_argument(
            "--commit", required=True, help="externally trusted full source commit"
        )
        command.add_argument(
            "--ak-sha256", required=True, help="externally enrolled public AK file hash"
        )
        command.add_argument(
            "--reference-sha256",
            required=True,
            help="externally accepted release PCR file hash",
        )
        command.add_argument(
            "--efi-authenticode-sha256",
            help="externally accepted Authenticode SHA-256 of the release EFI "
            "application (firmware profile)",
        )
        command.add_argument(
            "--key-fingerprint",
            help="externally recorded sealed-key fingerprint (gate profiles)",
        )
    args = parser.parse_args()

    profile = args.profile
    efi_required = profile == FIRMWARE_PROFILE
    if efi_required != (args.efi_authenticode_sha256 is not None):
        parser.error(
            "--efi-authenticode-sha256 is required for, and only valid for, "
            "the firmware profile"
        )
    if PROFILE_GATE[profile] != (args.key_fingerprint is not None):
        parser.error(
            "--key-fingerprint is required for, and only valid for, the gate profiles"
        )
    if args.command != "verify":
        if args.command == "capture" and args.phase not in PROFILE_PHASES[profile]:
            parser.error(
                f"--phase must be one of {PROFILE_PHASES[profile]} for {profile}"
            )
        has_gate = PROFILE_GATE[profile]
        if has_gate and args.command == "capture" and args.serial is None:
            parser.error("--serial is required for this profile")
        if not has_gate and args.command == "capture" and args.serial is not None:
            parser.error("--serial is not used for this profile")

    try:
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            verifier = scratch / "signet-verify"
            flags = qualify_git(scratch)
            if args.command == "verify":
                manifest = read_json(args.bundle / "manifest.json")
                require(
                    isinstance(manifest, dict)
                    and isinstance(manifest.get("profile"), str),
                    "manifest schema differs",
                )
                require(
                    manifest["profile"] == profile,
                    "bundle profile differs from --profile",
                )
                identity = source_identity(args, verifier, flags, profile)
                evidence_class = verify_bundle(
                    args.bundle, args, identity, verifier, profile
                )
                note = _recorded_observation_note(evidence_class, PROFILE_GATE[profile])
                label = {
                    PROFILE: "baseline",
                    FIRMWARE_PROFILE: "firmware-root",
                    VTPM_PROFILE: "vtpm",
                }[profile]
                print(
                    f"PASS: offline {label} checks; unsigned operator-declared "
                    f"class={evidence_class}; {note}"
                )
                return 0
            identity = source_identity(args, verifier, flags, profile)
            require(not os.path.lexists(args.output), "output must not already exist")
            staged = scratch / "staged"
            staged.mkdir()
            has_gate = PROFILE_GATE[profile]
            inputs = PROFILE_INPUTS[profile]
            if args.command == "capture":
                regular(args.work, directory=True)
                for target, original in inputs.items():
                    (staged / target).write_bytes(read(args.work / original))
                if has_gate:
                    (staged / "gate.log").write_bytes(
                        gate_lines(read(args.serial, 16 * LIMIT))
                    )
                api = runpy.run_path(str(verifier))
                if profile == PROFILE:
                    record, _, _ = check_phase(
                        staged, args.phase, args, identity, verifier, api
                    )
                elif profile == FIRMWARE_PROFILE:
                    record, _, _ = firmware_check_phase(
                        staged, args.phase, args, identity, verifier, api
                    )
                else:
                    record, _ = vtpm_check_phase(staged, args, identity, verifier, api)
                write_json(staged / "checks.json", record)
            else:
                files = _profile_files(profile)
                inventory(args.captures, files, _profile_directories(profile))
                for phase in PROFILE_PHASES[profile]:
                    (staged / phase).mkdir()
                for name in sorted(files):
                    (staged / name).write_bytes(read(args.captures / name))
                write_json(
                    staged / "manifest.json",
                    _manifest_record(args, profile, identity, files, staged),
                )
                verify_bundle(staged, args, identity, verifier, profile)
            publish(staged, args.output)
            print(f"PASS: {args.command} wrote {args.output}")
            return 0
    except EvidenceError as e:
        print(f"verify-evidence: FAIL, {e}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as e:
        print(f"verify-evidence: ERROR, {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

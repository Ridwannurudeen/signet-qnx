#!/usr/bin/env python3
"""Capture, pack and verify offline Signet evidence (no guest, TPM, VM, SSH or port)."""

import argparse
import ast
import errno
import hashlib
import inspect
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
VTPM_PROFILE = "signet-vtpm-stage2-v1"
HOST_CHAIN_PROFILE = "signet-vtpm-host-chain-v1"
TWO_GUEST_PROFILE = "signet-vtpm-two-guest-v1"
PROFILES = (PROFILE, FIRMWARE_PROFILE, VTPM_PROFILE, HOST_CHAIN_PROFILE, TWO_GUEST_PROFILE)

EVIDENCE_LEVEL = {
    PROFILE: "L1",
    FIRMWARE_PROFILE: "L1",
    VTPM_PROFILE: "L1",
    HOST_CHAIN_PROFILE: "L2",
    TWO_GUEST_PROFILE: "L3",
}

PHASES = ("genuine", "tampered", "restored")
FIRMWARE_PHASES = ("genuine", "firmware-tampered", "firmware-restored")
VTPM_PHASES = ("genuine", "tampered", "restored")
HOST_CHAIN_PHASES = ("genuine", "tampered")
TWO_GUEST_PHASES = ("guest-a", "guest-b")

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
# The host chain reuses the same filenames for the OUTER host's own quote,
# plus one top-level artifact: the guest's genuine quote message, which the host
# quote's qualifyingData binds to.
HOST_CHAIN_INPUTS = dict(VTPM_INPUTS)
HOST_CHAIN_BIND_ARTIFACT = "bind-quote.msg"
HOST_CHAIN_BIND_SIG = "bind-quote.sig"
HOST_CHAIN_BIND_AK = "bind-ak.pem"
HOST_CHAIN_BIND_REFERENCE = "bind-reference.pcrs"
TWO_GUEST_INPUTS = dict(VTPM_INPUTS)

ARTIFACTS = set(INPUTS) | {"gate.log", "checks.json"}
FIRMWARE_ARTIFACTS = set(FIRMWARE_INPUTS) | {"gate.log", "checks.json"}
VTPM_ARTIFACTS = set(VTPM_INPUTS) | {"checks.json"}
HOST_CHAIN_ARTIFACTS = set(HOST_CHAIN_INPUTS) | {"checks.json"}
TWO_GUEST_ARTIFACTS = set(TWO_GUEST_INPUTS) | {"checks.json"}

# Stage 2 state-integrity checks, in the order vtpm-trial.sh records them. The
# bundle carries a top-level state_checks.json (not per-phase) with one entry
# each: {"name": ..., "verdict": "PASS", "detail": ...}.
VTPM_STATE_CHECKS = (
    "persistent-ak-reload",
    "cross-guest-swap-refusal",
    "nv-rollback-refusal",
    "missing-state-refusal",
    "host-tpm-failure-refusal",
)
VTPM_STATE_CHECKS_ARTIFACT = "state_checks.json"

# The host quote's qualifyingData is SHA256 over this label, the bind nonce, the
# guest id, the guest AK name and the guest quote digest (vtpmd's --bind-quote).
# v2 length-prefixes the guest id and AK name so the fields cannot be shifted.
BIND_LABEL = b"signet-vtpm-bind-v2\0"


OPEN = "signet-gate: key unsealed; starting signet-controller"
CLOSED = (
    "signet-gate: key stays sealed: measurements do not match the sealed "
    "policy; not starting signet-controller"
)
ARMED = r"signet-controller: armed, key fingerprint ([0-9a-f]{16})"
# Largest single artifact the verifier will read. The ARM firmware-root release.efi
# wraps the whole IFS (about 14 MiB), so this must exceed it.
LIMIT = 16 * 1024 * 1024

# The guest inventory is read from the pinned commit's image/build-vtpm-images.sh when a
# bundle is verified (source_vtpm_inventory); nothing is read from the working copy here.

FW_REFERENCE_PCR4 = "verdict: FAIL, replay disagrees with the TPM on PCR 4\n"
FW_VERIFY_FAIL = (
    "verdict: FAIL, the firmware PCR 4 prediction does not match the quoted "
    "PCR digest\n"
)

PROFILE_PHASES = {
    PROFILE: PHASES,
    FIRMWARE_PROFILE: FIRMWARE_PHASES,
    VTPM_PROFILE: VTPM_PHASES,
    HOST_CHAIN_PROFILE: HOST_CHAIN_PHASES,
    TWO_GUEST_PROFILE: TWO_GUEST_PHASES,
}
PROFILE_INPUTS = {
    PROFILE: INPUTS,
    FIRMWARE_PROFILE: FIRMWARE_INPUTS,
    VTPM_PROFILE: VTPM_INPUTS,
    HOST_CHAIN_PROFILE: HOST_CHAIN_INPUTS,
    TWO_GUEST_PROFILE: TWO_GUEST_INPUTS,
}
PROFILE_ARTIFACTS = {
    PROFILE: ARTIFACTS,
    FIRMWARE_PROFILE: FIRMWARE_ARTIFACTS,
    VTPM_PROFILE: VTPM_ARTIFACTS,
    HOST_CHAIN_PROFILE: HOST_CHAIN_ARTIFACTS,
    TWO_GUEST_PROFILE: TWO_GUEST_ARTIFACTS,
}
PROFILE_GATE = {
    PROFILE: True,
    FIRMWARE_PROFILE: True,
    VTPM_PROFILE: False,
    HOST_CHAIN_PROFILE: False,
    TWO_GUEST_PROFILE: False,
}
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
    HOST_CHAIN_PROFILE: {
        "profile",
        "evidence_class",
        "source",
        "ak_sha256",
        "reference_sha256",
        "bind_nonce",
        "tampered_bind_nonce",
        "guest_id",
        "guest_ak_name",
        "guest_ak_sha256",
        "guest_reference_sha256",
        "files",
    },
    TWO_GUEST_PROFILE: {
        "profile",
        "evidence_class",
        "source",
        "ak_sha256",
        "reference_sha256",
        "guest_b_ak_sha256",
        "guest_b_reference_sha256",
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


def compute_bind_digest(nonce_hex, guest_id, ak_name_hex, quote_msg):
    """Recompute vtpmd's --bind-quote digest (v2 framing).

    SHA256(label || nonce(32) || u16(len guest_id) || guest_id ||
           u16(len ak_name) || ak_name || sha256(quote.msg)).
    The length prefixes make the two variable-length fields unambiguous.
    """
    nonce = bytes.fromhex(nonce_hex.strip())
    require(len(nonce) == 32, "--bind-nonce must be 32 bytes")
    ak_name = bytes.fromhex(ak_name_hex.strip())
    require(
        len(ak_name) == 34 and ak_name[:2] == b"\x00\x0b",
        "--guest-ak-name must be a 34-byte SHA-256 TPM2B_NAME (000b-prefixed)",
    )
    guest = guest_id.encode("utf-8")
    inner = hashlib.sha256(quote_msg).digest()
    payload = (
        nonce
        + struct.pack(">H", len(guest))
        + guest
        + struct.pack(">H", len(ak_name))
        + ak_name
        + inner
    )
    return hashlib.sha256(BIND_LABEL + payload).hexdigest()


EVENTLOG_V2_HEADER = "# signet-eventlog-v2"


def log_format(entries):
    """The event log format (1 or 2) of a parsed log. A verifier from before the v2 format
    returns a plain list, which is format 1."""
    version = getattr(entries, "version", 1)
    require(version in (1, 2), "unsupported event log version")
    return version


def log_format_args(version):
    """The flag that pins the pinned verifier's replay format: none for v1 (the verifier of a
    commit from before the v2 format has no such flag), --log-format 2 for v2."""
    return [] if version == 1 else ["--log-format", str(version)]


def read_log(api, path, identity):
    """Read an event log in the format the pinned commit's signet-measure writes, never the
    format the log declares for itself."""
    expected = identity["log_format"]
    reader = api["read_eventlog"]
    if "expect_version" in inspect.signature(reader).parameters:
        try:
            entries = reader(path, expected)
        except api["Malformed"]:
            # Say so plainly when the log is well formed but declares the wrong format.
            declared = log_format(reader(path))
            require(
                declared == expected,
                f"event log is format v{declared}, the pinned commit writes v{expected}",
            )
            raise
    else:
        entries = reader(path)
    require(
        log_format(entries) == expected,
        f"event log is format v{log_format(entries)}, the pinned commit writes v{expected}",
    )
    return entries


def canonical_event_log(entries):
    """The only accepted byte form of a parsed log: its header line (v2 only) followed by
    one '<pcr> <sha256> <path>' line per measurement."""
    header = EVENTLOG_V2_HEADER + "\n" if log_format(entries) == 2 else ""
    return (
        header + "".join(f"{p} {value.hex()} {path}\n" for p, value, path in entries)
    ).encode("ascii")


def attest_signer(msg):
    """Return the qualifiedSigner (TPM2B_NAME) of a TPMS_ATTEST quote message."""
    require(len(msg) >= 8 and struct.unpack(">I", msg[:4])[0] == 0xFF544347,
            "guest bind quote is not a TPMS_ATTEST")
    n = struct.unpack(">H", msg[6:8])[0]
    require(6 + 2 + n <= len(msg), "guest bind quote is truncated")
    return msg[8:8 + n]


def check_pcr_quote(api, message, what):
    """Parse a TPMS_ATTEST and require the exact PCR quote shape: TPM_ST_ATTEST_QUOTE,
    one SHA-256 selection of PCRs 8/9/10 as a canonical three-byte bitmap, a 32-byte
    nonce, and no trailing bytes. Returns (nonce, pcr_digest)."""
    quoted_nonce, selections, digest = api["parse_attest"](message)
    require(
        selections == [(0x000B, [8, 9, 10])] and len(digest) == 32,
        f"{what} must select exactly SHA-256 PCRs 8/9/10",
    )
    require(len(quoted_nonce) == 32, f"{what} nonce must be 32 bytes")
    signer_size = struct.unpack(">H", message[6:8])[0]
    offset = 35 + signer_size + len(quoted_nonce)
    require(
        message[offset : offset + 4] == b"\x00\x00\x00\x01",
        f"{what} must contain one PCR selection",
    )
    offset += 4
    require(
        message[offset : offset + 6] == b"\x00\x0b\x03\x00\x07\x00",
        f"{what} must use an exact three-byte PCR 8/9/10 bitmap",
    )
    offset += 6
    require(
        message[offset : offset + 2] == b"\x00\x20" and offset + 2 + 32 == len(message),
        f"{what} has noncanonical framing or trailing bytes",
    )
    return quoted_nonce, digest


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


def source_vtpm_inventory(source, commit, flags):
    """The guest measurement inventory, read from the pinned commit (never the working copy)."""
    script = git(
        source, "show", commit + ":image/build-vtpm-images.sh", flags=flags
    ).decode("utf-8")
    rows = [line for line in script.splitlines() if line.startswith("manifest = [(")]
    require(len(rows) == 1, "build-vtpm-images.sh must define exactly one guest manifest")
    manifest = ast.literal_eval(rows[0].split(" = ", 1)[1])
    return [[int(pcr), "/proc/boot/" + name] for pcr, name in manifest]


def source_host_chain_inventory(source, commit, flags):
    """The outer-host measurement inventory, read from the pinned commit."""
    text = git(
        source, "show", commit + ":host/vtpm-host-measure.list", flags=flags
    ).decode("utf-8")
    entries = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        require(
            len(parts) == 2 and parts[0].isdigit(),
            "host measure manifest must be '<pcr> <path>' lines",
        )
        entries.append([int(parts[0]), parts[1]])
    require(entries, "host measure manifest is empty")
    return entries


def source_log_format(source, commit, flags):
    """The event log format the pinned commit's signet-measure writes: 2 when its source
    writes the v2 header line, otherwise 1."""
    text = git(
        source, "show", commit + ":src/measure/signet-measure.c", flags=flags
    ).decode("utf-8", "replace")
    return 2 if "# signet-eventlog-v2" in text else 1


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
    if profile == FIRMWARE_PROFILE and args.efi_authenticode_sha256 is not None:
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
        "log_format": source_log_format(args.source, args.commit, flags),
    }
    if profile in (PROFILE, FIRMWARE_PROFILE):
        identity["pcr9_paths"] = source_pcr9_paths(args.source, args.commit, flags)
    if profile in (VTPM_PROFILE, TWO_GUEST_PROFILE):
        identity["vtpm_inventory"] = source_vtpm_inventory(args.source, args.commit, flags)
    if profile == HOST_CHAIN_PROFILE:
        identity["host_chain_inventory"] = source_host_chain_inventory(
            args.source, args.commit, flags
        )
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
        entries = read_log(api, root / "eventlog", identity)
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
        canonical_log = canonical_event_log(entries)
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
                *log_format_args(identity["log_format"]),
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
            *log_format_args(identity["log_format"]),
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
    return [
        {"status": "CHANGED", "pcr": 9, "path": changes[0][0][2]}
    ]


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
        entries = read_log(api, root / "eventlog", identity)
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
        canonical_log = canonical_event_log(entries)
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
    # PCR 4 is pinned either from the pinned Authenticode digest (published mode) or
    # directly from the release reference's PCR 4 value (private-EFI mode: the raw
    # digest stays local and the signed PCR 4 is verified against the pinned
    # reference). Both modes run the same signature + nonce + replay verification.
    pcr4_flag = (
        ["--efi-authenticode", args.efi_authenticode_sha256]
        if args.efi_authenticode_sha256 is not None
        else ["--pcr4", read(root / "release.pcrs")[:32].hex()]
    )
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        for name in FIRMWARE_INPUTS:
            (scratch / name).write_bytes(read(root / name))
        reference = invoke(
            verifier,
            scratch,
            [
                "reference",
                *log_format_args(identity["log_format"]),
                "--eventlog",
                "eventlog",
                "--pcrs",
                "pcrs.bin",
                *pcr4_flag,
                "-o",
                "replayed.pcrs",
            ],
            1 if phase == "firmware-tampered" else 0,
        )
        quote = [
            "verify",
            *log_format_args(identity["log_format"]),
            *pcr4_flag,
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
    return [{"status": "CHANGED", "pcr": 4, "path": "release.efi"}]


def vtpm_check_phase(root, phase, args, identity, verifier, api,
                     ak_sha256=None, reference_sha256=None,
                     profile_name=None, phase_name=None):
    if ak_sha256 is None:
        ak_sha256 = args.ak_sha256
    if reference_sha256 is None:
        reference_sha256 = args.reference_sha256
    if profile_name is None:
        profile_name = VTPM_PROFILE
    if phase_name is None:
        phase_name = phase
    require(sha256(read(root / "ak.pem")) == ak_sha256, "AK pin differs")
    require(
        sha256(read(root / "release.pcrs")) == reference_sha256,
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
        entries = read_log(api, root / "eventlog", identity)
        require(
            [[p, path] for p, _, path in entries] == identity["vtpm_inventory"],
            "vTPM event inventory differs from the tool-defined guest measurement",
        )
        require(
            all(re.fullmatch(ABSOLUTE_PATH, path) for _, _, path in entries),
            "event paths must be absolute file names",
        )
        canonical_log = canonical_event_log(entries)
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
                *log_format_args(identity["log_format"]),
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
            *log_format_args(identity["log_format"]),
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
        ]
        # The quote must be a genuine signed quote of this phase's own replayed
        # state: signature + nonce + quote-to-log binding all hold (exit 0).
        if phase == "tampered":
            require(
                replayed != read(root / "release.pcrs"),
                "tampered guest must replay a changed PCR 9 measurement",
            )
        else:
            require(
                replayed == read(root / "release.pcrs"),
                "guest replay differs from the host-predicted reference",
            )
        local = invoke(verifier, scratch, quote + ["replayed.pcrs"], 0)
        release = invoke(
            verifier,
            scratch,
            quote + ["release.pcrs"],
            1 if phase == "tampered" else 0,
        )
    if phase == "tampered":
        require(
            "verdict: FAIL, PCR 9 differs from the release reference\n" in release["stderr"],
            "tampered rejection must be a PCR 9 release mismatch",
        )
    return {
        "profile": profile_name,
        "source": identity,
        "phase": phase_name,
        "reference": reference,
        "verify_local": local,
        "verify_release": release,
    }, entries


def _verify_state_checks(root):
    data = read_json(root / VTPM_STATE_CHECKS_ARTIFACT)
    require(
        isinstance(data, list) and len(data) == len(VTPM_STATE_CHECKS),
        "state_checks must list exactly the Stage 2 state checks",
    )
    result = []
    for index, expected_name in enumerate(VTPM_STATE_CHECKS):
        entry = data[index]
        require(
            isinstance(entry, dict)
            and entry.get("name") == expected_name
            and entry.get("verdict") == "PASS"
            and isinstance(entry.get("detail"), str),
            f"state check {expected_name} must record a PASS verdict",
        )
        result.append(
            {"name": entry["name"], "verdict": entry["verdict"], "detail": entry["detail"]}
        )
    return result


def vtpm_check_bundle(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    nonces = set()
    entries_by_phase = {}
    for phase in VTPM_PHASES:
        path = root / phase
        record, entries = vtpm_check_phase(path, phase, args, identity, verifier, api)
        recorded = read_json(path / "checks.json")
        require(
            json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
            "recorded commands, return codes or output contradict independent rerun",
        )
        nonce = read(path / "nonce.hex").strip()
        require(nonce not in nonces, "phase nonces must be distinct")
        nonces.add(nonce)
        entries_by_phase[phase] = entries
    tampered = entries_by_phase["tampered"]
    genuine = entries_by_phase["genuine"]
    require(
        genuine == entries_by_phase["restored"],
        "restored measurements differ from genuine",
    )
    require(len(genuine) == len(tampered), "tampered event inventory differs")
    changes = [(a, b) for a, b in zip(genuine, tampered) if a != b]
    require(
        len(changes) == 1
        and changes[0][0][0] == changes[0][1][0] == 9
        and changes[0][0][2] == changes[0][1][2] == "/proc/boot/signet-measure"
        and changes[0][0][1] != changes[0][1][1],
        "vTPM tamper must change only the PCR 9 signet-measure measurement",
    )
    state_checks = _verify_state_checks(root)
    return [{"status": "CHANGED", "pcr": 9, "path": changes[0][0][2]}], state_checks


def host_chain_check_phase(root, phase, args, identity, verifier, api):
    require(sha256(read(root / "ak.pem")) == args.ak_sha256, "host AK pin differs")
    require(
        sha256(read(root / "release.pcrs")) == args.reference_sha256,
        "host reference pin differs",
    )
    require(
        re.fullmatch(PUBLIC_PEM, read(root / "ak.pem")),
        "host AK must contain only a public PEM key",
    )
    for name in ("pcrs.bin", "release.pcrs"):
        require(len(read(root / name)) == 96, "host chain requires exactly PCRs 8/9/10")
    require(
        re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", read(root / "nonce.hex")),
        "host bind digest must be 32 bytes encoded as lowercase hex",
    )
    try:
        entries = read_log(api, root / "eventlog", identity)
        require(
            [[p, path] for p, _, path in entries] == identity["host_chain_inventory"],
            "host chain event inventory differs from the tool-defined host measurement",
        )
        require(
            all(re.fullmatch(ABSOLUTE_PATH, path) for _, _, path in entries),
            "host event paths must be absolute file names",
        )
        canonical_log = canonical_event_log(entries)
        require(
            read(root / "eventlog").replace(b"\r\n", b"\n") == canonical_log,
            "host event log must contain only canonical measurement lines",
        )
        message = read(root / "quote.msg")
        quoted_bind, selections, digest = api["parse_attest"](message)
        require(
            selections == [(0x000B, [8, 9, 10])] and len(digest) == 32,
            "host quote must select exactly SHA-256 PCRs 8/9/10",
        )
        signer_size = struct.unpack(">H", message[6:8])[0]
        offset = 35 + signer_size + len(quoted_bind)
        require(
            message[offset : offset + 4] == b"\x00\x00\x00\x01",
            "host quote must contain one PCR selection",
        )
        offset += 4
        require(
            message[offset : offset + 6] == b"\x00\x0b\x03\x00\x07\x00",
            "host quote must use an exact three-byte PCR 8/9/10 bitmap",
        )
        offset += 6
        require(
            message[offset : offset + 2] == b"\x00\x20"
            and offset + 2 + 32 == len(message),
            "host quote has noncanonical framing or trailing bytes",
        )
    except (api["Malformed"], UnicodeError) as e:
        raise EvidenceError("malformed host event log or quote") from e
    signature = read(root / "quote.sig")
    require(
        len(signature) >= 6
        and len(signature) == 6 + struct.unpack(">H", signature[4:6])[0],
        "host signature has truncated or trailing bytes",
    )
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        for name in HOST_CHAIN_INPUTS:
            (scratch / name).write_bytes(read(root / name))
        reference = invoke(
            verifier,
            scratch,
            [
                "reference",
                *log_format_args(identity["log_format"]),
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
            *log_format_args(identity["log_format"]),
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
        ]
        # The quote must be a genuine signed quote of this phase's own replayed
        # state: signature + nonce + quote-to-log binding all hold (exit 0).
        if phase == "tampered":
            require(
                replayed != read(root / "release.pcrs"),
                "tampered host must replay a changed measurement",
            )
        else:
            require(
                replayed == read(root / "release.pcrs"),
                "host replay differs from the host reference",
            )
        local = invoke(verifier, scratch, quote + ["replayed.pcrs"], 0)
        release = invoke(
            verifier,
            scratch,
            quote + ["release.pcrs"],
            1 if phase == "tampered" else 0,
        )
    if phase == "tampered":
        require(
            "verdict: FAIL, PCR 8 differs from the release reference\n" in release["stderr"],
            "tampered host rejection must be a PCR 8 release mismatch",
        )
    return {
        "profile": HOST_CHAIN_PROFILE,
        "source": identity,
        "phase": phase,
        "reference": reference,
        "verify_local": local,
        "verify_release": release,
    }, entries, quoted_bind


def host_chain_check_bundle(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    binds = {}
    nonces = {}
    entries_by_phase = {}
    for phase in HOST_CHAIN_PHASES:
        path = root / phase
        nonces[phase] = args.bind_nonce if phase == "genuine" else args.tampered_bind_nonce
        record, entries, quoted_bind = host_chain_check_phase(
            path, phase, args, identity, verifier, api
        )
        recorded = read_json(path / "checks.json")
        require(
            json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
            "recorded host commands, return codes or output contradict independent rerun",
        )
        binds[phase] = quoted_bind
        entries_by_phase[phase] = entries
    # The guest quote the host quotes bind to must be a genuine signed quote from
    # the enrolled guest AK, and its qualifiedSigner must be the pinned AK name.
    guest_quote = read(root / HOST_CHAIN_BIND_ARTIFACT)
    require(
        sha256(read(root / HOST_CHAIN_BIND_AK)) == args.guest_ak_sha256,
        "guest bind AK differs from the pinned guest AK",
    )
    require(
        re.fullmatch(PUBLIC_PEM, read(root / HOST_CHAIN_BIND_AK)),
        "guest bind AK must contain only a public PEM key",
    )
    guest_signer = attest_signer(guest_quote)
    require(
        guest_signer.hex() == args.guest_ak_name,
        "host chain binds to a different guest AK (qualifiedSigner differs from --guest-ak-name)",
    )
    try:
        _, guest_digest = check_pcr_quote(api, guest_quote, "guest bind quote")
    except (api["Malformed"], UnicodeError, struct.error) as e:
        raise EvidenceError("guest bind quote is not a well-formed PCR quote") from e
    # The quote must be of the genuine guest state: the pinned guest reference (the guest's
    # release PCR 8/9/10 values) must hash to the quote's pcrDigest.
    guest_reference = read(root / HOST_CHAIN_BIND_REFERENCE)
    require(
        sha256(guest_reference) == args.guest_reference_sha256,
        "guest bind reference differs from the pinned guest reference",
    )
    require(len(guest_reference) == 96, "guest bind reference must be PCRs 8/9/10")
    require(
        hashlib.sha256(guest_reference).digest() == guest_digest,
        "guest bind quote is not a quote of the genuine guest state (pcrDigest differs)",
    )
    signal_errors = api.get("SIGNATURE_ERRORS", ())
    try:
        api["verify_signature"](
            root / HOST_CHAIN_BIND_AK,
            read(root / HOST_CHAIN_BIND_SIG),
            guest_quote,
            root / HOST_CHAIN_BIND_ARTIFACT,
            root / HOST_CHAIN_BIND_SIG,
        )
    except api["Malformed"]:
        raise EvidenceError("guest bind quote signature does not verify")
    except Exception as e:
        if signal_errors and isinstance(e, signal_errors):
            raise EvidenceError("guest bind quote signature does not verify")
        raise
    # Each phase binds the same guest quote under its own fresh nonce.
    require(
        nonces["genuine"] != nonces["tampered"],
        "host quotes must use distinct bind nonces",
    )
    for phase in HOST_CHAIN_PHASES:
        recomputed = compute_bind_digest(
            nonces[phase], args.guest_id, args.guest_ak_name, guest_quote
        )
        require(
            binds[phase].hex() == recomputed,
            f"{phase} host quote qualifyingData differs from the recomputed bind digest",
        )
    genuine = entries_by_phase["genuine"]
    tampered = entries_by_phase["tampered"]
    require(len(genuine) == len(tampered), "tampered host inventory differs")
    changes = [(a, b) for a, b in zip(genuine, tampered) if a != b]
    require(
        len(changes) == 1
        and changes[0][0][0] == changes[0][1][0] == 8
        and changes[0][0][2] == changes[0][1][2] == "/data/vdev-tpm-tis.so"
        and changes[0][0][1] != changes[0][1][1],
        "host tamper must change only the PCR 8 vdev-tpm-tis.so measurement",
    )
    return [{"status": "CHANGED", "pcr": 8, "path": changes[0][0][2]}], []


def two_guest_check_bundle(root, args, identity, verifier):
    api = runpy.run_path(str(verifier))
    aks = {}
    nonces = {}
    refs = {}
    for guest in TWO_GUEST_PHASES:
        path = root / guest
        if guest == "guest-a":
            ak_arg = reference_arg = None
        else:
            ak_arg = args.guest_b_ak_sha256
            reference_arg = args.guest_b_reference_sha256
        record, _ = vtpm_check_phase(
            path, "genuine", args, identity, verifier, api, ak_arg, reference_arg,
            profile_name=TWO_GUEST_PROFILE, phase_name=guest,
        )
        recorded = read_json(path / "checks.json")
        require(
            json.dumps(recorded, sort_keys=True) == json.dumps(record, sort_keys=True),
            "recorded guest commands, return codes or output contradict independent rerun",
        )
        aks[guest] = sha256(read(path / "ak.pem"))
        nonces[guest] = read(path / "nonce.hex").strip()
        refs[guest] = sha256(read(path / "release.pcrs"))
    require(
        aks["guest-a"] != aks["guest-b"],
        "two guests must use distinct attestation keys",
    )
    require(
        nonces["guest-a"] != nonces["guest-b"],
        "two guests must use distinct nonces",
    )
    require(
        refs["guest-a"] != refs["guest-b"],
        "two guests must measure distinct references",
    )
    return [], []


def bundle_files(profile=PROFILE, phases=None, artifacts=None):
    phases = PHASES if phases is None else phases
    artifacts = ARTIFACTS if artifacts is None else artifacts
    return {f"{phase}/{name}" for phase in phases for name in artifacts}


def _profile_files(profile):
    files = bundle_files(profile, PROFILE_PHASES[profile], PROFILE_ARTIFACTS[profile])
    if profile == VTPM_PROFILE:
        files.add(VTPM_STATE_CHECKS_ARTIFACT)
    if profile == HOST_CHAIN_PROFILE:
        files.add(HOST_CHAIN_BIND_ARTIFACT)
        files.add(HOST_CHAIN_BIND_SIG)
        files.add(HOST_CHAIN_BIND_AK)
        files.add(HOST_CHAIN_BIND_REFERENCE)
    return files


def _profile_directories(profile):
    return set(PROFILE_PHASES[profile])


def _recorded_observation_note(evidence_class, has_gate, has_state_checks=False):
    if has_state_checks:
        return (
            "synthetic state checks are unauthenticated"
            if evidence_class == "synthetic"
            else "recorded-local state checks are unauthenticated"
        )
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
    if profile == HOST_CHAIN_PROFILE:
        manifest["bind_nonce"] = args.bind_nonce
        manifest["tampered_bind_nonce"] = args.tampered_bind_nonce
        manifest["guest_id"] = args.guest_id
        manifest["guest_ak_name"] = args.guest_ak_name
        manifest["guest_ak_sha256"] = args.guest_ak_sha256
        manifest["guest_reference_sha256"] = args.guest_reference_sha256
    if profile == TWO_GUEST_PROFILE:
        manifest["guest_b_ak_sha256"] = args.guest_b_ak_sha256
        manifest["guest_b_reference_sha256"] = args.guest_b_reference_sha256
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
    if profile == HOST_CHAIN_PROFILE:
        require(
            manifest["bind_nonce"] == args.bind_nonce
            and manifest["tampered_bind_nonce"] == args.tampered_bind_nonce
            and manifest["guest_id"] == args.guest_id
            and manifest["guest_ak_name"] == args.guest_ak_name
            and manifest["guest_ak_sha256"] == args.guest_ak_sha256
            and manifest["guest_reference_sha256"] == args.guest_reference_sha256,
            "manifest host-chain bind pin differs from external pin",
        )
    if profile == TWO_GUEST_PROFILE:
        require(
            manifest["guest_b_ak_sha256"] == args.guest_b_ak_sha256
            and manifest["guest_b_reference_sha256"] == args.guest_b_reference_sha256,
            "manifest guest-b pin differs from external pin",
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
        state_checks = []
        if profile == PROFILE:
            tamper_diffs = check_triplet(snapshot, args, identity, verifier)
        elif profile == FIRMWARE_PROFILE:
            tamper_diffs = firmware_check_triplet(snapshot, args, identity, verifier)
        elif profile == VTPM_PROFILE:
            tamper_diffs, state_checks = vtpm_check_bundle(snapshot, args, identity, verifier)
        elif profile == HOST_CHAIN_PROFILE:
            tamper_diffs, state_checks = host_chain_check_bundle(
                snapshot, args, identity, verifier
            )
        else:
            tamper_diffs, state_checks = two_guest_check_bundle(
                snapshot, args, identity, verifier
            )
    return manifest["evidence_class"], tamper_diffs, state_checks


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


REPORT_SCHEMA = "signet-report-v1"


def _report_phases(profile, tamper_diffs):
    pcrs = [8, 9, 10] if profile != FIRMWARE_PROFILE else [4, 8, 9, 10]
    if profile == PROFILE:
        phases_def = (
            ("genuine", "baseline", "PASS", [], "OPEN"),
            ("tampered", "baseline", "FAIL", tamper_diffs, "CLOSED"),
            ("restored", "baseline", "PASS", [], "OPEN"),
        )
    elif profile == FIRMWARE_PROFILE:
        phases_def = (
            ("genuine", "firmware", "PASS", [], "OPEN"),
            ("firmware-tampered", "firmware", "FAIL", tamper_diffs, "CLOSED"),
            ("firmware-restored", "firmware", "PASS", [], "OPEN"),
        )
    elif profile == HOST_CHAIN_PROFILE:
        phases_def = (
            ("genuine", "host", "PASS", [], "NA"),
            ("tampered", "host", "FAIL", tamper_diffs, "NA"),
        )
    elif profile == TWO_GUEST_PROFILE:
        phases_def = (
            ("guest-a", "guest", "PASS", [], "NA"),
            ("guest-b", "guest", "PASS", [], "NA"),
        )
    else:
        phases_def = (
            ("genuine", "guest-a", "PASS", [], "NA"),
            ("tampered", "guest-a", "FAIL", tamper_diffs, "NA"),
            ("restored", "guest-a", "PASS", [], "NA"),
        )
    return [
        {
            "name": name,
            "role": role,
            "verdict": verdict,
            "pcrs": pcrs,
            "file_diffs": diffs,
            "gate": gate,
        }
        for name, role, verdict, diffs, gate in phases_def
    ]


def report_document(args, profile, evidence_class, tamper_diffs, state_checks=()):
    return {
        "schema": REPORT_SCHEMA,
        "commit": args.commit,
        "evidence_level": args.evidence_level,
        "profiles": [
            {
                "profile": profile,
                "verdict": "PASS",
                "evidence_class": evidence_class,
                "phases": _report_phases(profile, tamper_diffs),
                "state_checks": list(state_checks),
            }
        ],
    }


def _write_report_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def write_report(args, profile, evidence_class, tamper_diffs, state_checks=()):
    document = report_document(args, profile, evidence_class, tamper_diffs, state_checks)
    _write_report_text(
        args.json, json.dumps(document, indent=2, sort_keys=True) + "\n"
    )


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
    verify.add_argument(
        "--json", type=Path, help="write a signet-report-v1 JSON summary here"
    )
    verify.add_argument(
        "--evidence-level",
        choices=("L1", "L2", "L3"),
        default=None,
        help="evidence stage of the profile (L1 single guest, L2 host chain, L3 two guests); "
        "defaults to the profile's own stage and must equal it if given",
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
        command.add_argument(
            "--bind-nonce",
            help="host-chain: the host nonce inside the genuine bind digest (64 lowercase hex)",
        )
        command.add_argument(
            "--tampered-bind-nonce",
            help="host-chain: the tampered-phase host nonce inside its bind digest (64 lowercase hex)",
        )
        command.add_argument(
            "--guest-id",
            help="host-chain: the guest id bound into the host quote",
        )
        command.add_argument(
            "--guest-ak-name",
            help="host-chain: the guest AK name bound into the host quote (hex)",
        )
        command.add_argument(
            "--guest-ak-sha256",
            help="host-chain: the guest's public AK file hash (the key enrolled at provisioning)",
        )
        command.add_argument(
            "--guest-reference-sha256",
            help="host-chain: hash of the guest's genuine release PCR file (96 bytes, PCRs 8/9/10)",
        )
        command.add_argument(
            "--guest-b-ak-sha256",
            help="two-guest: the guest-b public AK file hash",
        )
        command.add_argument(
            "--guest-b-reference-sha256",
            help="two-guest: the guest-b release PCR file hash",
        )
    args = parser.parse_args()

    profile = args.profile
    if profile != FIRMWARE_PROFILE and args.efi_authenticode_sha256 is not None:
        parser.error(
            "--efi-authenticode-sha256 is only valid for the firmware profile"
        )
    if PROFILE_GATE[profile] != (args.key_fingerprint is not None):
        parser.error(
            "--key-fingerprint is required for, and only valid for, the gate profiles"
        )
    if getattr(args, "evidence_level", None) is None:
        args.evidence_level = EVIDENCE_LEVEL[profile]
    elif args.evidence_level != EVIDENCE_LEVEL[profile]:
        parser.error(
            f"--evidence-level {args.evidence_level} does not match profile {profile}, "
            f"which is {EVIDENCE_LEVEL[profile]}"
        )
    host_chain = profile == HOST_CHAIN_PROFILE
    bind_pins = (
        args.bind_nonce,
        args.tampered_bind_nonce,
        args.guest_id,
        args.guest_ak_name,
        args.guest_ak_sha256,
        args.guest_reference_sha256,
    )
    if host_chain:
        bind_ok = all(pin is not None for pin in bind_pins)
    else:
        bind_ok = all(pin is None for pin in bind_pins)
    if not bind_ok:
        parser.error(
            "--bind-nonce, --tampered-bind-nonce, --guest-id, --guest-ak-name and "
            "--guest-ak-sha256 and --guest-reference-sha256 are required for, and only valid "
            "for, the host-chain profile"
        )
    if host_chain:
        for pin_name in ("bind_nonce", "tampered_bind_nonce"):
            if not re.fullmatch(r"[0-9a-f]{64}", getattr(args, pin_name)):
                parser.error(f"--{pin_name.replace('_', '-')} must be exactly 64 lowercase hex characters (32 bytes)")
        if not re.fullmatch(r"[a-z0-9-]{1,64}", args.guest_id):
            parser.error("--guest-id must be a lowercase hostname-style id")
        if not re.fullmatch(r"[0-9a-f]{64}", args.guest_ak_sha256):
            parser.error("--guest-ak-sha256 must be exactly 64 lowercase hex characters")
        if not re.fullmatch(r"[0-9a-f]{64}", args.guest_reference_sha256):
            parser.error("--guest-reference-sha256 must be exactly 64 lowercase hex characters")
        # The host and the guest are different machines: one key or one reference cannot
        # stand for both.
        if args.ak_sha256 == args.guest_ak_sha256:
            parser.error("the host AK pin and the guest AK pin must differ")
        if args.reference_sha256 == args.guest_reference_sha256:
            parser.error("the host reference pin and the guest reference pin must differ")
        if not re.fullmatch(r"000b[0-9a-f]{64}", args.guest_ak_name):
            parser.error(
                "--guest-ak-name must be a 34-byte SHA-256 TPM2B_NAME as lowercase "
                "hex (000b prefix + 32-byte digest)"
            )
    two_guest = profile == TWO_GUEST_PROFILE
    guest_b_pins = (args.guest_b_ak_sha256, args.guest_b_reference_sha256)
    if two_guest:
        guest_b_ok = all(pin is not None for pin in guest_b_pins)
    else:
        guest_b_ok = all(pin is None for pin in guest_b_pins)
    if not guest_b_ok:
        parser.error(
            "--guest-b-ak-sha256 and --guest-b-reference-sha256 are required for, and "
            "only valid for, the two-guest profile"
        )
    if two_guest:
        for pin_name in ("guest_b_ak_sha256", "guest_b_reference_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", getattr(args, pin_name)):
                parser.error(
                    f"--{pin_name.replace('_', '-')} must be exactly 64 lowercase hex characters"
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
                evidence_class, tamper_diffs, state_checks = verify_bundle(
                    args.bundle, args, identity, verifier, profile
                )
                if args.json is not None:
                    write_report(args, profile, evidence_class, tamper_diffs, state_checks)
                note = _recorded_observation_note(
                    evidence_class, PROFILE_GATE[profile], profile == VTPM_PROFILE
                )
                label = {
                    PROFILE: "baseline",
                    FIRMWARE_PROFILE: "firmware-root",
                    VTPM_PROFILE: "vtpm",
                    HOST_CHAIN_PROFILE: "vtpm-host-chain",
                    TWO_GUEST_PROFILE: "two-guest",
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
                elif profile == VTPM_PROFILE:
                    record, _ = vtpm_check_phase(staged, args.phase, args, identity, verifier, api)
                elif profile == HOST_CHAIN_PROFILE:
                    record, _, _ = host_chain_check_phase(
                        staged, args.phase, args, identity, verifier, api
                    )
                else:
                    ak_arg = reference_arg = None
                    if args.phase == "guest-b":
                        ak_arg = args.guest_b_ak_sha256
                        reference_arg = args.guest_b_reference_sha256
                    record, _ = vtpm_check_phase(
                        staged, "genuine", args, identity, verifier, api,
                        ak_arg, reference_arg,
                        profile_name=TWO_GUEST_PROFILE, phase_name=args.phase,
                    )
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

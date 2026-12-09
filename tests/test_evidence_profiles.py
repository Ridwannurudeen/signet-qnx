"""Synthetic host-only tests for the firmware-root and vTPM evidence profiles.

No fixture is a guest run or recorded evidence. Both profiles are exercised with
the real pinned verifier and an in-memory signing key, exactly like the baseline
suite. Every profile-specific check is shown to reject a tampered input.
"""

import ast
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from evidence_source import pinned_source
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "host/verify_evidence.py"
VERIFIER = ROOT / "host/signet-verify"
EVIDENCE = runpy.run_path(str(TOOL))
VERIFY_API = runpy.run_path(str(VERIFIER))


def read_host_chain_inventory():
    """The (pcr, path) pairs of host/vtpm-host-measure.list, in file order."""
    entries = []
    for line in (ROOT / "host/vtpm-host-measure.list").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            pcr, path = line.split()
            entries.append((int(pcr), path))
    return entries


HOST_CHAIN_INVENTORY = read_host_chain_inventory()

# The guest's genuine release PCRs 8/9/10 (96 bytes) that a host-chain bundle pins.
GUEST_REFERENCE = b"".join(hashlib.sha256(bytes([n])).digest() for n in (8, 9, 10))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def release_efi():
    """A synthetic but layout-valid PE32+ EFI application the verifier accepts."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x8664, 1)
    struct.pack_into("<H", data, 0x94, 240)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 60, 512)
    struct.pack_into("<H", data, opt + 68, 10)
    struct.pack_into("<I", data, opt + 108, 16)
    data[0x188:0x190] = b"image\0\0\0"
    struct.pack_into("<IIII", data, 0x190, 512, 512, 512, 512)
    data[512:] = bytes(range(256)) * 2
    return bytes(data)


def versioned(entries, version):
    """The entries as an event log of the given format (1 or 2), as the verifier reads it."""
    result = VERIFY_API["EventLog"](entries)
    result.version = version
    return result


def log(entries):
    header = "# signet-eventlog-v2\n" if getattr(entries, "version", 1) == 2 else ""
    return header + "".join(f"{p} {value.hex()} {path}\n" for p, value, path in entries)


def body_lines(lines):
    """Indexes of the measurement lines (everything but the version header)."""
    return [i for i, line in enumerate(lines) if not line.startswith("#")]


def sign_quote(work, key, nonce, selections, pcr_digest):
    bitmap = sum(1 << p for p in selections).to_bytes(3, "little")
    message = (
        struct.pack(">IH", 0xFF544347, 0x8018)
        + b"\x00\x00"
        + struct.pack(">H", len(nonce))
        + nonce
        + bytes(25)
        + struct.pack(">IHB", 1, 0x000B, 3)
        + bitmap
        + struct.pack(">H", len(pcr_digest))
        + pcr_digest
    )
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    (work / "quote.msg").write_bytes(message)
    (work / "quote.sig").write_bytes(
        struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature
    )
    (work / "nonce.hex").write_text(nonce.hex() + "\n", encoding="ascii")


def build_guest_quote(key, signer, nonce=None, pcr_digest=None, attest_type=0x8018,
                      selected=(8, 9, 10), trailing=b"", bitmap_size=3):
    """A signed guest TPMS_ATTEST whose qualifiedSigner is the given TPM name. By default
    it is a quote of PCRs 8/9/10 whose digest is that of GUEST_REFERENCE."""
    if nonce is None:
        nonce = bytes([7]) * 32
    if pcr_digest is None:
        pcr_digest = hashlib.sha256(GUEST_REFERENCE).digest()
    bitmap = sum(1 << p for p in selected).to_bytes(bitmap_size, "little")
    message = (
        struct.pack(">IH", 0xFF544347, attest_type)
        + struct.pack(">H", len(signer))
        + signer
        + struct.pack(">H", len(nonce))
        + nonce
        + bytes(25)
        + struct.pack(">IHB", 1, 0x000B, bitmap_size)
        + bitmap
        + struct.pack(">H", len(pcr_digest))
        + pcr_digest
        + trailing
    )
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return message, struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature


def source_of(scratch):
    """The repository the pins of a suite name (written by repository_setup)."""
    return (Path(scratch) / "source.path").read_text()


def repository_setup(scratch, log_version=2):
    """Shared Git/key setup. Returns the data the profiles need. The pinned source
    (`source_of(scratch)`) writes the given event log format."""
    env = os.environ.copy()
    for key in ("TEMP", "TMP", "TMPDIR"):
        env[key] = str(scratch)
    flags = EVIDENCE["qualify_git"](scratch)
    source, commit = pinned_source(scratch, log_version)
    (scratch / "source.path").write_text(str(source))
    verifier = EVIDENCE["git"](
        source, "show", commit + ":host/signet-verify", flags=flags
    )
    (scratch / "signet-verify").write_bytes(verifier)
    api = runpy.run_path(str(scratch / "signet-verify"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    measure_list = EVIDENCE["git"](
        source, "show", commit + ":image/etc/signet/measure.list", flags=flags
    ).decode()
    pcr9_paths = [
        line.split()[1] for line in measure_list.splitlines() if line.startswith("9 ")
    ]
    return env, flags, commit, api, key, public, pcr9_paths


def to_v1_digests(path):
    """Rewrite a v2 event log as a v1 log that replays to the same PCRs: no header, and every
    digest replaced by the path-bound value the v2 replay would extend."""
    lines = [line for line in path.read_text().splitlines() if not line.startswith("#")]
    rewritten = []
    for line in lines:
        pcr, value, name = line.split(" ", 2)
        bound = b"signet-file-v1\0" + name.encode() + b"\0" + bytes.fromhex(value)
        rewritten.append(f"{pcr} {hashlib.sha256(bound).hexdigest()} {name}")
    path.write_text("\n".join(rewritten) + "\n")


def to_v2_header(path):
    path.write_text("# signet-eventlog-v2\n" + path.read_text())


class FormatPinTests:
    """The expected event log format comes from the pinned commit, not from the bundle."""

    def logs(self):
        found = sorted(self.subject.glob("*/eventlog"))
        self.assertGreaterEqual(len(found), 2)
        return found

    def change_format(self, paths):
        for path in paths:
            if self.LOG_VERSION == 2:
                to_v1_digests(path)
            else:
                to_v2_header(path)
        self.rehash()

    def test_no_log_can_choose_another_format(self):
        # Every phase of a v2 bundle is rewritten as the v1 log that replays to the same
        # PCRs (or a v1 bundle gains the v2 header): the external pins are unchanged.
        self.change_format(self.logs())
        self.assert_rejected(f"the pinned commit writes v{self.LOG_VERSION}")

    def test_one_log_of_another_format_is_rejected(self):
        # A single phase (or one guest of a two-guest bundle) in the other format.
        self.change_format(self.logs()[-1:])
        self.assert_rejected(f"the pinned commit writes v{self.LOG_VERSION}")


class Base(unittest.TestCase):
    profile = None

    @classmethod
    def cli(cls, *arguments, pins=None):
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(TOOL),
                *map(str, arguments),
                *(cls.pins if pins is None else pins),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=cls.env,
        )

    def rehash(self):
        manifest = json.loads((self.subject / "manifest.json").read_text())
        for name in manifest["files"]:
            data = (self.subject / name).read_bytes()
            manifest["files"][name] = {"sha256": digest(data), "size": len(data)}
        (self.subject / "manifest.json").write_text(json.dumps(manifest))

    def assert_rejected(self, reason, code=1, pins=None):
        result = self.cli("verify", self.subject, pins=pins)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("PASS", result.stdout)
        self.assertIn(reason, result.stderr)
        return result


class FirmwareProfileTests(FormatPinTests, Base):
    profile = EVIDENCE["FIRMWARE_PROFILE"]
    LOG_VERSION = 1

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-fw-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (
            cls.env,
            cls.flags,
            cls.commit,
            cls.api,
            cls.key,
            cls.public,
            cls.pcr9_paths,
        ) = repository_setup(cls.shared, cls.LOG_VERSION)
        entries = versioned(
            [(8, hashlib.sha256(b"synthetic boot").digest(), "/proc/boot/startup")]
            + [
                (9, hashlib.sha256(("synthetic " + path).encode()).digest(), path)
                for path in cls.pcr9_paths
            ]
            + [
                (
                    10,
                    hashlib.sha256(b"synthetic config").digest(),
                    "/system/etc/signet/measure.list",
                )
            ],
            cls.LOG_VERSION,
        )
        cls.entries = entries
        values = cls.api["replay"](entries)
        application = cls.api["pe_authenticode_sha256"](release_efi())
        cls.efi_authenticode = application.hex()
        cls.pcr4 = cls.api["predict_firmware_pcr4"](None, application)
        cls.release = cls.pcr4 + values[8] + values[9] + values[10]
        cls.tampered_pcr4 = hashlib.sha256(b"synthetic tampered kernel").digest()
        cls.ak_sha256 = digest(cls.public)
        cls.reference_sha256 = digest(cls.release)
        cls.pins = [
            "--source",
            source_of(cls.shared),
            "--commit",
            cls.commit,
            "--ak-sha256",
            cls.ak_sha256,
            "--reference-sha256",
            cls.reference_sha256,
            "--efi-authenticode-sha256",
            cls.efi_authenticode,
            "--key-fingerprint",
            "0011223344556677",
            "--profile",
            cls.profile,
        ]

        def inputs(phase):
            work = cls.shared / (phase + "-input")
            work.mkdir()
            (work / "ak.pem").write_bytes(cls.public)
            (work / "reference-orig.pcrs").write_bytes(cls.release)
            (work / "quote-eventlog").write_text(log(cls.entries), encoding="ascii")
            if phase in ("genuine", "firmware-restored"):
                pcr_file = cls.release
                gate = [
                    EVIDENCE["OPEN"],
                    "signet-controller: armed, key fingerprint 0011223344556677",
                ]
            else:
                pcr_file = cls.tampered_pcr4 + values[8] + values[9] + values[10]
                gate = [EVIDENCE["CLOSED"]]
            (work / "pcrs.bin").write_bytes(pcr_file)
            nonce = bytes([cls._index(phase)]) * 32
            sign_quote(
                work, cls.key, nonce, (4, 8, 9, 10), hashlib.sha256(pcr_file).digest()
            )
            serial = cls.shared / (phase + "-serial.log")
            serial.write_text(
                "synthetic boot text\n" + "\n".join(gate) + "\n", encoding="ascii"
            )
            return work, serial

        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()
        for phase in EVIDENCE["FIRMWARE_PHASES"]:
            work, serial = inputs(phase)
            result = cls.cli(
                "capture",
                "--profile",
                cls.profile,
                "--phase",
                phase,
                "--work",
                work,
                "--serial",
                serial,
                "--output",
                cls.captures / phase,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        cls.bundle = cls.shared / "bundle"
        result = cls.cli(
            "pack",
            "--profile",
            cls.profile,
            "--captures",
            cls.captures,
            "--output",
            cls.bundle,
            "--evidence-class",
            "synthetic",
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    @staticmethod
    def _index(phase):
        return 1 + EVIDENCE["FIRMWARE_PHASES"].index(phase)

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="fcase-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def test_firmware_round_trip(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("firmware-root", result.stdout)
        self.assertIn("synthetic", result.stdout)

    def test_release_reference_pin_immutable(self):
        for phase in EVIDENCE["FIRMWARE_PHASES"]:
            path = self.path / "bundle" / phase / "release.pcrs"
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.rehash()
        self.assert_rejected("release reference pin differs")

    def test_efi_pin_is_external_and_immutable(self):
        pins = list(self.pins)
        pins[pins.index("--efi-authenticode-sha256") + 1] = "0" * 64
        self.assert_rejected("manifest EFI pin differs from external pin", pins=pins)
        manifest = json.loads((self.subject / "manifest.json").read_text())
        manifest["efi_authenticode_sha256"] = "0" * 64
        (self.subject / "manifest.json").write_text(json.dumps(manifest))
        self.assert_rejected("reference expected exit 0, got 1", pins=pins)

    def test_consistently_forged_controller_fingerprint_rejected(self):
        for phase in ("genuine", "firmware-restored"):
            path = self.subject / phase / "gate.log"
            path.write_bytes(
                path.read_bytes().replace(b"0011223344556677", b"7766554433221100")
            )
        self.rehash()
        self.assert_rejected("controller fingerprint differs from the external pin")

    def test_live_pcrs_must_match_signed_digest(self):
        path = self.subject / "genuine" / "pcrs.bin"
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.rehash()
        self.assert_rejected("firmware quote digest differs from the live PCR read")

    def test_eventlog_replay_is_bound_to_source(self):
        reasons = {
            "digest": "reference expected exit 0, got 1",
            "path": "firmware tamper must not change the measured PCR 8/9/10 inventory",
        }
        if self.LOG_VERSION == 2:
            # A path-bound replay already disagrees with the quote once a path changes.
            reasons["path"] = "reference expected exit 0, got 1"
        path = self.subject / "genuine" / "eventlog"
        original = path.read_bytes()
        for mutation in ("digest", "path"):
            with self.subTest(mutation=mutation):
                lines = original.decode("ascii").splitlines()
                first = body_lines(lines)[0]
                pcr, value, name = lines[first].split(" ", 2)
                if mutation == "digest":
                    value = "0" * 64
                else:
                    name = "/proc/boot/unexpected"
                lines[first] = f"{pcr} {value} {name}"
                path.write_text("\n".join(lines) + "\n")
                self.rehash()
                self.assert_rejected(reasons[mutation])

    def test_quote_must_select_exactly_four_pcrs(self):
        path = self.path / "bundle" / "genuine"
        live = (path / "pcrs.bin").read_bytes()
        sign_quote(
            path,
            self.key,
            bytes([9]) * 32,
            (8, 9, 10),
            hashlib.sha256(live[:96]).digest(),
        )
        self.rehash()
        self.assert_rejected("firmware quote must select exactly SHA-256 PCRs 4/8/9/10")

    def test_firmware_tamper_preserves_pcr_8_9_10(self):
        path = self.subject / "firmware-tampered" / "pcrs.bin"
        live = bytearray(path.read_bytes())
        # Flip a byte inside the PCR 8 region (offset 32), rewriting 8/9/10.
        live[32] ^= 0xFF
        path.write_bytes(bytes(live))
        sign_quote(
            self.subject / "firmware-tampered",
            self.key,
            bytes([2]) * 32,
            (4, 8, 9, 10),
            hashlib.sha256(bytes(live)).digest(),
        )
        self.rehash()
        self.assert_rejected("firmware tamper must replay-disagree on PCR 4 only")

    def test_firmware_tamper_nonced_distinct(self):
        # Re-sign the tampered quote with the genuine phase's nonce, then the
        # distinctness check must reject the duplicate phase nonce.
        path = self.subject / "firmware-tampered"
        live = (path / "pcrs.bin").read_bytes()
        sign_quote(
            path,
            self.key,
            bytes([1]) * 32,
            (4, 8, 9, 10),
            hashlib.sha256(live).digest(),
        )
        self.rehash()
        self.assert_rejected("phase nonces must be distinct")

    def test_missing_firmware_pins_are_usage_errors(self):
        # --efi-authenticode-sha256 is optional (the private-EFI default); only
        # the gate fingerprint stays required for the firmware profile.
        for flag in ("--key-fingerprint",):
            with self.subTest(flag=flag):
                pins = list(self.pins)
                del pins[pins.index(flag) : pins.index(flag) + 2]
                self.assert_rejected(flag + " is required", code=2, pins=pins)

    def _private_efi_pins(self):
        pins = list(self.pins)
        index = pins.index("--efi-authenticode-sha256")
        del pins[index : index + 2]
        return pins

    def _build_private_efi_bundle(self):
        pins = self._private_efi_pins()
        values = self.api["replay"](self.entries)

        def inputs(phase):
            work = self.path / ("private-" + phase + "-input")
            work.mkdir()
            (work / "ak.pem").write_bytes(self.public)
            (work / "reference-orig.pcrs").write_bytes(self.release)
            (work / "quote-eventlog").write_text(log(self.entries), encoding="ascii")
            if phase in ("genuine", "firmware-restored"):
                pcr_file = self.release
                gate = [
                    EVIDENCE["OPEN"],
                    "signet-controller: armed, key fingerprint 0011223344556677",
                ]
            else:
                pcr_file = self.tampered_pcr4 + values[8] + values[9] + values[10]
                gate = [EVIDENCE["CLOSED"]]
            (work / "pcrs.bin").write_bytes(pcr_file)
            nonce = bytes([self._index(phase)]) * 32
            sign_quote(work, self.key, nonce, (4, 8, 9, 10), hashlib.sha256(pcr_file).digest())
            serial = self.path / ("private-" + phase + "-serial.log")
            serial.write_text("synthetic boot text\n" + "\n".join(gate) + "\n", encoding="ascii")
            return work, serial

        captures = self.path / "private-captures"
        captures.mkdir(exist_ok=True)
        for phase in EVIDENCE["FIRMWARE_PHASES"]:
            work, serial = inputs(phase)
            result = self.cli(
                "capture", "--profile", self.profile, "--phase", phase,
                "--work", work, "--serial", serial, "--output", captures / phase,
                pins=pins,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        bundle = self.path / "private-bundle"
        result = self.cli(
            "pack", "--profile", self.profile, "--captures", captures,
            "--output", bundle, "--evidence-class", "synthetic", pins=pins,
        )
        if result.returncode:
            raise AssertionError(result.stderr)
        return bundle, pins

    def test_private_efi_mode_verifies_without_the_raw_digest(self):
        bundle, pins = self._build_private_efi_bundle()
        result = self.cli("verify", bundle, pins=pins)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("firmware-root", result.stdout)
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertIsNone(manifest["efi_authenticode_sha256"])
        for path in bundle.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                self.assertFalse(self.efi_authenticode.encode() in content.lower())
                self.assertFalse(bytes.fromhex(self.efi_authenticode) in content)
        for phase in EVIDENCE["FIRMWARE_PHASES"]:
            checks = json.loads((bundle / phase / "checks.json").read_text())
            for command in ("reference", "verify_release"):
                self.assertIn("--pcr4", checks[command]["argv"])
                self.assertNotIn("--efi-authenticode", checks[command]["argv"])

    def _private_subject(self):
        bundle, pins = self._build_private_efi_bundle()
        subject = self.path / "private-subject"
        shutil.copytree(bundle, subject)
        return subject, pins

    def _private_rejected(self, subject, pins, reason):
        manifest = json.loads((subject / "manifest.json").read_text())
        for name in manifest["files"]:
            data = (subject / name).read_bytes()
            manifest["files"][name] = {"sha256": digest(data), "size": len(data)}
        (subject / "manifest.json").write_text(json.dumps(manifest))
        result = self.cli("verify", subject, pins=pins)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("PASS", result.stdout)
        self.assertIn(reason, result.stderr)

    def test_private_efi_zero_signature_is_rejected(self):
        subject, pins = self._private_subject()
        (subject / "genuine" / "quote.sig").write_bytes(bytes(6))
        self._private_rejected(subject, pins, "verify expected exit 0, got")

    def test_private_efi_forged_signature_is_rejected(self):
        subject, pins = self._private_subject()
        path = subject / "genuine" / "quote.sig"
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 1
        path.write_bytes(bytes(blob))
        self._private_rejected(subject, pins, "verify expected exit 0, got 1")

    def test_private_efi_wrong_nonce_is_rejected(self):
        subject, pins = self._private_subject()
        (subject / "genuine" / "nonce.hex").write_text("ab" * 32 + "\n", encoding="ascii")
        self._private_rejected(subject, pins, "verify expected exit 0, got 1")

    def test_private_efi_mismatched_log_is_rejected(self):
        subject, pins = self._private_subject()
        path = subject / "genuine" / "eventlog"
        lines = path.read_text().splitlines()
        first = body_lines(lines)[0]
        pcr, _, name = lines[first].split(" ", 2)
        lines[first] = f"{pcr} {'0' * 64} {name}"
        path.write_text("\n".join(lines) + "\n")
        self._private_rejected(subject, pins, "reference expected exit 0, got 1")

    def test_private_efi_copied_genuine_quote_in_a_tampered_phase_is_rejected(self):
        subject, pins = self._private_subject()
        genuine, tampered = subject / "genuine", subject / "firmware-tampered"
        for name in ("quote.msg", "quote.sig", "nonce.hex"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self._private_rejected(subject, pins, "firmware quote digest differs from the live PCR read")


class FirmwareProfileV2LogTests(FirmwareProfileTests):
    """The same profile over a path-bound (v2) event log."""

    LOG_VERSION = 2

    def test_bundle_records_the_pinned_replay_format(self):
        log = (self.subject / "genuine" / "eventlog").read_text()
        self.assertTrue(log.startswith("# signet-eventlog-v2\n"))
        checks = json.loads((self.subject / "genuine" / "checks.json").read_text())
        for key in ("reference", "verify_release"):
            self.assertEqual(checks[key]["argv"][1:3], ["--log-format", "2"], key)

    def test_v2_log_header_is_required_to_be_canonical(self):
        path = self.subject / "genuine" / "eventlog"
        text = path.read_text()
        self.assertTrue(text.startswith("# signet-eventlog-v2\n"))
        path.write_text(text.replace("# signet-eventlog-v2\n", "# signet-eventlog-v2\n\n", 1))
        self.rehash()
        self.assert_rejected("event log must contain only canonical measurement lines")

    def test_v2_header_after_a_measurement_is_malformed(self):
        path = self.subject / "genuine" / "eventlog"
        lines = path.read_text().splitlines()
        lines.append(lines.pop(0))
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("malformed event log or quote")

    def test_v2_log_cannot_be_replayed_as_v1(self):
        # Dropping the header makes the verifier replay raw digests, which no longer
        # reach the signed PCRs.
        path = self.subject / "genuine" / "eventlog"
        path.write_text(path.read_text().replace("# signet-eventlog-v2\n", "", 1))
        self.rehash()
        self.assert_rejected("event log is format v1, the pinned commit writes v2")


class BaselineLogFormatTests(FormatPinTests, Base):
    """The baseline profile over a path-bound (v2) event log."""

    profile = EVIDENCE["PROFILE"]
    LOG_VERSION = 2

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-base2-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (
            cls.env,
            cls.flags,
            cls.commit,
            cls.api,
            cls.key,
            cls.public,
            cls.pcr9_paths,
        ) = repository_setup(cls.shared, cls.LOG_VERSION)
        cls.entries = versioned(
            [(8, hashlib.sha256(b"synthetic boot").digest(), "/proc/boot/startup")]
            + [
                (9, hashlib.sha256(("synthetic " + path).encode()).digest(), path)
                for path in cls.pcr9_paths
            ]
            + [(10, hashlib.sha256(b"synthetic config").digest(), "/system/etc/signet/measure.list")],
            cls.LOG_VERSION,
        )
        values = cls.api["replay"](cls.entries)
        cls.release = values[8] + values[9] + values[10]
        cls.pins = [
            "--source", source_of(cls.shared), "--commit", cls.commit,
            "--ak-sha256", digest(cls.public),
            "--reference-sha256", digest(cls.release),
            "--key-fingerprint", "0011223344556677",
            "--profile", cls.profile,
        ]
        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()
        for index, phase in enumerate(EVIDENCE["PHASES"], 1):
            entries = versioned(list(cls.entries), cls.LOG_VERSION)
            gate = [EVIDENCE["OPEN"], "signet-controller: armed, key fingerprint 0011223344556677"]
            if phase == "tampered":
                at = next(i for i, e in enumerate(entries) if e[2] == "/system/bin/signet-controller")
                entries[at] = (9, hashlib.sha256(b"synthetic controller x").digest(), entries[at][2])
                gate = [EVIDENCE["CLOSED"]]
            replayed = cls.api["replay"](entries)
            live = replayed[8] + replayed[9] + replayed[10]
            work = cls.shared / (phase + "-input")
            work.mkdir()
            (work / "ak.pem").write_bytes(cls.public)
            (work / "reference-orig.pcrs").write_bytes(cls.release)
            (work / "quote-eventlog").write_text(log(entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(work, cls.key, bytes([index]) * 32, (8, 9, 10), hashlib.sha256(live).digest())
            serial = cls.shared / (phase + "-serial.log")
            serial.write_text("synthetic boot text\n" + "\n".join(gate) + "\n", encoding="ascii")
            result = cls.cli(
                "capture", "--profile", cls.profile, "--phase", phase, "--work", work,
                "--serial", serial, "--output", cls.captures / phase,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        cls.bundle = cls.shared / "bundle"
        result = cls.cli(
            "pack", "--profile", cls.profile, "--captures", cls.captures,
            "--output", cls.bundle, "--evidence-class", "synthetic",
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="bcase-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def test_v2_round_trip_records_the_pinned_log_format(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        text = (self.subject / "genuine" / "eventlog").read_text()
        self.assertTrue(text.startswith("# signet-eventlog-v2\n"))

    def test_the_log_header_is_part_of_the_canonical_form(self):
        path = self.subject / "genuine" / "eventlog"
        path.write_text(path.read_text().replace("# signet-eventlog-v2\n", "# signet-eventlog-v2\n# note\n", 1))
        self.rehash()
        self.assert_rejected("event log must contain only canonical measurement lines")

    def test_a_v2_log_without_its_header_does_not_replay(self):
        path = self.subject / "genuine" / "eventlog"
        path.write_text(path.read_text().replace("# signet-eventlog-v2\n", "", 1))
        self.rehash()
        self.assert_rejected("event log is format v1, the pinned commit writes v2")

    def test_tampered_phase_zero_signature_is_rejected(self):
        (self.subject / "tampered" / "quote.sig").write_bytes(bytes(6))
        self.rehash()
        self.assert_rejected("verify expected exit 0, got")


class VtpmProfileTests(FormatPinTests, Base):
    profile = EVIDENCE["VTPM_PROFILE"]
    LOG_VERSION = 1

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-vtpm-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (cls.env, cls.flags, cls.commit, cls.api, cls.key, cls.public, _) = (
            repository_setup(cls.shared, cls.LOG_VERSION)
        )
        cls.inventory = [
            tuple(row)
            for row in EVIDENCE["source_vtpm_inventory"](
                source_of(cls.shared), cls.commit, cls.flags
            )
        ]
        entries = versioned(
            [
                (pcr, hashlib.sha256(("vtpm " + path).encode()).digest(), path)
                for pcr, path in cls.inventory
            ],
            cls.LOG_VERSION,
        )
        cls.entries = entries
        tampered = versioned(list(entries), cls.LOG_VERSION)
        index = next(
            i for i, e in enumerate(tampered) if e[2] == "/proc/boot/signet-measure"
        )
        tampered[index] = (
            9,
            hashlib.sha256(b"tampered signet-measure").digest(),
            "/proc/boot/signet-measure",
        )
        cls.tampered_entries = tampered
        values = cls.api["replay"](entries)
        cls.expected = values[8] + values[9] + values[10]
        cls.ak_sha256 = digest(cls.public)
        cls.reference_sha256 = digest(cls.expected)
        cls.pins = [
            "--source",
            source_of(cls.shared),
            "--commit",
            cls.commit,
            "--ak-sha256",
            cls.ak_sha256,
            "--reference-sha256",
            cls.reference_sha256,
            "--profile",
            cls.profile,
        ]

        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()

        def phase_inputs(phase, phase_entries):
            work = cls.shared / (phase + "-input")
            work.mkdir()
            replayed = cls.api["replay"](phase_entries)
            live = replayed[8] + replayed[9] + replayed[10]
            (work / "ak.pem").write_bytes(cls.public)
            (work / "expected.pcrs").write_bytes(cls.expected)
            (work / "eventlog").write_text(log(phase_entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(work, cls.key, cls.nonce(phase), (8, 9, 10), hashlib.sha256(live).digest())
            return work

        for phase in EVIDENCE["VTPM_PHASES"]:
            entries_for_phase = cls.tampered_entries if phase == "tampered" else cls.entries
            work = phase_inputs(phase, entries_for_phase)
            result = cls.cli(
                "capture",
                "--profile",
                cls.profile,
                "--phase",
                phase,
                "--work",
                work,
                "--output",
                cls.captures / phase,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        (cls.captures / EVIDENCE["VTPM_STATE_CHECKS_ARTIFACT"]).write_text(
            json.dumps(
                [
                    {"name": name, "verdict": "PASS", "detail": "synthetic " + name}
                    for name in EVIDENCE["VTPM_STATE_CHECKS"]
                ]
            )
        )
        cls.bundle = cls.shared / "bundle"
        result = cls.cli(
            "pack",
            "--profile",
            cls.profile,
            "--captures",
            cls.captures,
            "--output",
            cls.bundle,
            "--evidence-class",
            "synthetic",
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    @staticmethod
    def nonce(phase):
        return bytes([1 + EVIDENCE["VTPM_PHASES"].index(phase)]) * 32

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="vcase-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def test_vtpm_round_trip(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vtpm", result.stdout)
        self.assertIn("synthetic", result.stdout)
        self.assertTrue(
            result.stdout.rstrip().endswith("; synthetic state checks are unauthenticated"),
            result.stdout,
        )

    def test_host_predicted_reference_pin_immutable(self):
        path = self.subject / "genuine" / "release.pcrs"
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.rehash()
        self.assert_rejected("host-predicted reference pin differs")

    def test_guest_inventory_must_match_source_order(self):
        path = self.subject / "genuine" / "eventlog"
        lines = path.read_text().splitlines()
        # Swap the two PCR 9 entries: a valid list, but the wrong source order.
        body = body_lines(lines)
        lines[body[1]], lines[body[2]] = lines[body[2]], lines[body[1]]
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("vTPM event inventory differs")

    def test_tool_inventory_matches_build_script_manifest(self):
        script = (ROOT / "image/build-vtpm-images.sh").read_text()
        rows = [
            line for line in script.splitlines() if line.startswith("manifest = [(")
        ]
        self.assertEqual(len(rows), 1)
        names = ast.literal_eval(rows[0].split(" = ", 1)[1])
        self.assertEqual(
            [(pcr, "/proc/boot/" + name) for pcr, name in names],
            [tuple(row) for row in self.inventory],
        )

    def test_bundle_profile_must_match_caller_profile(self):
        pins = list(self.pins)
        pins[pins.index("--profile") + 1] = EVIDENCE["PROFILE"]
        pins += ["--key-fingerprint", "0011223344556677"]
        self.assert_rejected("bundle profile differs from --profile", pins=pins)
        self.assert_rejected(
            "--key-fingerprint is required for, and only valid for",
            code=2,
            pins=self.pins + ["--key-fingerprint", "0011223344556677"],
        )

    def test_quote_must_select_exactly_8_9_10(self):
        path = self.path / "bundle" / "genuine"
        live = (path / "pcrs.bin").read_bytes()
        sign_quote(
            path, self.key, bytes([7]) * 32, (8, 9), hashlib.sha256(live[:64]).digest()
        )
        self.rehash()
        self.assert_rejected("vTPM quote must select exactly SHA-256 PCRs 8/9/10")

    def test_nonced_hex_must_be_valid(self):
        (self.subject / "genuine" / "nonce.hex").write_bytes(b"not hex\n")
        self.rehash()
        self.assert_rejected("nonce must be 32 bytes encoded as lowercase hex")

    def test_swapped_guest_ak_is_rejected(self):
        path = self.subject / "genuine" / "ak.pem"
        data = bytearray(path.read_bytes())
        data[60] ^= 0xFF
        path.write_bytes(bytes(data))
        self.rehash()
        self.assert_rejected("AK pin differs")

    def test_tampered_phase_must_replay_a_changed_measurement(self):
        genuine = self.subject / "genuine"
        tampered = self.subject / "tampered"
        for name in ("eventlog", "pcrs.bin"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("tampered guest must replay a changed PCR 9 measurement")

    def test_tampered_phase_zero_signature_is_rejected(self):
        (self.subject / "tampered" / "quote.sig").write_bytes(bytes(6))
        self.rehash()
        self.assert_rejected("verify expected exit 0, got")

    def test_genuine_phase_zero_signature_is_rejected(self):
        (self.subject / "genuine" / "quote.sig").write_bytes(bytes(6))
        self.rehash()
        self.assert_rejected("verify expected exit 0, got")

    def test_tampered_phase_copied_genuine_quote_is_rejected(self):
        genuine, tampered = self.subject / "genuine", self.subject / "tampered"
        for name in ("quote.msg", "quote.sig", "nonce.hex"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_phase_copied_genuine_quote_under_its_own_nonce_is_rejected(self):
        genuine, tampered = self.subject / "genuine", self.subject / "tampered"
        for name in ("quote.msg", "quote.sig"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_phase_wrong_nonce_is_rejected(self):
        (self.subject / "tampered" / "nonce.hex").write_text("cd" * 32 + "\n", encoding="ascii")
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_phase_mismatched_log_is_rejected(self):
        # The log no longer replays to the PCRs the quote covers.
        path = self.subject / "tampered" / "eventlog"
        lines = path.read_text().splitlines()
        first = body_lines(lines)[0]
        pcr, _, name = lines[first].split(" ", 2)
        lines[first] = f"{pcr} {'0' * 64} {name}"
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("reference expected exit 0, got 1")

    def test_tampered_phase_must_fail_for_the_measured_file_only(self):
        # A genuine signed quote of a log whose PCR 9 file was not the changed one.
        path = self.path / "bundle" / "tampered"
        entries = versioned(list(self.entries), self.LOG_VERSION)
        index = next(i for i, e in enumerate(entries) if e[2] == "/proc/boot/devc-tpm")
        entries[index] = (8, hashlib.sha256(b"other tamper").digest(), "/proc/boot/devc-tpm")
        replayed = self.api["replay"](entries)
        live = replayed[8] + replayed[9] + replayed[10]
        (path / "eventlog").write_text(log(entries), encoding="ascii")
        (path / "pcrs.bin").write_bytes(live)
        sign_quote(path, self.key, self.nonce("tampered"), (8, 9, 10), hashlib.sha256(live).digest())
        self.rehash()
        self.assert_rejected("tampered rejection must be a PCR 9 release mismatch")

    def _rewrite_state_checks(self, mutate):
        shutil.rmtree(self.subject)
        shutil.copytree(self.bundle, self.subject)
        path = self.subject / EVIDENCE["VTPM_STATE_CHECKS_ARTIFACT"]
        data = json.loads(path.read_text())
        mutate(data)
        path.write_text(json.dumps(data))
        self.rehash()

    def test_each_state_check_verdict_must_be_pass(self):
        for index, name in enumerate(EVIDENCE["VTPM_STATE_CHECKS"]):
            with self.subTest(name=name):
                self._rewrite_state_checks(lambda data, i=index: data.__setitem__(
                    i, {**data[i], "verdict": "FAIL"}
                ))
                self.assert_rejected(f"state check {name} must record a PASS verdict")

    def test_state_check_names_must_match_in_order(self):
        for index, name in enumerate(EVIDENCE["VTPM_STATE_CHECKS"]):
            with self.subTest(name=name):
                self._rewrite_state_checks(lambda data, i=index: data.__setitem__(
                    i, {**data[i], "name": "not-a-check"}
                ))
                self.assert_rejected(f"state check {name} must record a PASS verdict")

    def test_missing_state_check_is_rejected(self):
        self._rewrite_state_checks(lambda data: data.pop())
        self.assert_rejected("state_checks must list exactly the Stage 2 state checks")

    def test_extra_state_check_is_rejected(self):
        self._rewrite_state_checks(lambda data: data.append(
            {"name": "extra", "verdict": "PASS", "detail": "x"}
        ))
        self.assert_rejected("state_checks must list exactly the Stage 2 state checks")

    def test_vtpm_report_json_has_three_phases_and_state_checks(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(report.read_text())
        self.assertEqual(document["evidence_level"], "L1")
        profile = document["profiles"][0]
        self.assertEqual(profile["profile"], EVIDENCE["VTPM_PROFILE"])
        phases = profile["phases"]
        self.assertEqual([p["name"] for p in phases], ["genuine", "tampered", "restored"])
        self.assertEqual([p["verdict"] for p in phases], ["PASS", "FAIL", "PASS"])
        self.assertEqual(
            phases[1]["file_diffs"],
            [{"status": "CHANGED", "pcr": 9, "path": "/proc/boot/signet-measure"}],
        )
        self.assertEqual(
            [s["name"] for s in profile["state_checks"]],
            list(EVIDENCE["VTPM_STATE_CHECKS"]),
        )


class VtpmProfileV2LogTests(VtpmProfileTests):
    """The same profile over a path-bound (v2) event log."""

    LOG_VERSION = 2

    def test_bundle_records_the_pinned_replay_format(self):
        log = (self.subject / "genuine" / "eventlog").read_text()
        self.assertTrue(log.startswith("# signet-eventlog-v2\n"))
        checks = json.loads((self.subject / "genuine" / "checks.json").read_text())
        for key in ("reference", "verify_release"):
            self.assertEqual(checks[key]["argv"][1:3], ["--log-format", "2"], key)

    def test_host_prediction_must_use_the_path_bound_extend(self):
        # The host-predicted reference of the build script, computed as it computes it.
        guest = {pcr: bytes(32) for pcr in (8, 9, 10)}
        for pcr, path in self.inventory:
            file_digest = hashlib.sha256(("vtpm " + path).encode()).digest()
            extended = hashlib.sha256(
                b"signet-file-v1\x00" + path.encode() + b"\x00" + file_digest
            ).digest()
            guest[pcr] = hashlib.sha256(guest[pcr] + extended).digest()
        self.assertEqual(guest[8] + guest[9] + guest[10], self.expected)

    def test_moving_a_file_between_paths_changes_the_replay(self):
        # Two PCR 9 entries with their digests swapped replay differently under v2.
        path = self.subject / "genuine" / "eventlog"
        lines = path.read_text().splitlines()
        body = [i for i in body_lines(lines) if lines[i].startswith("9 ")]
        first, second = (lines[i].split(" ", 2) for i in body[:2])
        lines[body[0]] = f"9 {second[1]} {first[2]}"
        lines[body[1]] = f"9 {first[1]} {second[2]}"
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("reference expected exit 0, got 1")

    def test_v2_header_must_lead_the_log(self):
        path = self.subject / "genuine" / "eventlog"
        lines = path.read_text().splitlines()
        lines.append(lines.pop(0))
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("malformed event log or quote")


class HostChainProfileTests(FormatPinTests, Base):
    profile = EVIDENCE["HOST_CHAIN_PROFILE"]
    LOG_VERSION = 1

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-hostc-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (cls.env, cls.flags, cls.commit, cls.api, cls.key, cls.public, _) = (
            repository_setup(cls.shared, cls.LOG_VERSION)
        )
        cls.inventory = list(HOST_CHAIN_INVENTORY)
        entries = versioned(
            [
                (pcr, hashlib.sha256(("host " + path).encode()).digest(), path)
                for pcr, path in cls.inventory
            ],
            cls.LOG_VERSION,
        )
        cls.entries = entries
        tampered = versioned(list(entries), cls.LOG_VERSION)
        index = next(
            i for i, e in enumerate(tampered) if e[2] == "/data/vdev-tpm-tis.so"
        )
        tampered[index] = (
            8,
            hashlib.sha256(b"tampered vdev-tpm-tis.so").digest(),
            "/data/vdev-tpm-tis.so",
        )
        cls.tampered_entries = tampered
        values = cls.api["replay"](entries)
        cls.expected = values[8] + values[9] + values[10]
        cls.ak_sha256 = digest(cls.public)
        cls.reference_sha256 = digest(cls.expected)
        cls.bind_nonce = "00" * 32
        cls.tampered_bind_nonce = "ff" * 32
        cls.guest_id = "guest-a"
        cls.guest_ak_name = "000b" + "11" * 32
        cls.guest_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.guest_public = cls.guest_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cls.guest_quote, cls.guest_quote_sig = build_guest_quote(
            cls.guest_key, bytes.fromhex(cls.guest_ak_name)
        )
        cls.bind_digest = EVIDENCE["compute_bind_digest"](
            cls.bind_nonce, cls.guest_id, cls.guest_ak_name, cls.guest_quote
        )
        cls.tampered_bind_digest = EVIDENCE["compute_bind_digest"](
            cls.tampered_bind_nonce, cls.guest_id, cls.guest_ak_name, cls.guest_quote
        )
        cls.bind_bytes = bytes.fromhex(cls.bind_digest)
        cls.tampered_bind_bytes = bytes.fromhex(cls.tampered_bind_digest)
        cls.pins = [
            "--source",
            source_of(cls.shared),
            "--commit",
            cls.commit,
            "--ak-sha256",
            cls.ak_sha256,
            "--reference-sha256",
            cls.reference_sha256,
            "--bind-nonce",
            cls.bind_nonce,
            "--tampered-bind-nonce",
            cls.tampered_bind_nonce,
            "--guest-id",
            cls.guest_id,
            "--guest-ak-name",
            cls.guest_ak_name,
            "--guest-ak-sha256",
            digest(cls.guest_public),
            "--guest-reference-sha256",
            digest(GUEST_REFERENCE),
            "--profile",
            cls.profile,
        ]

        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()

        def phase_inputs(phase, phase_entries):
            work = cls.shared / (phase + "-input")
            work.mkdir()
            replayed = cls.api["replay"](phase_entries)
            live = replayed[8] + replayed[9] + replayed[10]
            nonce_bytes = cls.bind_bytes if phase == "genuine" else cls.tampered_bind_bytes
            (work / "ak.pem").write_bytes(cls.public)
            (work / "expected.pcrs").write_bytes(cls.expected)
            (work / "eventlog").write_text(log(phase_entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(
                work, cls.key, nonce_bytes, (8, 9, 10), hashlib.sha256(live).digest()
            )
            return work

        for phase in EVIDENCE["HOST_CHAIN_PHASES"]:
            phase_entries = cls.tampered_entries if phase == "tampered" else cls.entries
            work = phase_inputs(phase, phase_entries)
            result = cls.cli(
                "capture",
                "--profile",
                cls.profile,
                "--phase",
                phase,
                "--work",
                work,
                "--output",
                cls.captures / phase,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        (cls.captures / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(cls.guest_quote)
        (cls.captures / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(cls.guest_quote_sig)
        (cls.captures / EVIDENCE["HOST_CHAIN_BIND_AK"]).write_bytes(cls.guest_public)
        (cls.captures / EVIDENCE["HOST_CHAIN_BIND_REFERENCE"]).write_bytes(GUEST_REFERENCE)
        cls.bundle = cls.shared / "bundle"
        result = cls.cli(
            "pack",
            "--profile",
            cls.profile,
            "--captures",
            cls.captures,
            "--output",
            cls.bundle,
            "--evidence-class",
            "synthetic",
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="hcase-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def test_host_chain_round_trip(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vtpm-host-chain", result.stdout)
        self.assertIn("synthetic", result.stdout)

    def test_bind_digest_must_match_the_guest_quote(self):
        # A genuinely signed guest quote, but not the one the host quotes bound.
        message, signature = build_guest_quote(
            self.guest_key, bytes.fromhex(self.guest_ak_name), nonce=bytes([9]) * 32
        )
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        self.rehash()
        self.assert_rejected(
            "genuine host quote qualifyingData differs from the recomputed bind digest"
        )

    def test_a_guest_quote_that_is_not_an_attest_is_rejected(self):
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(b"x")
        self.rehash()
        self.assert_rejected("guest bind quote is not a TPMS_ATTEST")

    def test_each_host_quote_binds_the_guest_quote_under_its_own_nonce(self):
        path = self.subject / "tampered"
        live = (path / "pcrs.bin").read_bytes()
        sign_quote(
            path, self.key, bytes.fromhex("aa" * 32), (8, 9, 10),
            hashlib.sha256(live).digest(),
        )
        self.rehash()
        self.assert_rejected(
            "tampered host quote qualifyingData differs from the recomputed bind digest"
        )

    def test_the_genuine_nonce_cannot_be_reused_for_the_tampered_host_quote(self):
        pins = list(self.pins)
        pins[pins.index("--tampered-bind-nonce") + 1] = self.bind_nonce
        result = self.cli(
            "pack", "--profile", self.profile, "--captures", self.captures,
            "--output", self.path / "reused", "--evidence-class", "synthetic", pins=pins,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("host quotes must use distinct bind nonces", result.stderr)

    def test_tampered_host_quote_copied_from_the_genuine_phase_is_rejected(self):
        genuine, tampered = self.subject / "genuine", self.subject / "tampered"
        for name in ("quote.msg", "quote.sig", "nonce.hex"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_host_quote_copied_with_its_own_log_is_rejected(self):
        genuine, tampered = self.subject / "genuine", self.subject / "tampered"
        for name in ("quote.msg", "quote.sig"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_host_quote_zero_signature_is_rejected(self):
        (self.subject / "tampered" / "quote.sig").write_bytes(bytes(6))
        self.rehash()
        self.assert_rejected("verify expected exit 0, got")

    def test_tampered_host_quote_wrong_nonce_is_rejected(self):
        (self.subject / "tampered" / "nonce.hex").write_text("cd" * 32 + "\n", encoding="ascii")
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_tampered_host_mismatched_log_is_rejected(self):
        path = self.subject / "tampered" / "eventlog"
        lines = path.read_text().splitlines()
        first = body_lines(lines)[0]
        pcr, _, name = lines[first].split(" ", 2)
        lines[first] = f"{pcr} {'0' * 64} {name}"
        path.write_text("\n".join(lines) + "\n")
        self.rehash()
        self.assert_rejected("reference expected exit 0, got 1")

    def test_guest_quote_must_be_a_real_signed_attest(self):
        for name, reason in (
            (EVIDENCE["HOST_CHAIN_BIND_SIG"], "guest bind quote signature does not verify"),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.subject)
                shutil.copytree(self.bundle, self.subject)
                (self.subject / name).write_bytes(bytes(6))
                self.rehash()
                self.assert_rejected(reason)

    def test_guest_quote_with_a_forged_signature_is_rejected(self):
        path = self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 1
        path.write_bytes(bytes(blob))
        self.rehash()
        self.assert_rejected("guest bind quote signature does not verify")

    def test_guest_quote_signed_by_another_key_is_rejected(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        message, signature = build_guest_quote(other, bytes.fromhex(self.guest_ak_name))
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        self.rehash()
        # The substituted quote changes the digest the host quotes bound as well, but the
        # key check comes first: the signature is not under the pinned guest AK.
        self.assert_rejected("guest bind quote signature does not verify")

    def test_guest_ak_must_be_the_pinned_enrolled_key(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = other.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        message, signature = build_guest_quote(other, bytes.fromhex(self.guest_ak_name))
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_AK"]).write_bytes(public)
        self.rehash()
        self.assert_rejected("guest bind AK differs from the pinned guest AK")

    def test_guest_quote_for_a_different_ak_name_is_rejected(self):
        message, signature = build_guest_quote(
            self.guest_key, bytes.fromhex("000b" + "22" * 32)
        )
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        self.rehash()
        self.assert_rejected("qualifiedSigner differs from --guest-ak-name")

    def test_copied_guest_quote_of_a_shorter_signer_is_rejected(self):
        # A guest quote whose signer name is a prefix of the pinned name.
        message, signature = build_guest_quote(self.guest_key, bytes.fromhex("000b"))
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        self.rehash()
        self.assert_rejected("qualifiedSigner differs from --guest-ak-name")

    def test_a_shifted_guest_id_and_ak_name_do_not_reproduce_the_bind_digest(self):
        compute = EVIDENCE["compute_bind_digest"]
        base = compute(self.bind_nonce, "guest-a", self.guest_ak_name, self.guest_quote)
        # The pre-framing construction hashed nonce || guest_id || ak_name with no
        # lengths, so moving "a" from the id to the name kept the digest. It must not now.
        shifted_id = compute(self.bind_nonce, "guest-", self.guest_ak_name, self.guest_quote)
        self.assertNotEqual(base, shifted_id)
        with self.assertRaises(EVIDENCE["EvidenceError"]):
            compute(self.bind_nonce, "guest-", "61" + self.guest_ak_name, self.guest_quote)
        with self.assertRaises(EVIDENCE["EvidenceError"]):
            compute(self.bind_nonce, "guest-a", self.guest_ak_name[:-2], self.guest_quote)

    def test_bind_digest_matches_the_vtpmd_known_vectors(self):
        # The same inputs and digests vtpmd's own C test (vtpmd/test-vtpmd.c) pins.
        compute = EVIDENCE["compute_bind_digest"]
        name = "000b" + "11" * 32
        self.assertEqual(
            compute("00" * 32, "guest-a", name, b"quote"),
            "d893e6122a80cf4b76a23f7e1516f3c6ea3303c1502bd912e01de70272907efe",
        )
        self.assertEqual(
            compute("ff" * 32, "guest-a", name, b"quote"),
            "9ebe6e0af82c1dc917460d155fb15e0f17b3a891098157dc087e05ad859ba221",
        )
        self.assertEqual(
            compute("00" * 32, "guest-", name, b"quote"),
            "3b9512258c15849df1210e657b36a4f39f894879982fef0346993ac0489e96b8",
        )

    def test_shifted_guest_id_pin_is_rejected(self):
        pins = list(self.pins)
        pins[pins.index("--guest-id") + 1] = "guest-"
        self.assert_rejected("manifest host-chain bind pin differs from external pin", pins=pins)

    def test_shifted_guest_ak_name_pin_is_a_usage_error(self):
        pins = list(self.pins)
        pins[pins.index("--guest-ak-name") + 1] = "61" + self.guest_ak_name
        self.assert_rejected("--guest-ak-name must be a 34-byte SHA-256 TPM2B_NAME", code=2, pins=pins)

    def test_tampered_host_must_replay_a_changed_measurement(self):
        genuine = self.subject / "genuine"
        tampered = self.subject / "tampered"
        for name in ("eventlog", "pcrs.bin", "quote.msg", "quote.sig", "nonce.hex"):
            (tampered / name).write_bytes((genuine / name).read_bytes())
        self.rehash()
        self.assert_rejected("tampered host must replay a changed measurement")

    def test_host_tamper_must_be_only_vdev_tpm_tis(self):
        # A tampered phase that changes a different PCR 8 file instead of
        # /data/vdev-tpm-tis.so must be rejected when the whole bundle is verified.
        captures = self.path / "captures"
        captures.mkdir()
        for phase in EVIDENCE["HOST_CHAIN_PHASES"]:
            if phase == "tampered":
                entries = versioned(list(self.entries), self.LOG_VERSION)
                index = next(
                    i for i, e in enumerate(entries) if e[2] == "/data/vtpmd"
                )
                entries[index] = (
                    8,
                    hashlib.sha256(b"tampered vtpmd").digest(),
                    "/data/vtpmd",
                )
            else:
                entries = versioned(list(self.entries), self.LOG_VERSION)
            replayed = self.api["replay"](entries)
            live = replayed[8] + replayed[9] + replayed[10]
            work = self.path / (phase + "-input")
            work.mkdir()
            (work / "ak.pem").write_bytes(self.public)
            (work / "expected.pcrs").write_bytes(self.expected)
            (work / "eventlog").write_text(log(entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(
                work, self.key,
                self.bind_bytes if phase == "genuine" else self.tampered_bind_bytes,
                (8, 9, 10), hashlib.sha256(live).digest(),
            )
            captured = self.cli(
                "capture", "--profile", self.profile, "--phase", phase,
                "--work", work, "--output", captures / phase,
            )
            if captured.returncode:
                raise AssertionError(captured.stderr)
        (captures / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(self.guest_quote)
        (captures / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(self.guest_quote_sig)
        (captures / EVIDENCE["HOST_CHAIN_BIND_AK"]).write_bytes(self.guest_public)
        (captures / EVIDENCE["HOST_CHAIN_BIND_REFERENCE"]).write_bytes(GUEST_REFERENCE)
        bundle = self.path / "wrong-tamper-bundle"
        packed = self.cli(
            "pack", "--profile", self.profile, "--captures", captures,
            "--output", bundle, "--evidence-class", "synthetic",
        )
        self.assertEqual(packed.returncode, 1, packed.stdout + packed.stderr)
        self.assertIn(
            "host tamper must change only the PCR 8 vdev-tpm-tis.so measurement",
            packed.stderr,
        )

    def test_bind_pins_required_and_only_for_host_chain(self):
        names = ("--bind-nonce", "--tampered-bind-nonce", "--guest-id",
                 "--guest-ak-name", "--guest-ak-sha256", "--guest-reference-sha256")
        base = list(self.pins)
        for name in names:
            at = base.index(name)
            del base[at : at + 2]
        reason = "are required for, and only valid for, the host-chain profile"
        self.assert_rejected(reason, code=2, pins=base)
        vtpm_pins = list(base)
        vtpm_pins[vtpm_pins.index("--profile") + 1] = EVIDENCE["VTPM_PROFILE"]
        self.assert_rejected(
            reason,
            code=2,
            pins=vtpm_pins + ["--bind-nonce", "00" * 32, "--tampered-bind-nonce", "ff" * 32,
                              "--guest-id", "guest-a",
                              "--guest-ak-name", "000b" + "11" * 32,
                              "--guest-ak-sha256", "22" * 32,
                              "--guest-reference-sha256", "33" * 32],
        )
        for name in names:
            with self.subTest(missing=name):
                pins = list(self.pins)
                at = pins.index(name)
                del pins[at : at + 2]
                self.assert_rejected(reason, code=2, pins=pins)

    def test_a_single_stray_bind_pin_is_rejected_on_other_profiles(self):
        stray = {
            "--bind-nonce": "00" * 32,
            "--tampered-bind-nonce": "ff" * 32,
            "--guest-id": "guest-a",
            "--guest-ak-name": "000b" + "11" * 32,
            "--guest-ak-sha256": "22" * 32,
            "--guest-reference-sha256": "33" * 32,
        }
        base = list(self.pins)
        for name in stray:
            at = base.index(name)
            del base[at : at + 2]
        base[base.index("--profile") + 1] = EVIDENCE["VTPM_PROFILE"]
        for name, value in stray.items():
            with self.subTest(stray=name):
                self.assert_rejected(
                    "only valid for, the host-chain profile",
                    code=2,
                    pins=base + [name, value],
                )

    def test_a_stray_guest_b_pin_is_rejected_outside_the_two_guest_profile(self):
        for name in ("--guest-b-ak-sha256", "--guest-b-reference-sha256"):
            with self.subTest(stray=name):
                self.assert_rejected(
                    "only valid for, the two-guest profile",
                    code=2,
                    pins=list(self.pins) + [name, "44" * 32],
                )

    def test_host_and_guest_pins_must_differ(self):
        for host_name, guest_name, reason in (
            ("--ak-sha256", "--guest-ak-sha256",
             "the host AK pin and the guest AK pin must differ"),
            ("--reference-sha256", "--guest-reference-sha256",
             "the host reference pin and the guest reference pin must differ"),
        ):
            with self.subTest(pin=guest_name):
                pins = list(self.pins)
                pins[pins.index(guest_name) + 1] = pins[pins.index(host_name) + 1]
                self.assert_rejected(reason, code=2, pins=pins)

    def replace_guest_quote(self, **options):
        message, signature = build_guest_quote(
            self.guest_key, bytes.fromhex(self.guest_ak_name), **options
        )
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_ARTIFACT"]).write_bytes(message)
        (self.subject / EVIDENCE["HOST_CHAIN_BIND_SIG"]).write_bytes(signature)
        self.rehash()

    def test_a_signed_attest_of_another_type_is_not_a_guest_quote(self):
        # TPM_ST_ATTEST_TIME, validly signed by the guest AK.
        self.replace_guest_quote(attest_type=0x8019)
        self.assert_rejected("guest bind quote is not a well-formed PCR quote")

    def test_a_guest_quote_of_other_pcrs_is_rejected(self):
        for selected in ((8, 9), (8, 9, 10, 11)):
            with self.subTest(selected=selected):
                self.replace_guest_quote(selected=selected)
                self.assert_rejected(
                    "guest bind quote must select exactly SHA-256 PCRs 8/9/10"
                )

    def test_a_guest_quote_with_a_noncanonical_bitmap_is_rejected(self):
        self.replace_guest_quote(bitmap_size=4)
        self.assert_rejected("guest bind quote must use an exact three-byte PCR 8/9/10 bitmap")

    def test_a_guest_quote_with_trailing_bytes_is_rejected(self):
        self.replace_guest_quote(trailing=b"\x00")
        self.assert_rejected("guest bind quote is not a well-formed PCR quote")

    def test_a_guest_quote_with_a_short_nonce_is_rejected(self):
        self.replace_guest_quote(nonce=bytes(16))
        self.assert_rejected("guest bind quote nonce must be 32 bytes")

    def test_a_guest_quote_of_a_tampered_guest_is_rejected(self):
        # Validly signed by the guest AK with the pinned signer name, but a quote of other
        # PCR values than the pinned genuine guest reference.
        tampered = hashlib.sha256(GUEST_REFERENCE + b"tampered").digest()
        self.replace_guest_quote(pcr_digest=tampered)
        self.assert_rejected("not a quote of the genuine guest state")

    def test_the_guest_reference_must_be_the_pinned_one(self):
        reference = self.subject / EVIDENCE["HOST_CHAIN_BIND_REFERENCE"]
        reference.write_bytes(GUEST_REFERENCE[:-1] + b"\x00")
        self.rehash()
        self.assert_rejected("guest bind reference differs from the pinned guest reference")

    def test_host_chain_report_defaults_to_l2_and_rejects_another_level(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(report.read_text())["evidence_level"], "L2")
        for level in ("L1", "L3"):
            other = self.path / f"other-{level}.json"
            result = self.cli("verify", self.subject, "--json", other, "--evidence-level", level)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match profile", result.stderr)
            self.assertFalse(other.exists())

    def test_host_chain_report_json(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report, "--evidence-level",
                          "L2")
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(report.read_text())
        self.assertEqual(document["evidence_level"], "L2")
        profile = document["profiles"][0]
        self.assertEqual(profile["profile"], EVIDENCE["HOST_CHAIN_PROFILE"])
        phases = profile["phases"]
        self.assertEqual([p["name"] for p in phases], ["genuine", "tampered"])
        self.assertEqual([p["verdict"] for p in phases], ["PASS", "FAIL"])
        self.assertEqual(
            phases[1]["file_diffs"],
            [{"status": "CHANGED", "pcr": 8, "path": "/data/vdev-tpm-tis.so"}],
        )


class HostChainProfileV2LogTests(HostChainProfileTests):
    """The same profile over a path-bound (v2) event log."""

    LOG_VERSION = 2


class TwoGuestProfileTests(FormatPinTests, Base):
    profile = EVIDENCE["TWO_GUEST_PROFILE"]
    LOG_VERSION = 1

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-twog-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (cls.env, cls.flags, cls.commit, cls.api, cls.key, cls.public, _) = (
            repository_setup(cls.shared, cls.LOG_VERSION)
        )
        cls.inventory = [
            tuple(row)
            for row in EVIDENCE["source_vtpm_inventory"](
                source_of(cls.shared), cls.commit, cls.flags
            )
        ]
        a_entries = versioned(
            [
                (pcr, hashlib.sha256(("vtpm " + path).encode()).digest(), path)
                for pcr, path in cls.inventory
            ],
            cls.LOG_VERSION,
        )
        b_entries = versioned(
            [
                (pcr, hashlib.sha256(("guest-b " + path).encode()).digest(), path)
                for pcr, path in cls.inventory
            ],
            cls.LOG_VERSION,
        )
        cls.a_entries = a_entries
        cls.b_entries = b_entries
        cls.key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_b = cls.key_b.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        a_values = cls.api["replay"](a_entries)
        b_values = cls.api["replay"](b_entries)
        cls.expected = a_values[8] + a_values[9] + a_values[10]
        cls.expected_b = b_values[8] + b_values[9] + b_values[10]
        cls.ak_sha256 = digest(cls.public)
        cls.reference_sha256 = digest(cls.expected)
        cls.guest_b_ak_sha256 = digest(cls.public_b)
        cls.guest_b_reference_sha256 = digest(cls.expected_b)
        cls.pins = [
            "--source", source_of(cls.shared), "--commit", cls.commit,
            "--ak-sha256", cls.ak_sha256, "--reference-sha256", cls.reference_sha256,
            "--guest-b-ak-sha256", cls.guest_b_ak_sha256,
            "--guest-b-reference-sha256", cls.guest_b_reference_sha256,
            "--profile", cls.profile,
        ]

        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()

        def channel_inputs(guest, entries, key, public, expected, nonce):
            work = cls.shared / (guest + "-input")
            work.mkdir()
            replayed = cls.api["replay"](entries)
            live = replayed[8] + replayed[9] + replayed[10]
            (work / "ak.pem").write_bytes(public)
            (work / "expected.pcrs").write_bytes(expected)
            (work / "eventlog").write_text(log(entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(work, key, nonce, (8, 9, 10), hashlib.sha256(live).digest())
            return work

        channels = (
            ("guest-a", a_entries, cls.key, cls.public, cls.expected, bytes([1]) * 32),
            ("guest-b", b_entries, cls.key_b, cls.public_b, cls.expected_b,
             bytes([2]) * 32),
        )
        for guest, entries, key, public, expected, nonce in channels:
            work = channel_inputs(guest, entries, key, public, expected, nonce)
            result = cls.cli(
                "capture", "--profile", cls.profile, "--phase", guest,
                "--work", work, "--output", cls.captures / guest,
            )
            if result.returncode:
                raise AssertionError(result.stderr)
        cls.bundle = cls.shared / "bundle"
        result = cls.cli(
            "pack", "--profile", cls.profile, "--captures", cls.captures,
            "--output", cls.bundle, "--evidence-class", "synthetic",
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.key = None
        cls.key_b = None
        cls.suite.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="tgcase-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def test_two_guest_script_writes_pins_that_rerun_the_check(self):
        work = self.path / "work"
        for guest in ("guest-a", "guest-b"):
            shutil.copytree(self.shared / (guest + "-input"), work / "l3" / guest)
        env = dict(self.env)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        script = ROOT / "host/verify-two-guest.sh"
        result = subprocess.run(
            ["bash", str(script), source_of(self.shared), self.commit, str(work)],
            capture_output=True, text=True, timeout=300, env=env,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        pins = work / "l3/pins.txt"
        lines = pins.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertNotIn("--source", lines[0])
        rerun = subprocess.run(
            ["bash", "-c", 'python3 -I "$0" verify "$1" --source "$2" $(head -n 1 "$3")',
             str(ROOT / "host/verify_evidence.py"), str(work / "l3/bundle"),
             source_of(self.shared), str(pins)],
            capture_output=True, text=True, timeout=300, env=env,
        )
        self.assertEqual(rerun.returncode, 0, rerun.stdout + rerun.stderr)

    def test_two_guest_round_trip(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("two-guest", result.stdout)
        self.assertIn("synthetic", result.stdout)

    def _rebuild_bundle(self, guest_b_public=None, guest_b_key=None,
                        guest_b_entries=None, guest_b_nonce=None,
                        guest_b_ak_sha=None, guest_b_ref_sha=None):
        """Rebuild the two-guest bundle with a possibly-shared guest-b attribute."""
        guest_b_public = self.public_b if guest_b_public is None else guest_b_public
        guest_b_key = self.key_b if guest_b_key is None else guest_b_key
        guest_b_entries = self.b_entries if guest_b_entries is None else guest_b_entries
        guest_b_nonce = bytes([2]) * 32 if guest_b_nonce is None else guest_b_nonce
        guest_b_ak_sha = (self.guest_b_ak_sha256 if guest_b_ak_sha is None
                          else guest_b_ak_sha)
        guest_b_ref_sha = (self.guest_b_reference_sha256 if guest_b_ref_sha is None
                           else guest_b_ref_sha)
        pins = [
            "--source", source_of(self.shared), "--commit", self.commit,
            "--ak-sha256", self.ak_sha256, "--reference-sha256", self.reference_sha256,
            "--guest-b-ak-sha256", guest_b_ak_sha,
            "--guest-b-reference-sha256", guest_b_ref_sha,
            "--profile", self.profile,
        ]

        def inputs(entries, key, public, expected, nonce):
            replayed = self.api["replay"](entries)
            live = replayed[8] + replayed[9] + replayed[10]
            work = self.path / ("input-" + str(len(list(self.path.glob("input-*")))))
            work.mkdir()
            (work / "ak.pem").write_bytes(public)
            (work / "expected.pcrs").write_bytes(expected)
            (work / "eventlog").write_text(log(entries), encoding="ascii")
            (work / "pcrs.bin").write_bytes(live)
            sign_quote(work, key, nonce, (8, 9, 10), hashlib.sha256(live).digest())
            return work

        b_values = self.api["replay"](guest_b_entries)
        b_expected = b_values[8] + b_values[9] + b_values[10]
        captures = self.path / "captures"
        captures.mkdir()
        for guest, entries, key, public, expected, nonce in (
            ("guest-a", self.a_entries, self.key, self.public,
             self.expected, bytes([1]) * 32),
            ("guest-b", guest_b_entries, guest_b_key, guest_b_public,
             b_expected, guest_b_nonce),
        ):
            work = inputs(entries, key, public, expected, nonce)
            result = self.cli("capture", "--profile", self.profile, "--phase", guest,
                              "--work", work, "--output", captures / guest, pins=pins)
            if result.returncode:
                raise AssertionError(result.stderr)
        bundle = self.path / "rebuilt-bundle"
        return self.cli("pack", "--profile", self.profile, "--captures", captures,
                        "--output", bundle, "--evidence-class", "synthetic",
                        pins=pins)

    def test_guest_b_pins_must_be_lowercase_hex(self):
        for name in ("--guest-b-ak-sha256", "--guest-b-reference-sha256"):
            for bad in ("zz" * 32, "AB" * 32, "ab" * 31):
                with self.subTest(pin=name, value=bad[:6]):
                    pins = list(self.pins)
                    pins[pins.index(name) + 1] = bad
                    self.assert_rejected(
                        "must be exactly 64 lowercase hex characters",
                        code=2,
                        pins=pins,
                    )

    def test_guests_must_use_distinct_attestation_keys(self):
        packed = self._rebuild_bundle(
            guest_b_public=self.public, guest_b_key=self.key,
            guest_b_ak_sha=self.ak_sha256,
        )
        self.assertEqual(packed.returncode, 1, packed.stdout + packed.stderr)
        self.assertIn("two guests must use distinct attestation keys", packed.stderr)

    def test_guests_must_use_distinct_nonces(self):
        packed = self._rebuild_bundle(guest_b_nonce=bytes([1]) * 32)
        self.assertEqual(packed.returncode, 1, packed.stdout + packed.stderr)
        self.assertIn("two guests must use distinct nonces", packed.stderr)

    def test_guests_must_measure_distinct_references(self):
        packed = self._rebuild_bundle(
            guest_b_entries=self.a_entries, guest_b_ref_sha=self.reference_sha256,
        )
        self.assertEqual(packed.returncode, 1, packed.stdout + packed.stderr)
        self.assertIn("two guests must measure distinct references", packed.stderr)

    def test_a_guest_with_a_zero_signature_is_rejected(self):
        for guest in ("guest-a", "guest-b"):
            with self.subTest(guest=guest):
                shutil.rmtree(self.subject)
                shutil.copytree(self.bundle, self.subject)
                (self.subject / guest / "quote.sig").write_bytes(bytes(6))
                self.rehash()
                self.assert_rejected("verify expected exit 0, got")

    def test_a_guest_quote_copied_from_the_other_guest_is_rejected(self):
        for name in ("quote.msg", "quote.sig", "nonce.hex"):
            (self.subject / "guest-b" / name).write_bytes(
                (self.subject / "guest-a" / name).read_bytes()
            )
        self.rehash()
        self.assert_rejected("verify expected exit 0, got 1")

    def test_two_guest_report_defaults_to_l3_and_rejects_another_level(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(report.read_text())["evidence_level"], "L3")
        for level in ("L1", "L2"):
            other = self.path / f"other-{level}.json"
            result = self.cli("verify", self.subject, "--json", other, "--evidence-level", level)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match profile", result.stderr)
            self.assertFalse(other.exists())

    def test_two_guest_report_json(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report,
                          "--evidence-level", "L3")
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(report.read_text())
        self.assertEqual(document["evidence_level"], "L3")
        profile = document["profiles"][0]
        self.assertEqual(profile["profile"], EVIDENCE["TWO_GUEST_PROFILE"])
        phases = profile["phases"]
        self.assertEqual([p["name"] for p in phases], ["guest-a", "guest-b"])
        self.assertEqual([p["verdict"] for p in phases], ["PASS", "PASS"])


class TwoGuestProfileV2LogTests(TwoGuestProfileTests):
    """The same profile over a path-bound (v2) event log."""

    LOG_VERSION = 2


if __name__ == "__main__":
    unittest.main()

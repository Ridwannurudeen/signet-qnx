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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "host/verify_evidence.py"
VERIFIER = ROOT / "host/signet-verify"
EVIDENCE = runpy.run_path(str(TOOL))
VERIFY_API = runpy.run_path(str(VERIFIER))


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


def log(entries):
    header = "# signet-eventlog-v2\n" if getattr(entries, "version", 1) == 2 else ""
    return header + "".join(f"{p} {value.hex()} {path}\n" for p, value, path in entries)


def versioned(api, items, version):
    """The entries as the pinned verifier's event log type, in the given format."""
    entries = api["EventLog"](items)
    entries.version = version
    return entries


def measurement_lines(text):
    """The measurement lines of an event log, without the version header."""
    return [line for line in text.splitlines() if not line.startswith("#")]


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


def repository_setup(scratch):
    """Shared Git/keyrol setup. Returns the data both profiles need."""
    env = os.environ.copy()
    for key in ("TEMP", "TMP", "TMPDIR"):
        env[key] = str(scratch)
    flags = EVIDENCE["qualify_git"](scratch)
    commit = EVIDENCE["git"](ROOT, "rev-parse", "HEAD", flags=flags).decode().strip()
    verifier = EVIDENCE["git"](
        ROOT, "show", commit + ":host/signet-verify", flags=flags
    )
    (scratch / "signet-verify").write_bytes(verifier)
    api = runpy.run_path(str(scratch / "signet-verify"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    measure_list = EVIDENCE["git"](
        ROOT, "show", commit + ":image/etc/signet/measure.list", flags=flags
    ).decode()
    pcr9_paths = [
        line.split()[1] for line in measure_list.splitlines() if line.startswith("9 ")
    ]
    return env, flags, commit, api, key, public, pcr9_paths


class Base(unittest.TestCase):
    profile = None
    log_version = 1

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


class FirmwareProfileTests(Base):
    profile = EVIDENCE["FIRMWARE_PROFILE"]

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
        ) = repository_setup(cls.shared)
        entries = (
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
            ]
        )
        cls.entries = entries = versioned(cls.api, entries, cls.log_version)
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
            str(ROOT),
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
        if self.log_version == 2:
            # The path is part of the extended value, so the replay already disagrees.
            reasons["path"] = reasons["digest"]
        path = self.subject / "genuine" / "eventlog"
        original = path.read_bytes()
        for mutation in ("digest", "path"):
            with self.subTest(mutation=mutation):
                lines = original.decode("ascii").splitlines()
                first = next(i for i, line in enumerate(lines) if not line.startswith("#"))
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
        for flag in ("--efi-authenticode-sha256", "--key-fingerprint"):
            with self.subTest(flag=flag):
                pins = list(self.pins)
                del pins[pins.index(flag) : pins.index(flag) + 2]
                self.assert_rejected(flag + " is required", code=2, pins=pins)


class VtpmProfileTests(Base):
    profile = EVIDENCE["VTPM_PROFILE"]

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-vtpm-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        (cls.env, cls.flags, cls.commit, cls.api, cls.key, cls.public, _) = (
            repository_setup(cls.shared)
        )
        cls.inventory = list(EVIDENCE["VTPM_INVENTORY"])
        entries = [
            (pcr, hashlib.sha256(("vtpm " + path).encode()).digest(), path)
            for pcr, path in cls.inventory
        ]
        cls.entries = entries = versioned(cls.api, entries, cls.log_version)
        values = cls.api["replay"](entries)
        cls.expected = values[8] + values[9] + values[10]
        cls.ak_sha256 = digest(cls.public)
        cls.reference_sha256 = digest(cls.expected)
        cls.pins = [
            "--source",
            str(ROOT),
            "--commit",
            cls.commit,
            "--ak-sha256",
            cls.ak_sha256,
            "--reference-sha256",
            cls.reference_sha256,
            "--profile",
            cls.profile,
        ]

        work = cls.shared / "genuine-input"
        work.mkdir()
        (work / "ak.pem").write_bytes(cls.public)
        (work / "expected.pcrs").write_bytes(cls.expected)
        (work / "eventlog").write_text(log(cls.entries), encoding="ascii")
        (work / "pcrs.bin").write_bytes(cls.expected)
        sign_quote(
            work,
            cls.key,
            bytes([7]) * 32,
            (8, 9, 10),
            hashlib.sha256(cls.expected).digest(),
        )

        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()
        result = cls.cli(
            "capture",
            "--profile",
            cls.profile,
            "--phase",
            "genuine",
            "--work",
            work,
            "--output",
            cls.captures / "genuine",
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
            result.stdout.rstrip().endswith("; no gate observations are recorded"),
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
        header = [line for line in lines if line.startswith("#")]
        lines = measurement_lines(path.read_text())
        # Swap the two PCR 9 entries: a valid list, but the wrong source order.
        lines[1], lines[2] = lines[2], lines[1]
        path.write_text("\n".join(header + lines) + "\n")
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
            list(EVIDENCE["VTPM_INVENTORY"]),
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


class FirmwareProfileV2Tests(FirmwareProfileTests):
    """The firmware-root suite again, with path-bound (version 2) event logs."""

    log_version = 2

    def test_bundle_declares_and_pins_the_log_format(self):
        log = (self.subject / "genuine" / "eventlog").read_text()
        self.assertTrue(log.startswith("# signet-eventlog-v2\n"))
        checks = json.loads((self.subject / "genuine" / "checks.json").read_text())
        for key in ("reference", "verify_release"):
            self.assertEqual(checks[key]["argv"][1:3], ["--log-format", "2"], key)

    def test_stripping_the_header_cannot_downgrade_the_replay(self):
        for phase in EVIDENCE["FIRMWARE_PHASES"]:
            path = self.subject / phase / "eventlog"
            path.write_text("\n".join(measurement_lines(path.read_text())) + "\n")
        self.rehash()
        self.assert_rejected("reference expected exit 0, got 1")


class VtpmProfileV2Tests(VtpmProfileTests):
    """The vTPM suite again, with path-bound (version 2) event logs."""

    log_version = 2

    def test_bundle_declares_and_pins_the_log_format(self):
        log = (self.subject / "genuine" / "eventlog").read_text()
        self.assertTrue(log.startswith("# signet-eventlog-v2\n"))
        checks = json.loads((self.subject / "genuine" / "checks.json").read_text())
        for key in ("reference", "verify_release"):
            self.assertEqual(checks[key]["argv"][1:3], ["--log-format", "2"], key)

    def test_host_prediction_must_use_the_path_bound_extend(self):
        # The host-predicted reference of the build script, computed as it computes it.
        guest = {
            pcr: bytes(32) for pcr in (8, 9, 10)
        }
        for pcr, path in self.inventory:
            file_digest = hashlib.sha256(("vtpm " + path).encode()).digest()
            extended = hashlib.sha256(
                b"signet-file-v1\x00" + path.encode() + b"\x00" + file_digest
            ).digest()
            guest[pcr] = hashlib.sha256(guest[pcr] + extended).digest()
        self.assertEqual(guest[8] + guest[9] + guest[10], self.expected)

    def test_stripping_the_header_cannot_downgrade_the_replay(self):
        path = self.subject / "genuine" / "eventlog"
        path.write_text("\n".join(measurement_lines(path.read_text())) + "\n")
        self.rehash()
        self.assert_rejected("reference expected exit 0, got 1")


if __name__ == "__main__":
    unittest.main()

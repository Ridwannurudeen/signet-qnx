"""Synthetic host-only evidence tests. No fixture is a guest run or recorded evidence."""

import hashlib
import io
import ctypes
import errno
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
from unittest import mock

from evidence_source import pinned_source
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "host/verify_evidence.py"
EVIDENCE = runpy.run_path(str(TOOL))


def digest(data):
    return hashlib.sha256(data).hexdigest()


class GitOfflineTests(unittest.TestCase):
    def setUp(self):
        (ROOT / "build").mkdir(exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(
            prefix="git-offline-", dir=ROOT / "build"
        )
        self.path = Path(self.scratch.name)

    def tearDown(self):
        self.scratch.cleanup()

    def test_git_source_read_explicit_environment(self):
        with mock.patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, stdout=b"synthetic", stderr=b""
            ),
        ) as run:
            EVIDENCE["git"](self.path, "cat-file", "blob", "1" * 40)
        self.assertEqual(
            run.call_args.kwargs.get("env", {}).get("GIT_NO_LAZY_FETCH"), "1"
        )
        self.assertIn("--no-replace-objects", run.call_args.args[0])

    def probe(self, protected):
        env = EVIDENCE["git_environment"]()
        if not protected:
            # This unprotected control is test-only. All transports remain denied.
            del env["GIT_NO_LAZY_FETCH"]
        env["GIT_TRACE2_EVENT"] = "1"
        repository = self.path / ("protected.git" if protected else "control.git")
        subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "init",
                "--bare",
                "--template=",
                str(repository),
            ],
            env=env,
            capture_output=True,
            check=True,
            timeout=30,
        )
        remote = self.path / "nonexistent-local-remote"
        self.assertFalse(remote.exists())
        result = subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "-C",
                str(repository),
                "-c",
                "core.repositoryformatversion=1",
                "-c",
                "extensions.partialClone=probe",
                "-c",
                "remote.probe.promisor=true",
                "-c",
                "remote.probe.url=" + str(remote),
                "cat-file",
                "-e",
                "1" * 40,
            ],
            env=env,
            capture_output=True,
            timeout=30,
        )
        events = [
            json.loads(line)
            for line in result.stderr.splitlines()
            if line.startswith(b"{")
        ]
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(
            any(
                e.get("event") == "cmd_name" and e.get("name") == "cat-file"
                for e in events
            )
        )
        return result, events

    def test_git_inert_unprotected_control_and_protected_zero_children(self):
        control, events = self.probe(False)
        children = [e for e in events if e.get("event") == "child_start"]
        self.assertTrue(
            any("fetch" in e.get("argv", []) for e in children), control.stderr
        )
        self.assertIn(b"transport 'file' not allowed", control.stderr)
        self.assertTrue(all("fetch" in e.get("argv", []) for e in children), children)
        protected, events = self.probe(True)
        self.assertFalse(
            any(e.get("event") == "child_start" for e in events), protected.stderr
        )
        # Backports reach fetch_objects and warn; modern Git can stop earlier.
        self.assertNotIn(b"transport 'file' not allowed", protected.stderr)

    def test_git_actual_runtime_qualification_and_available_object(self):
        flags = EVIDENCE["qualify_git"](self.path)
        self.assertIn("--no-replace-objects", flags)
        repository = self.path / "available.git"
        env = EVIDENCE["git_environment"]()
        subprocess.run(
            ["git", *flags, "init", "--bare", "--template=", str(repository)],
            env=env,
            capture_output=True,
            check=True,
            timeout=30,
        )
        data = b"synthetic available pinned object\n"
        oid = (
            subprocess.run(
                ["git", *flags, "-C", str(repository), "hash-object", "-w", "--stdin"],
                input=data,
                env=env,
                capture_output=True,
                check=True,
                timeout=30,
            )
            .stdout.decode()
            .strip()
        )
        self.assertEqual(
            EVIDENCE["git"](repository, "cat-file", "blob", oid, flags=flags), data
        )

    def test_git_sterile_environment_removes_inherited_git_controls(self):
        poison = {
            "GIT_DIR": "forbidden",
            "GIT_WORK_TREE": "forbidden",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "include.path",
            "GIT_CONFIG_VALUE_0": "forbidden",
            "GIT_OBJECT_DIRECTORY": "forbidden",
            "GIT_NO_LAZY_FETCH": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_TRACE2_EVENT": "forbidden",
        }
        with mock.patch.dict(os.environ, poison):
            env = EVIDENCE["git_environment"]()
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_SYSTEM"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["LC_ALL"], "C")
        for key in poison.keys() - {"GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL"}:
            self.assertNotIn(key, env)

    def qualification(self, transform=None):
        run = subprocess.run
        lookups = []

        def flagless(command, **kwargs):
            self.assertNotIn(str(self.path / "supplied-source"), command)
            env = kwargs["env"]
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertIn("--no-replace-objects", command)
            if "version" in command:
                return subprocess.CompletedProcess(
                    command, 129, b"", b"unknown option: --no-lazy-fetch\n"
                )
            if "cat-file" not in command:
                return run(command, **kwargs)
            lookups.append(command)
            events = [
                {"event": "start", "sid": "synthetic", "argv": command},
                {"event": "cmd_name", "sid": "synthetic", "name": "cat-file"},
                {"event": "exit", "sid": "synthetic", "code": 1},
            ]
            stderr = (
                b"warning: lazy fetching disabled; some objects may not be available\n"
            )
            stderr += b"\n".join(json.dumps(e).encode() for e in events)
            result = subprocess.CompletedProcess(command, 1, b"", stderr)
            return transform(result) if transform else result

        with mock.patch("subprocess.run", side_effect=flagless):
            flags = EVIDENCE["qualify_git"](self.path)
        self.assertEqual(len(lookups), 1)
        return flags

    def test_git_flagless_qualification_requires_conclusive_trace(self):
        self.assertEqual(self.qualification(), ("--no-replace-objects",))
        for bad in (
            b"",
            b"warning: lazy fetching disabled; some objects may not be available\n",
            b"{malformed",
            b"{}\n",
            b"[]\n",
        ):
            with self.subTest(trace=bad):
                with self.assertRaises(OSError):
                    self.qualification(
                        lambda r: subprocess.CompletedProcess(r.args, 1, b"", bad)
                    )

    def test_git_flagless_qualification_rejects_children_success_and_incomplete_trace(
        self,
    ):
        def alter(result, change):
            warning, *lines = result.stderr.splitlines()
            events = [json.loads(line) for line in lines]
            code, output, warning, events = change(
                result.returncode, result.stdout, warning, events
            )
            return subprocess.CompletedProcess(
                result.args,
                code,
                output,
                warning + b"\n" + b"\n".join(json.dumps(e).encode() for e in events),
            )

        changes = [
            lambda c, o, w, e: (0, o, w, e),
            lambda c, o, w, e: (c, b"unexpected", w, e),
            lambda c, o, w, e: (c, o, b"", e),
            lambda c, o, w, e: (c, o, w, e[:-1]),
            lambda c, o, w, e: (c, o, w, e[1:]),
            lambda c, o, w, e: (
                c,
                o,
                w,
                [dict(x, name="version") if x["event"] == "cmd_name" else x for x in e],
            ),
            lambda c, o, w, e: (
                c,
                o,
                w,
                [dict(x, sid="other") if x["event"] == "exit" else x for x in e],
            ),
            lambda c, o, w, e: (
                c,
                o,
                w,
                e + [{"event": "child_start", "argv": ["git", "fetch"]}],
            ),
            lambda c, o, w, e: (
                c,
                o,
                w,
                e + [{"event": "child_start", "argv": ["git-remote-file"]}],
            ),
        ]
        for i, change in enumerate(changes):
            with self.subTest(change=i), self.assertRaises(OSError):
                self.qualification(lambda r: alter(r, change))

    def test_git_failed_qualification_precedes_supplied_source_access(self):
        argv = [
            str(TOOL),
            "verify",
            str(self.path / "bundle"),
            "--source",
            str(self.path / "supplied-source"),
            "--commit",
            "1" * 40,
            "--ak-sha256",
            "2" * 64,
            "--reference-sha256",
            "3" * 64,
            "--key-fingerprint",
            "4" * 16,
            "--profile",
            EVIDENCE["PROFILE"],
        ]
        for mode in ("unsupported", "inconclusive-probe"):
            commands = []

            def unsupported(command, **kwargs):
                commands.append(command)
                if mode == "unsupported":
                    return subprocess.CompletedProcess(
                        command, 129, b"", b"unsupported runtime"
                    )
                if "version" in command:
                    return subprocess.CompletedProcess(
                        command, 129, b"", b"unknown option: --no-lazy-fetch\n"
                    )
                if "init" in command:
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                return subprocess.CompletedProcess(
                    command, 1, b"", b"inconclusive trace"
                )

            with (
                self.subTest(mode=mode),
                mock.patch.object(sys, "argv", argv),
                mock.patch("subprocess.run", side_effect=unsupported),
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
            ):
                code = EVIDENCE["main"]()
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", stderr.getvalue())
                self.assertTrue(commands)
                self.assertFalse(
                    any(str(self.path / "supplied-source") in c for c in commands),
                    commands,
                )


class EvidenceTests(unittest.TestCase):
    log_version = 1

    @property
    def verify_format(self):
        return ["--log-format", "2"] if self.log_version == 2 else []

    @classmethod
    def setUpClass(cls):
        scratch = ROOT / "build"
        scratch.mkdir(exist_ok=True)
        cls.suite = tempfile.TemporaryDirectory(prefix="evidence-base-", dir=scratch)
        cls.shared = Path(cls.suite.name)
        cls.env = os.environ.copy()
        for key in ("TEMP", "TMP", "TMPDIR"):
            cls.env[key] = str(cls.shared)
        cls.git_env = EVIDENCE["git_environment"]()
        cls.flags = EVIDENCE["qualify_git"](cls.shared)
        # The pinned commit's signet-measure.c decides the expected event log format.
        cls.source, cls.commit = pinned_source(cls.shared, cls.log_version)
        verifier = EVIDENCE["git"](
            cls.source, "show", cls.commit + ":host/signet-verify", flags=cls.flags
        )
        verifier_file = cls.shared / "signet-verify"
        verifier_file.write_bytes(verifier)
        cls.api = runpy.run_path(str(verifier_file))
        # A synthetic signing key exists only in process memory, never on disk.
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public = cls.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = EVIDENCE["git"](
            cls.source,
            "show",
            cls.commit + ":image/etc/signet/measure.list",
            flags=cls.flags,
        ).decode()
        cls.pcr9_paths = [
            line.split()[1] for line in manifest.splitlines() if line.startswith("9 ")
        ]
        cls.original = cls.versioned(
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
                ),
            ]
        )
        pcrs = cls.api["replay"](cls.original)
        cls.release = b"".join(pcrs[p] for p in (8, 9, 10))
        cls.pins = [
            "--source",
            str(cls.source),
            "--commit",
            cls.commit,
            "--ak-sha256",
            digest(cls.public),
            "--reference-sha256",
            digest(cls.release),
            "--key-fingerprint",
            "0123456789abcdef",
            "--profile",
            EVIDENCE["PROFILE"],
        ]
        cls.captures = cls.shared / "captures"
        cls.captures.mkdir()
        for index, phase in enumerate(EVIDENCE["PHASES"], 1):
            work = cls.shared / (phase + "-input")
            work.mkdir()
            entries = cls.versioned(cls.original)
            if phase == "tampered":
                controller = next(
                    i
                    for i, entry in enumerate(entries)
                    if entry[2] == "/system/bin/signet-controller"
                )
                entries[controller] = (
                    9,
                    hashlib.sha256(b"synthetic controller x").digest(),
                    entries[controller][2],
                )
            (work / "ak.pem").write_bytes(cls.public)
            (work / "reference-orig.pcrs").write_bytes(cls.release)
            (work / "quote-eventlog").write_text(cls.log(entries), encoding="ascii")
            values = cls.api["replay"](entries)
            (work / "pcrs.bin").write_bytes(b"".join(values[p] for p in (8, 9, 10)))
            cls.sign_quote(work, bytes([index]) * 32, values)
            # Unrelated serial content must never enter the deliverable.
            lines = (
                [EVIDENCE["CLOSED"]]
                if phase == "tampered"
                else [
                    EVIDENCE["OPEN"],
                    "signet-controller: armed, key fingerprint 0123456789abcdef",
                ]
            )
            serial = cls.shared / (phase + "-serial.log")
            serial.write_text(
                "synthetic unrelated boot text\n" + "\n".join(lines) + "\n",
                encoding="ascii",
            )
            result = cls.cli(
                "capture",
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

    @classmethod
    def versioned(cls, items):
        """The entries as the pinned verifier's event log type, in this suite's format."""
        entries = cls.api["EventLog"](items)
        entries.version = cls.log_version
        return entries

    @staticmethod
    def log(entries):
        header = "# signet-eventlog-v2\n" if getattr(entries, "version", 1) == 2 else ""
        return header + "".join(f"{p} {value.hex()} {path}\n" for p, value, path in entries)

    @classmethod
    def sign_quote(cls, work, nonce, values, selection=(8, 9, 10), suffix=b""):
        bitmap = sum(1 << p for p in selection).to_bytes(3, "little")
        pcr_digest = hashlib.sha256(b"".join(values[p] for p in selection)).digest()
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
            + suffix
        )
        signature = cls.key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        (work / "quote.msg").write_bytes(message)
        (work / "quote.sig").write_bytes(
            struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature
        )
        (work / "nonce.hex").write_text(nonce.hex() + "\n", encoding="ascii")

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
            timeout=60,
            env=cls.env,
        )

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="case-", dir=self.shared)
        self.path = Path(self.case.name)
        self.subject = self.path / "bundle"
        shutil.copytree(self.bundle, self.subject)

    def tearDown(self):
        self.case.cleanup()

    def rehash(self):
        manifest_path = self.subject / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        for name in manifest["files"]:
            data = (self.subject / name).read_bytes()
            manifest["files"][name] = {"sha256": digest(data), "size": len(data)}
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def assert_rejected(self, code=1):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("PASS", result.stdout)
        return result

    def refresh_phase(self, phase):
        work = self.path / (phase + "-input")
        work.mkdir()
        for target, original in EVIDENCE["INPUTS"].items():
            shutil.copyfile(self.subject / phase / target, work / original)
        output = self.path / (phase + "-recaptured")
        result = self.cli(
            "capture",
            "--phase",
            phase,
            "--work",
            work,
            "--serial",
            self.subject / phase / "gate.log",
            "--output",
            output,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        shutil.copytree(output, self.subject / phase, dirs_exist_ok=True)
        self.rehash()

    def test_synthetic_round_trip_and_exact_return_codes(self):
        result = self.cli("verify", self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("synthetic", result.stdout)
        for phase in EVIDENCE["PHASES"]:
            record = json.loads((self.subject / phase / "checks.json").read_text())
            self.assertEqual(record["reference"]["returncode"], 0)
            self.assertEqual(record["verify_local"]["returncode"], 0)
            self.assertEqual(
                record["verify_release"]["returncode"], 1 if phase == "tampered" else 0
            )

    def test_report_json_matches_the_contract(self):
        report = self.path / "report.json"
        result = self.cli("verify", self.subject, "--json", report)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(report.read_text())
        self.assertEqual(document["schema"], "signet-report-v1")
        self.assertEqual(document["commit"], self.commit)
        self.assertEqual(document["evidence_level"], "L1")
        profiles = document["profiles"]
        self.assertEqual(len(profiles), 1)
        profile = profiles[0]
        self.assertEqual(profile["profile"], EVIDENCE["PROFILE"])
        self.assertEqual(profile["verdict"], "PASS")
        self.assertEqual(profile["evidence_class"], "synthetic")
        phases = profile["phases"]
        self.assertEqual([p["name"] for p in phases], ["genuine", "tampered", "restored"])
        self.assertEqual([p["role"] for p in phases], ["baseline", "baseline", "baseline"])
        self.assertEqual([p["verdict"] for p in phases], ["PASS", "FAIL", "PASS"])
        self.assertTrue(all(p["pcrs"] == [8, 9, 10] for p in phases))
        self.assertEqual([p["gate"] for p in phases], ["OPEN", "CLOSED", "OPEN"])
        self.assertEqual(
            phases[1]["file_diffs"],
            [{"status": "CHANGED", "pcr": 9, "path": "/system/bin/signet-controller"}],
        )
        self.assertEqual(profile["state_checks"], [])

    def test_git_qualifies_once_and_protects_every_source_read(self):
        run = subprocess.run
        reads = []
        qualifications = []

        def observe(command, **kwargs):
            if command[0] == "git":
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")
                self.assertIn("--no-replace-objects", command)
                if "version" in command:
                    qualifications.append(command)
                if str(self.source) in command:
                    reads.append(command)
                    self.assertEqual(
                        tuple(command[1 : command.index("-C")]), self.flags
                    )
            return run(command, **kwargs)

        with mock.patch("subprocess.run", side_effect=observe):
            code = self.run_in_process(["verify", str(self.subject)])
        self.assertEqual(code, 0, self.command_output)
        self.assertEqual(len(qualifications), 1)
        # commit, tree, verifier, PCR 9 manifest and the measurer source (the log format).
        self.assertEqual(len(reads), 5)

    def test_missing_and_extra_artifacts(self):
        for relative in (
            "genuine/quote.sig",
            "tampered/checks.json",
            "restored/gate.log",
        ):
            with self.subTest(relative=relative):
                path = self.subject / relative
                data = path.read_bytes()
                path.unlink()
                self.assert_rejected()
                path.write_bytes(data)
        (self.subject / "unexpected.bin").write_bytes(b"synthetic unexpected artifact")
        self.assert_rejected()

    def test_extra_empty_directory(self):
        (self.subject / "extra").mkdir()
        self.assert_rejected()

    def test_every_artifact_is_integrity_checked(self):
        for relative in sorted(EVIDENCE["bundle_files"]()):
            with self.subTest(relative=relative):
                path = self.subject / relative
                data = path.read_bytes()
                path.write_bytes(data + b"x")
                self.assert_rejected()
                path.write_bytes(data)

    def test_source_commit_tree_and_verifier_hash(self):
        path = self.subject / "manifest.json"
        original = path.read_text()
        for field in ("commit", "tree", "verifier_sha256"):
            with self.subTest(field=field):
                manifest = json.loads(original)
                manifest["source"][field] = "0" * len(manifest["source"][field])
                path.write_text(json.dumps(manifest), encoding="utf-8")
                self.assert_rejected()

    def test_external_pins_cannot_be_chosen_by_manifest(self):
        for flag in ("--ak-sha256", "--reference-sha256"):
            pins = list(self.pins)
            pins[pins.index(flag) + 1] = "0" * 64
            result = self.cli("verify", self.subject, pins=pins)
            self.assertEqual(result.returncode, 1, result.stderr)

    def test_consistently_forged_fingerprint_rejected(self):
        for phase in ("genuine", "restored"):
            path = self.subject / phase / "gate.log"
            path.write_bytes(
                path.read_bytes().replace(b"0123456789abcdef", b"fedcba9876543210")
            )
        self.rehash()
        self.assertIn(
            "controller fingerprint differs from the external pin",
            self.assert_rejected().stderr,
        )
        manifest_path = self.subject / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["key_fingerprint"] = "fedcba9876543210"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assertIn(
            "manifest key fingerprint differs from external pin",
            self.assert_rejected().stderr,
        )

    def test_fingerprint_pin_is_external_and_canonical(self):
        for value, code in (("fedcba9876543210", 1), ("0123456789ABCDEF", 1)):
            with self.subTest(value=value):
                pins = list(self.pins)
                pins[pins.index("--key-fingerprint") + 1] = value
                result = self.cli("verify", self.subject, pins=pins)
                self.assertEqual(result.returncode, code, result.stderr)
        pins = list(self.pins)
        del pins[pins.index("--key-fingerprint") : pins.index("--key-fingerprint") + 2]
        result = self.cli("verify", self.subject, pins=pins)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--key-fingerprint is required", result.stderr)

    def test_missing_pins_is_usage_error(self):
        self.assertEqual(self.cli("verify", self.subject, pins=[]).returncode, 2)

    def test_unavailable_source_is_tool_error(self):
        pins = list(self.pins)
        pins[pins.index("--source") + 1] = str(self.path / "absent")
        self.assertEqual(self.cli("verify", self.subject, pins=pins).returncode, 2)

    def test_abbreviated_source_commit_rejected(self):
        pins = list(self.pins)
        pins[pins.index("--commit") + 1] = self.commit[:7]
        self.assertEqual(self.cli("verify", self.subject, pins=pins).returncode, 1)

    def test_manifest_duplicate_keys_and_invalid_schema(self):
        path = self.subject / "manifest.json"
        original = path.read_text()
        for content in (
            '{"profile":1,"profile":2}',
            "[]",
            "null",
            "{",
            original[:-2] + ',"extra":0}',
        ):
            with self.subTest(content=content[:20]):
                path.write_text(content, encoding="utf-8")
                self.assert_rejected()

    def test_unknown_profile_and_class_rejected(self):
        path = self.subject / "manifest.json"
        original = path.read_text()
        for field, value in (
            ("profile", "firmware-pcr4"),
            ("evidence_class", "run-of-record"),
        ):
            manifest = json.loads(original)
            manifest[field] = value
            path.write_text(json.dumps(manifest), encoding="utf-8")
            self.assert_rejected()

    def test_manifest_traversal_name_is_rejected(self):
        path = self.subject / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["files"]["../escape"] = {"sha256": "0" * 64, "size": 1}
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_rejected()

    def test_manifest_sizes_must_be_integers(self):
        path = self.subject / "manifest.json"
        manifest = json.loads(path.read_text())
        entry = manifest["files"]["genuine/ak.pem"]
        entry["size"] = float(entry["size"])
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_rejected()

    def test_verify_leaves_bundle_unchanged(self):
        before = {
            p.relative_to(self.subject): p.read_bytes()
            for p in self.subject.rglob("*")
            if p.is_file()
        }
        self.assertEqual(self.cli("verify", self.subject).returncode, 0)
        after = {
            p.relative_to(self.subject): p.read_bytes()
            for p in self.subject.rglob("*")
            if p.is_file()
        }
        self.assertEqual(before, after)

    def test_oversized_artifact_rejected(self):
        (self.subject / "genuine/quote.msg").write_bytes(b"x" * (EVIDENCE["LIMIT"] + 1))
        self.assertIn("size limit", self.assert_rejected().stderr)

    def test_rehashed_bad_signature_is_not_expected_tamper(self):
        path = self.subject / "tampered/quote.sig"
        signature = bytearray(path.read_bytes())
        signature[-1] ^= 1
        path.write_bytes(signature)
        self.rehash()
        self.assertIn("expected exit 0", self.assert_rejected().stderr)

    def test_rehashed_wrong_nonce_and_log_and_reported_pcrs(self):
        for name, data in (
            ("nonce.hex", b"ab" * 32),
            ("eventlog", b"not an event\n"),
            ("pcrs.bin", bytes(96)),
            ("release.pcrs", bytes(96)),
        ):
            with self.subTest(name=name):
                path = self.subject / "tampered" / name
                original = path.read_bytes()
                path.write_bytes(data)
                self.rehash()
                self.assert_rejected()
                path.write_bytes(original)
                self.rehash()

    def test_rehashed_subset_selection_cannot_pass(self):
        path = self.subject / "genuine"
        self.sign_quote(
            path, b"a" * 32, self.api["replay"](self.original), selection=(8,)
        )
        self.rehash()
        self.assertIn("exactly SHA-256", self.assert_rejected().stderr)

    def test_rehashed_trailing_signature_rejected(self):
        path = self.subject / "tampered/quote.sig"
        path.write_bytes(path.read_bytes() + b"synthetic trailing bytes")
        self.rehash()
        self.assert_rejected()

    def test_signed_quote_with_trailing_bytes_rejected(self):
        path = self.subject / "genuine"
        self.sign_quote(
            path,
            bytes([1]) * 32,
            self.api["replay"](self.original),
            suffix=b"synthetic trailing data",
        )
        self.rehash()
        self.assert_rejected()

    def test_eventlog_cannot_carry_unmeasured_annotation(self):
        path = self.subject / "genuine/eventlog"
        path.write_bytes(path.read_bytes() + b"# synthetic unmeasured annotation\n")
        self.rehash()
        self.assert_rejected()

    def test_reused_signed_nonce_rejected(self):
        path = self.subject / "restored"
        self.sign_quote(path, bytes([1]) * 32, self.api["replay"](self.original))
        self.refresh_phase("restored")
        self.assertIn("distinct", self.assert_rejected().stderr)

    def test_tamper_of_wrong_target_rejected(self):
        path = self.subject / "tampered/eventlog"
        path.write_bytes(
            path.read_bytes().replace(b"signet-controller", b"another-controller")
        )
        self.rehash()
        self.assertIn("PCR9 path inventory", self.assert_rejected().stderr)

    def test_restored_event_path_change_rejected(self):
        path = self.subject / "restored/eventlog"
        path.write_bytes(
            path.read_bytes().replace(b"/proc/boot/startup", b"/proc/boot/other")
        )
        self.refresh_phase("restored")
        self.assertIn("restored measurements", self.assert_rejected().stderr)

    def test_openssl_fallback_uses_real_signature_verification(self):
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                str(self.shared / "signet-verify"),
                "verify",
                *self.verify_format,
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
            cwd=self.subject / "genuine",
            capture_output=True,
            text=True,
            timeout=30,
            env=self.env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verdict: PASS", result.stdout)

    def test_rehashed_gate_contradictions(self):
        for phase, data in (
            ("tampered", EVIDENCE["CLOSED"] + "\n" + EVIDENCE["OPEN"] + "\n"),
            ("restored", EVIDENCE["CLOSED"] + "\n"),
            ("genuine", EVIDENCE["OPEN"] + "\n"),
            ("tampered", "unrelated text\n" + EVIDENCE["CLOSED"] + "\n"),
        ):
            with self.subTest(phase=phase, data=data):
                path = self.subject / phase / "gate.log"
                original = path.read_bytes()
                path.write_bytes(data.encode("ascii"))
                self.rehash()
                self.assert_rejected()
                path.write_bytes(original)
                self.rehash()

    def test_rehashed_restored_controller_fingerprint_changed(self):
        path = self.subject / "restored/gate.log"
        path.write_bytes(
            path.read_bytes().replace(b"0123456789abcdef", b"fedcba9876543210")
        )
        self.rehash()
        self.assertIn("fingerprint", self.assert_rejected().stderr)

    def test_rehashed_recorded_return_codes_outputs_commands_and_phase(self):
        path = self.subject / "tampered/checks.json"
        original = path.read_text()
        for field, value in (
            ("returncode", 2),
            ("returncode", -9),
            ("returncode", True),
            ("stdout", "verdict: PASS"),
            ("argv", ["verify", "--invented"]),
        ):
            with self.subTest(field=field, value=value):
                record = json.loads(original)
                record["verify_release"][field] = value
                path.write_text(json.dumps(record), encoding="utf-8")
                self.rehash()
                self.assert_rejected()
        record = json.loads(original)
        record["phase"] = "restored"
        path.write_text(json.dumps(record), encoding="utf-8")
        self.rehash()
        self.assert_rejected()

    def test_pack_refuses_missing_phase_and_overwrite(self):
        captures = self.path / "captures"
        shutil.copytree(self.captures, captures)
        shutil.rmtree(captures / "restored")
        output = self.path / "new-pack"
        result = self.cli(
            "pack",
            "--captures",
            captures,
            "--output",
            output,
            "--evidence-class",
            "synthetic",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(output.exists())
        result = self.cli(
            "pack",
            "--captures",
            self.captures,
            "--output",
            self.subject,
            "--evidence-class",
            "synthetic",
        )
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_pack_checks_quotes_before_publishing(self):
        captures = self.path / "captures"
        shutil.copytree(self.captures, captures)
        (captures / "tampered/quote.sig").write_bytes(bytes(256))
        output = self.path / "new-pack"
        result = self.cli(
            "pack",
            "--captures",
            captures,
            "--output",
            output,
            "--evidence-class",
            "synthetic",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(output.exists())

    def test_capture_is_allowlisted_and_excludes_unrelated_serial_text(self):
        work = self.path / "input"
        shutil.copytree(self.shared / "genuine-input", work)
        (work / "unrelated-file").write_text(
            "synthetic unrelated input", encoding="ascii"
        )
        output = self.path / "capture"
        result = self.cli(
            "capture",
            "--phase",
            "genuine",
            "--work",
            work,
            "--serial",
            self.shared / "genuine-serial.log",
            "--output",
            output,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name for p in output.iterdir()}, EVIDENCE["ARTIFACTS"])
        self.assertNotIn("unrelated", (output / "gate.log").read_text())

    def test_failed_capture_does_not_publish_output(self):
        output = self.path / "capture"
        result = self.cli(
            "capture",
            "--phase",
            "tampered",
            "--work",
            self.shared / "genuine-input",
            "--serial",
            self.shared / "tampered-serial.log",
            "--output",
            output,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(output.exists())

    def test_symlink_and_reparse_boundary(self):
        path = self.subject / "genuine/quote.msg"
        # Windows symlinks need a host privilege; exercise the same lstat boundary
        # with a synthetic reparse point rather than requiring that privilege.
        with mock.patch.object(
            Path,
            "lstat",
            return_value=type(
                "SyntheticStat", (), {"st_mode": 0o100600, "st_file_attributes": 0x400}
            )(),
        ):
            with self.assertRaisesRegex(EVIDENCE["EvidenceError"], "links/reparse"):
                EVIDENCE["regular"](path)

    def test_subprocess_exit_semantics_and_timeout(self):
        for code in (2, 3, -9):
            with self.subTest(code=code):
                with mock.patch(
                    "subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        [], code, stdout=b"", stderr=b""
                    ),
                ):
                    with self.assertRaisesRegex(
                        EVIDENCE["EvidenceError"], "expected exit 1"
                    ):
                        EVIDENCE["invoke"](Path("unused"), self.path, ["verify"], 1)
        with mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired("synthetic", 30)
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                EVIDENCE["invoke"](Path("unused"), self.path, ["verify"], 1)

    def test_recorded_subprocess_output_normalizes_windows_newlines(self):
        with mock.patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, stdout=b"synthetic output\r\n", stderr=b"synthetic error\r\n"
            ),
        ):
            record = EVIDENCE["invoke"](Path("unused"), self.path, ["reference"], 0)
        self.assertEqual(record["stdout"], "synthetic output\n")
        self.assertEqual(record["stderr"], "synthetic error\n")

    def test_consistently_relabelled_pcr9_inventory(self):
        for phase in EVIDENCE["PHASES"]:
            path = self.subject / phase / "eventlog"
            path.write_bytes(
                path.read_bytes().replace(
                    b"/system/bin/devc-tpm", b"/system/bin/other-driver"
                )
            )
        self.rehash()
        self.assert_rejected()

    def fixture_git(self, repository, *arguments, data=None, env=None):
        return subprocess.run(
            [
                "git",
                *self.flags,
                "-C",
                str(repository),
                *arguments,
            ],
            input=data,
            capture_output=True,
            check=True,
            timeout=30,
            env=self.git_env if env is None else env,
        ).stdout

    def source_fixture(self, missing_verifier=False):
        repository = self.path / "source.git"
        subprocess.run(
            ["git", *self.flags, "init", "--bare", "--template=", str(repository)],
            capture_output=True,
            check=True,
            env=self.git_env,
        )
        selectors = [(self.commit, "commit"), (self.commit + "^{tree}", "tree")]
        selectors += [
            (self.commit + ":" + name, "tree")
            for name in ("host", "image", "image/etc", "image/etc/signet")
        ]
        selectors += [
            (self.commit + ":" + name, "tree") for name in ("src", "src/measure")
        ]
        selectors += [(self.commit + ":image/etc/signet/measure.list", "blob")]
        selectors += [(self.commit + ":src/measure/signet-measure.c", "blob")]
        if not missing_verifier:
            selectors += [(self.commit + ":host/signet-verify", "blob")]
        for selector, kind in selectors:
            data = self.fixture_git(self.source, "cat-file", kind, selector)
            self.fixture_git(
                repository, "hash-object", "-w", "-t", kind, "--stdin", data=data
            )
        pins = list(self.pins)
        pins[pins.index("--source") + 1] = str(repository)
        return repository, pins

    def test_replace_ref_cannot_change_pinned_source(self):
        repository, pins = self.source_fixture()
        old = (
            self.fixture_git(self.source, "rev-parse", self.commit + ":host/signet-verify")
            .decode()
            .strip()
        )
        data = (
            self.shared / "signet-verify"
        ).read_bytes() + b"\n# synthetic benign replacement\n"
        new = (
            self.fixture_git(repository, "hash-object", "-w", "--stdin", data=data)
            .decode()
            .strip()
        )
        self.fixture_git(repository, "update-ref", "refs/replace/" + old, new)
        result = self.cli("verify", self.subject, pins=pins)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_promised_blob_never_contacts_inert_remote(self):
        repository, pins = self.source_fixture(missing_verifier=True)
        remote = self.path / "inert-remote.git"
        self.assertFalse(remote.exists())
        for key, value in (
            ("core.repositoryformatversion", "1"),
            ("extensions.partialClone", "origin"),
            ("remote.origin.promisor", "true"),
            ("remote.origin.url", str(remote)),
        ):
            self.fixture_git(repository, "config", key, value)
        run = subprocess.run
        traces = []

        def observe(command, **kwargs):
            if str(repository) in command:
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")
                kwargs["env"] = dict(kwargs["env"], GIT_TRACE2_EVENT="1")
            result = run(command, **kwargs)
            if str(repository) in command:
                traces.extend(
                    json.loads(line)
                    for line in result.stderr.splitlines()
                    if line.startswith(b"{")
                )
            return result

        with mock.patch("subprocess.run", side_effect=observe):
            code = self.run_in_process(["verify", str(self.subject)], pins=pins)
        self.assertEqual(code, 2, self.command_output)
        self.assertNotIn("Traceback", self.command_output)
        self.assertTrue(
            any(
                e.get("event") == "cmd_name" and e.get("name") == "show" for e in traces
            )
        )
        self.assertFalse(any(e.get("event") == "child_start" for e in traces), traces)

    def test_equal_length_short_bitmap_with_padding(self):
        path = self.subject / "genuine"
        message = bytearray((path / "quote.msg").read_bytes())
        # qualifiedSigner=0, nonce=32; selection width at offset 73.
        self.assertEqual(message[73], 3)
        message[73] = 2
        del message[76]
        message += b"\x00"
        self.assertEqual(len(message), len((path / "quote.msg").read_bytes()))
        signature = self.key.sign(bytes(message), padding.PKCS1v15(), hashes.SHA256())
        (path / "quote.msg").write_bytes(message)
        (path / "quote.sig").write_bytes(
            struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature
        )
        self.rehash()
        self.assert_rejected()

    def test_signed_truncated_quote_frames_are_rejected(self):
        path = self.subject / "genuine"
        message = (path / "quote.msg").read_bytes()
        for length in (0, 7, 9, 40, 65, 73, 78, len(message) - 1):
            with self.subTest(length=length):
                truncated = message[:length]
                signature = self.key.sign(
                    truncated, padding.PKCS1v15(), hashes.SHA256()
                )
                (path / "quote.msg").write_bytes(truncated)
                (path / "quote.sig").write_bytes(
                    struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature
                )
                self.rehash()
                self.assert_rejected()

    def test_ordered_pcr9_labels_cannot_be_swapped(self):
        for phase in EVIDENCE["PHASES"]:
            path = self.subject / phase / "eventlog"
            entries = self.api["read_eventlog"](path)
            positions = [i for i, entry in enumerate(entries) if entry[0] == 9]
            a, b = positions[:2]
            first, second = entries[a], entries[b]
            entries[a] = (first[0], first[1], second[2])
            entries[b] = (second[0], second[1], first[2])
            path.write_bytes(self.log(entries).encode("ascii"))
        self.rehash()
        self.assert_rejected()

    def publication_arguments(self, command, output):
        if command == "capture":
            return [
                "capture",
                "--phase",
                "genuine",
                "--work",
                str(self.shared / "genuine-input"),
                "--serial",
                str(self.shared / "genuine-serial.log"),
                "--output",
                str(output),
            ]
        return [
            "pack",
            "--captures",
            str(self.captures),
            "--output",
            str(output),
            "--evidence-class",
            "synthetic",
        ]

    def run_in_process(self, arguments, pins=None):
        run = subprocess.run

        def explicit_environment(command, **kwargs):
            # Preserve empty Git config values in the Windows environment block.
            kwargs.setdefault("env", self.env)
            return run(command, **kwargs)

        with (
            mock.patch.object(
                sys,
                "argv",
                [str(TOOL), *arguments, *(self.pins if pins is None else pins)],
            ),
            mock.patch.object(tempfile, "tempdir", str(self.path)),
            mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
            mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
            mock.patch("subprocess.run", side_effect=explicit_environment),
        ):
            code = EVIDENCE["main"]()
            self.command_output = stdout.getvalue() + stderr.getvalue()
            return code

    def test_capture_and_pack_mid_copy_failures_are_atomic(self):
        original = shutil.copytree
        for command in ("capture", "pack"):
            with self.subTest(command=command):
                output = self.path / (command + "-mid")
                copied = []

                def fail_copy(src, dst):
                    shutil.copy2(src, dst)
                    copied.append(Path(dst))
                    raise OSError("synthetic mid-copy failure")

                def copy_with_failure(src, dst, *arguments, **kwargs):
                    if not arguments:
                        kwargs["copy_function"] = fail_copy
                    return original(src, dst, *arguments, **kwargs)

                with mock.patch("shutil.copytree", side_effect=copy_with_failure):
                    code = self.run_in_process(
                        self.publication_arguments(command, output)
                    )
                self.assertEqual(code, 2)
                self.assertTrue(copied, self.command_output)
                self.assertFalse(output.exists())
                self.assertEqual(
                    list(self.path.glob("." + output.name + ".stage-*")), []
                )

    def test_capture_and_pack_late_metadata_failures_are_atomic(self):
        original = shutil.copystat
        for command in ("capture", "pack"):
            with self.subTest(command=command):
                output = self.path / (command + "-late")
                copied = []

                def fail_metadata(src, dst, **kwargs):
                    original(src, dst, **kwargs)
                    if Path(src).name == "staged":
                        copied.append(Path(dst))
                        raise OSError("synthetic post-content metadata failure")

                with mock.patch("shutil.copystat", side_effect=fail_metadata):
                    code = self.run_in_process(
                        self.publication_arguments(command, output)
                    )
                self.assertEqual(code, 2)
                self.assertTrue(copied, self.command_output)
                self.assertFalse(output.exists())
                self.assertEqual(
                    list(self.path.glob("." + output.name + ".stage-*")), []
                )

    def test_capture_and_pack_concurrent_destination_is_preserved(self):
        original = shutil.copytree
        for command in ("capture", "pack"):
            for empty in (True, False):
                with self.subTest(command=command, empty=empty):
                    output = self.path / (command + "-race-" + str(empty))
                    created = []

                    def competing_creator(src, dst, *arguments, **kwargs):
                        result = original(src, dst, *arguments, **kwargs)
                        if Path(src).name == "staged" and Path(dst) != output:
                            output.mkdir()
                            if not empty:
                                (output / "owner.txt").write_bytes(
                                    b"synthetic independent owner"
                                )
                            created.append(True)
                        return result

                    with mock.patch("shutil.copytree", side_effect=competing_creator):
                        code = self.run_in_process(
                            self.publication_arguments(command, output)
                        )
                    self.assertEqual(code, 1, self.command_output)
                    self.assertEqual(created, [True])
                    self.assertEqual(
                        {p.name for p in output.iterdir()},
                        set() if empty else {"owner.txt"},
                    )
                    if not empty:
                        self.assertEqual(
                            (output / "owner.txt").read_bytes(),
                            b"synthetic independent owner",
                        )
                    self.assertEqual(
                        list(self.path.glob("." + output.name + ".stage-*")), []
                    )

    def test_unsigned_class_wording_and_relabelling(self):
        path = self.subject / "manifest.json"
        for evidence_class in ("synthetic", "recorded-local"):
            with self.subTest(evidence_class=evidence_class):
                manifest = json.loads(path.read_text())
                manifest["evidence_class"] = evidence_class
                path.write_text(json.dumps(manifest), encoding="utf-8")
                result = self.cli("verify", self.subject)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "unsigned operator-declared class=" + evidence_class, result.stdout
                )
                self.assertIn("unauthenticated", result.stdout)
                if evidence_class == "synthetic":
                    self.assertIn("synthetic gate observations", result.stdout)
                    self.assertNotIn("recorded local evidence", result.stdout)

    def test_windows_access_denied_destination_conflict_and_operational_error(self):
        for command in ("capture", "pack"):
            for occupied in (None, "empty", "populated"):
                with self.subTest(command=command, occupied=occupied):
                    output = self.path / (command + "-denied-" + str(occupied))

                    def denied(src, dst):
                        self.assertEqual(Path(dst), output)
                        if occupied is not None:
                            output.mkdir()
                            if occupied == "populated":
                                (output / "owner.txt").write_bytes(b"synthetic owner")
                        error = PermissionError(
                            errno.EACCES, "synthetic native access denied"
                        )
                        error.winerror = 5
                        raise error

                    with (
                        mock.patch.object(sys, "platform", "win32"),
                        mock.patch("os.rename", side_effect=denied),
                    ):
                        code = self.run_in_process(
                            self.publication_arguments(command, output)
                        )
                    self.assertEqual(
                        code, 2 if occupied is None else 1, self.command_output
                    )
                    self.assertEqual(output.exists(), occupied is not None)
                    if occupied is not None:
                        self.assertEqual(
                            {p.name for p in output.iterdir()},
                            {"owner.txt"} if occupied == "populated" else set(),
                        )
                    if occupied == "populated":
                        self.assertEqual(
                            (output / "owner.txt").read_bytes(), b"synthetic owner"
                        )
                    self.assertEqual(
                        list(self.path.glob("." + output.name + ".stage-*")), []
                    )

    def test_unexpected_subtrees_are_not_descended(self):
        original = os.scandir
        for relative in ("unexpected", "genuine/unexpected"):
            with self.subTest(relative=relative):
                subtree = self.subject / relative
                subtree.mkdir()
                (subtree / "descendant").mkdir()
                visited = []

                def observe(path):
                    visited.append(Path(path))
                    return original(path)

                with mock.patch("os.scandir", side_effect=observe):
                    with self.assertRaises(EVIDENCE["EvidenceError"]):
                        EVIDENCE["inventory"](
                            self.subject,
                            EVIDENCE["bundle_files"]() | {"manifest.json"},
                            set(EVIDENCE["PHASES"]),
                        )
                self.assertFalse(
                    any(subtree == path or subtree in path.parents for path in visited)
                )
                shutil.rmtree(subtree)

    def test_deep_json_and_invalid_encoding_are_evidence_errors(self):
        for relative in ("manifest.json", "genuine/checks.json"):
            path = self.subject / relative
            original = path.read_bytes()
            for data in (b"[" * 20000 + b"0" + b"]" * 20000, b"\xff"):
                with self.subTest(relative=relative, encoding=data[:1]):
                    try:
                        path.write_bytes(data)
                        if relative != "manifest.json":
                            self.rehash()
                        self.assert_rejected()
                    finally:
                        path.write_bytes(original)
                        if relative != "manifest.json":
                            self.rehash()
        path = self.subject / "genuine/eventlog"
        path.write_bytes(b"\xff\n")
        self.rehash()
        self.assert_rejected()

    def test_real_openssl_fallback_rejects_bad_signature(self):
        path = self.subject / "tampered/quote.sig"
        signature = bytearray(path.read_bytes())
        signature[-1] ^= 1
        path.write_bytes(signature)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                str(self.shared / "signet-verify"),
                "verify",
                *self.verify_format,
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
            cwd=self.subject / "tampered",
            capture_output=True,
            text=True,
            timeout=30,
            env=self.env,
        )
        # The merged signet-verify reports a bad signature as a FAIL verdict (1),
        # not an operational error; the essential assertion is that the OpenSSL
        # fallback genuinely verifies the signature and never reports a PCR 9
        # release mismatch for it.
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("signature does not verify", result.stderr)
        self.assertNotIn("differs from the release reference", result.stderr)

    def test_linux_publication_no_replace_binding_and_unavailable_api(self):
        staged = self.path / "staged"
        staged.mkdir()
        (staged / "synthetic.txt").write_bytes(b"synthetic publication")
        for error in (0, errno.EEXIST, errno.ENOTSUP):
            with self.subTest(error=error):
                output = self.path / ("linux-" + str(error))
                if error == errno.EEXIST:
                    output.mkdir()

                def rename(olddir, src, newdir, dst, flags):
                    self.assertEqual((olddir, newdir, flags), (-100, -100, 1))
                    if error:
                        ctypes.set_errno(error)
                        return -1
                    os.rename(src, dst)
                    return 0

                binding = mock.Mock(side_effect=rename)
                library = mock.Mock(renameat2=binding)
                with (
                    mock.patch.object(sys, "platform", "linux"),
                    mock.patch("ctypes.CDLL", return_value=library),
                ):
                    if error == errno.EEXIST:
                        with self.assertRaises(EVIDENCE["EvidenceError"]):
                            EVIDENCE["publish"](staged, output)
                        self.assertEqual(list(output.iterdir()), [])
                    elif error:
                        with self.assertRaises(OSError):
                            EVIDENCE["publish"](staged, output)
                        self.assertFalse(output.exists())
                    else:
                        EVIDENCE["publish"](staged, output)
                        self.assertEqual(
                            (output / "synthetic.txt").read_bytes(),
                            b"synthetic publication",
                        )
                self.assertEqual(
                    binding.argtypes,
                    [
                        ctypes.c_int,
                        ctypes.c_char_p,
                        ctypes.c_int,
                        ctypes.c_char_p,
                        ctypes.c_uint,
                    ],
                )
                self.assertEqual(binding.restype, ctypes.c_int)
                self.assertEqual(
                    list(self.path.glob("." + output.name + ".stage-*")), []
                )
        output = self.path / "missing-api"
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch("ctypes.CDLL", return_value=object()),
        ):
            with self.assertRaises(OSError):
                EVIDENCE["publish"](staged, output)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.path.glob("." + output.name + ".stage-*")), [])

    def change_format(self, phases):
        """Rewrite the logs of the given phases into the other format, keeping the PCRs they
        replay to: v2 becomes the v1 log of path-bound digests, v1 gains the v2 header."""
        for phase in phases:
            path = self.subject / phase / "eventlog"
            if self.log_version == 1:
                path.write_text("# signet-eventlog-v2\n" + path.read_text())
                continue
            rows = []
            for line in path.read_text().splitlines():
                if line.startswith("#"):
                    continue
                pcr, value, name = line.split(" ", 2)
                bound = b"signet-file-v1\0" + name.encode() + b"\0" + bytes.fromhex(value)
                rows.append(f"{pcr} {hashlib.sha256(bound).hexdigest()} {name}")
            path.write_text("\n".join(rows) + "\n")
        self.rehash()

    def test_no_log_can_choose_another_format(self):
        self.change_format(EVIDENCE["PHASES"])
        self.assertIn(
            f"the pinned commit writes v{self.log_version}", self.assert_rejected().stderr
        )

    def test_one_log_of_another_format_is_rejected(self):
        self.change_format(EVIDENCE["PHASES"][-1:])
        self.assertIn(
            f"the pinned commit writes v{self.log_version}", self.assert_rejected().stderr
        )


class EvidenceV2Tests(EvidenceTests):
    """The whole baseline suite again, with path-bound (version 2) event logs."""

    log_version = 2

    def test_v2_bundle_records_the_header_and_pins_the_replay_format(self):
        for phase in EVIDENCE["PHASES"]:
            log = (self.subject / phase / "eventlog").read_text()
            self.assertTrue(log.startswith("# signet-eventlog-v2\n"), phase)
        checks = json.loads((self.subject / "genuine" / "checks.json").read_text())
        for key in ("reference", "verify_local", "verify_release"):
            argv = checks[key]["argv"]
            self.assertEqual(argv[1:3], ["--log-format", "2"], key)

    def test_restored_event_path_change_rejected(self):
        # The path is bound into the extended value, so the verifier's own replay
        # already disagrees with the live PCRs; v1 logs reach the later comparison.
        path = self.subject / "restored/eventlog"
        path.write_bytes(
            path.read_bytes().replace(b"/proc/boot/startup", b"/proc/boot/other")
        )
        self.rehash()
        self.assertIn("reference expected exit 0", self.assert_rejected().stderr)

    def test_stripping_the_header_cannot_downgrade_the_replay(self):
        for phase in EVIDENCE["PHASES"]:
            path = self.subject / phase / "eventlog"
            text = path.read_text()
            path.write_text(text.split("\n", 1)[1])
        self.rehash()
        self.assert_rejected()

    def test_a_v1_log_cannot_stand_in_for_v2_measurements(self):
        # Same files at the same paths, but the plain-digest replay yields other PCRs.
        for phase in EVIDENCE["PHASES"]:
            entries = self.api["read_eventlog"](self.subject / phase / "eventlog")
            v1 = self.api["EventLog"](entries)
            v1.version = 1
            (self.subject / phase / "eventlog").write_text(self.log(v1))
        self.rehash()
        self.assert_rejected()


if __name__ == "__main__":
    unittest.main()

"""The artifact is either the complete previous pin record or the new one."""
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WRITE = runpy.run_path(str(ROOT / "host/write-evidence-pins.py"))["write_pins"]
COMMIT = "a" * 40
ARCHIVE = "b" * 64
PINS = ["--commit", COMMIT, "--profile", "signet-test"]


class EvidencePinTests(unittest.TestCase):
    def test_syncs_complete_file_before_replace_and_parent_after(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "pins.txt"
            target.write_bytes(b"previous\n")
            expected = (
                f"--commit {COMMIT} --profile signet-test \n"
                f"# git -c tar.umask=0002 archive --format=tar {COMMIT} | sha256sum: {ARCHIVE}\n"
            ).encode()
            events = []
            replace = os.replace

            def sync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    events.append("directory fsync")
                    self.assertEqual(target.read_bytes(), expected)
                else:
                    events.append("file fsync")
                    (temporary,) = target.parent.glob(".pins-stage-*/pins.txt")
                    self.assertEqual(temporary.read_bytes(), expected)
                    self.assertEqual(target.read_bytes(), b"previous\n")

            def install(src, dst):
                events.append("replace")
                replace(src, dst)

            with mock.patch.object(os, "fsync", side_effect=sync), mock.patch.object(
                os, "replace", side_effect=install
            ):
                WRITE(target, COMMIT, ARCHIVE, PINS)
            self.assertEqual(events, ["file fsync", "replace", "directory fsync"])
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_sync_failures_clean_staging_and_close_directory(self):
        for existing in (False, True):
            for fault in ("file fsync", "directory open", "directory fsync"):
                with (
                    self.subTest(existing=existing, fault=fault),
                    tempfile.TemporaryDirectory() as work,
                ):
                    target = Path(work) / "pins.txt"
                    if existing:
                        target.write_bytes(b"previous\n")
                    directory_fds = []
                    original_open = os.open

                    def open_directory(path, flags, *args, **kwargs):
                        if path == target.parent and fault == "directory open":
                            raise OSError("injected directory open failure")
                        return original_open(path, flags, *args, **kwargs)

                    def sync(fd):
                        kind = "file fsync"
                        if stat.S_ISDIR(os.fstat(fd).st_mode):
                            directory_fds.append(fd)
                            kind = "directory fsync"
                        if kind == fault:
                            raise OSError(f"injected {fault} failure")

                    with (
                        mock.patch.object(os, "open", side_effect=open_directory),
                        mock.patch.object(os, "fsync", side_effect=sync),
                        self.assertRaisesRegex(OSError, f"injected {fault} failure"),
                    ):
                        WRITE(target, COMMIT, ARCHIVE, PINS)
                    installed = fault != "file fsync"
                    self.assertEqual(
                        list(target.parent.iterdir()), [target] if existing or installed else []
                    )
                    if installed:
                        self.assertTrue(target.read_bytes().endswith(f"{ARCHIVE}\n".encode()))
                    elif existing:
                        self.assertEqual(target.read_bytes(), b"previous\n")
                    for fd in directory_fds:
                        with self.assertRaises(OSError):
                            os.fstat(fd)

    def test_final_name_installs_only_a_complete_record(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "pins.txt"
            previous = b"previous\n"
            target.write_bytes(previous)
            expected = (
                f"--commit {COMMIT} --profile signet-test \n"
                f"# git -c tar.umask=0002 archive --format=tar {COMMIT} | sha256sum: {ARCHIVE}\n"
            ).encode()
            replace = os.replace

            def check_install(src, dst):
                self.assertEqual(target.read_bytes(), previous)
                self.assertEqual(src.read_bytes(), expected)
                self.assertEqual(src.stat().st_dev, target.stat().st_dev)
                replace(src, dst)

            with mock.patch.object(os, "replace", side_effect=check_install):
                WRITE(target, COMMIT, ARCHIVE, PINS)
            self.assertEqual(target.read_bytes(), expected)
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_write_and_replace_failures_preserve_target(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            target = root / "pins.txt"
            for existing in (False, True):
                if existing:
                    target.write_bytes(b"previous\n")
                for fault in ("write", "rename"):
                    with self.subTest(existing=existing, fault=fault):
                        original_open = Path.open

                        def partial(path, *args, **kwargs):
                            if args == ("xb",):
                                with original_open(path, *args, **kwargs) as stream:
                                    stream.write(b"partial")
                                raise OSError("injected partial write")
                            return original_open(path, *args, **kwargs)

                        mock_failure = (
                            mock.patch.object(Path, "open", partial)
                            if fault == "write"
                            else mock.patch.object(os, "replace", side_effect=OSError("injected rename refusal"))
                        )
                        with mock_failure, self.assertRaises(OSError):
                            WRITE(target, COMMIT, ARCHIVE, PINS)
                        self.assertEqual(list(root.iterdir()), [target] if existing else [])
                        if existing:
                            self.assertEqual(target.read_bytes(), b"previous\n")

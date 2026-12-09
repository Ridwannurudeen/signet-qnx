"""The artifact is either the complete previous pin record or the new one."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WRITE = runpy.run_path(str(ROOT / "host/write-evidence-pins.py"))["write_pins"]
COMMIT = "a" * 40
ARCHIVE = "b" * 64
PINS = ["--commit", COMMIT, "--profile", "signet-test"]


class EvidencePinTests(unittest.TestCase):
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

"""host/vtpm-reference.py predicts the reference PCRs from built files, for both log formats."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "host/vtpm-reference.py"
REFERENCE = runpy.run_path(str(TOOL))
VERIFY = runpy.run_path(str(REPO / "host/signet-verify"))

MANIFEST = "# host manifest\n8 /data/a\n8 /data/b\n9 /data/c\n10 /data/d\n"


def run(*arguments):
    return subprocess.run(
        [sys.executable, str(TOOL), *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=30,
    )


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.files = {}
        for name in "abcd":
            path = self.root / name
            path.write_bytes(("content " + name).encode())
            self.files[f"/data/{name}"] = path
        (self.root / "list").write_text(MANIFEST)

    def predict(self, version, files=None):
        files = self.files if files is None else files
        output = self.root / f"out-{version}"
        result = run(
            "predict", "--list", self.root / "list", "--log-format", version,
            "-o", output, *[f"--file={guest}={local}" for guest, local in files.items()],
        )
        return result, output

    def replayed(self, version):
        entries = VERIFY["EventLog"]()
        entries.version = version
        for line in MANIFEST.splitlines():
            if line.startswith("#"):
                continue
            pcr, path = line.split()
            data = self.files[path].read_bytes()
            entries.append((int(pcr), hashlib.sha256(data).digest(), path))
        values = VERIFY["replay"](entries)
        return values[8] + values[9] + values[10]

    def test_both_formats_agree_with_the_verifiers_replay(self):
        for version in (1, 2):
            with self.subTest(version=version):
                result, output = self.predict(version)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_bytes(), self.replayed(version))
        self.assertNotEqual(self.replayed(1), self.replayed(2))

    def test_v2_binds_the_path(self):
        # The same bytes measured under another name into the same PCR: a v1 reference
        # cannot tell the two apart, a v2 reference can.
        results = {}
        for version in (1, 2):
            for name in ("/data/a", "/data/z"):
                (self.root / "list").write_text(f"8 {name}\n")
                result, output = self.predict(version, {name: self.files["/data/a"]})
                self.assertEqual(result.returncode, 0, result.stderr)
                results[(version, name)] = output.read_bytes()
        self.assertEqual(results[(1, "/data/a")], results[(1, "/data/z")])
        self.assertNotEqual(results[(2, "/data/a")], results[(2, "/data/z")])

    def test_a_changed_file_changes_the_prediction(self):
        before = self.predict(2)[1].read_bytes()
        self.files["/data/c"].write_bytes(b"tampered")
        after = self.predict(2)[1].read_bytes()
        self.assertEqual(before[:32], after[:32])
        self.assertNotEqual(before[32:64], after[32:64])
        self.assertEqual(before[64:], after[64:])

    def test_the_file_map_must_match_the_manifest(self):
        short = dict(self.files)
        del short["/data/d"]
        result, _ = self.predict(1, short)
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not match the manifest", result.stderr)
        extra = dict(self.files, **{"/data/e": self.files["/data/a"]})
        result, _ = self.predict(1, extra)
        self.assertEqual(result.returncode, 2)

    def test_log_format_is_read_from_the_measurer_binary(self):
        v1 = self.root / "measure-v1"
        v1.write_bytes(b"\x7fELF signet-measure: excluded %s\n")
        v2 = self.root / "measure-v2"
        v2.write_bytes(b"\x7fELF # signet-eventlog-v2\n signet-file-v1\0")
        for binary, expected in ((v1, "1"), (v2, "2")):
            result = run("format", binary)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), expected)
        # The path-bound extend text alone is enough: the header may be assembled at run time.
        only_prefix = self.root / "measure-prefix"
        only_prefix.write_bytes(b"\x7fELF signet-file-v1\0")
        self.assertEqual(run("format", only_prefix).stdout.strip(), "2")


if __name__ == "__main__":
    unittest.main()

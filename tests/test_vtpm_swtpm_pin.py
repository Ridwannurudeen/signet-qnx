"""Pin the swtpm resolution contract: the pinned binary is the default, only
SIGNET_SWTPM overrides it, and a PATH fallback never silently swaps swtpm (so the
stop path sees the same executable the start path launched)."""

from pathlib import Path
import os
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]


def _env(home, path_swtpm, signet_swtpm):
    env = dict(os.environ, HOME=str(home))
    if path_swtpm:
        env["PATH"] = str(home / "bin") + os.pathsep + os.environ["PATH"]
    if signet_swtpm is not None:
        env["SIGNET_SWTPM"] = signet_swtpm
    else:
        env.pop("SIGNET_SWTPM", None)
    return env


class SwtpmPinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        pinned = self.home / "signet-tools/prefix/bin/swtpm"
        pinned.parent.mkdir(parents=True)
        pinned.write_bytes(b"pinned swtpm")
        pinned.chmod(0o755)
        (self.home / "bin").mkdir()
        (self.home / "bin/swtpm").write_bytes(b"path swtpm")
        (self.home / "bin/swtpm").chmod(0o755)

    def demo_snippet(self):
        source = (REPO / "host/demo-vtpm.sh").read_text()
        start = source.index('if [ -n "${SIGNET_SWTPM:-}" ]; then')
        end = source.index("\nTPM_PORT=", start)
        return source[start:end]

    def test_demo_default_is_the_pinned_binary(self):
        script = self.demo_snippet() + '\nprintf "%s" "$SWTPM"\n'
        result = subprocess.run(
            ["bash", "-c", script],
            env=_env(self.home, path_swtpm=True, signet_swtpm=None),
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.home / "signet-tools/prefix/bin/swtpm"))

    def test_demo_explicit_signetswtpm_overrides_pinned(self):
        explicit = self.home / "explicit-sw"
        explicit.write_bytes(b"explicit swtpm")
        explicit.chmod(0o755)
        script = self.demo_snippet() + '\nprintf "%s" "$SWTPM"\n'
        result = subprocess.run(
            ["bash", "-c", script],
            env=_env(self.home, path_swtpm=True, signet_swtpm=str(explicit)),
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(explicit))

    def test_demo_missing_pinned_never_falls_back_to_path(self):
        # Remove the pinned binary: a PATH swtpm exists but must NOT be used.
        (self.home / "signet-tools/prefix/bin/swtpm").unlink()
        script = self.demo_snippet() + '\nprintf "%s" "$SWTPM"\n'
        result = subprocess.run(
            ["bash", "-c", script],
            env=_env(self.home, path_swtpm=True, signet_swtpm=None),
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("swtpm not found", result.stderr)

    def test_demo_source_has_no_path_fallback(self):
        source = (REPO / "host/demo-vtpm.sh").read_text()
        self.assertNotIn("command -v swtpm", source)

    def test_capture_source_has_no_path_fallback(self):
        source = (REPO / "host/capture-evidence.sh").read_text()
        self.assertNotIn("command -v swtpm", source)


if __name__ == "__main__":
    unittest.main()

"""Pinned source repositories for the evidence tests.

The evidence tool reads the expected event log format from the pinned commit's
src/measure/signet-measure.c, never from the bundle. The repository under test writes
format 2, so its own HEAD pins format 2. A suite that exercises format 1 (the format of
commits from before the path-bound log) needs a commit whose signet-measure.c does not
write the v2 header; `pinned_source` builds one in a throwaway repository.
"""

import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
V2_MARKER = "# signet-eventlog-v2"


def _git(repo, *arguments, env=None):
    result = subprocess.run(
        ["git", "-C", str(repo), *arguments],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(arguments)} failed: {result.stderr}")
    return result.stdout.strip()


def pinned_source(scratch, log_version):
    """Return (source_path, commit) whose signet-measure.c writes the given log format."""
    head = _git(ROOT, "rev-parse", "HEAD")
    if log_version == 2:
        return ROOT, head
    destination = Path(scratch) / "source-v1"
    destination.mkdir()
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    _git(destination, "init", "-q", env=env)
    _git(destination, "fetch", "-q", str(ROOT), head, env=env)
    _git(destination, "checkout", "-q", "--detach", "FETCH_HEAD", env=env)
    measure = destination / "src/measure/signet-measure.c"
    text = measure.read_text()
    assert V2_MARKER in text, "the repository under test must write event log v2"
    measure.write_text(text.replace(V2_MARKER, "# signet-eventlog-v1"))
    _git(
        destination, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "-a", "-m", "log format 1 fixture",
        env=env,
    )
    return destination, _git(destination, "rev-parse", "HEAD", env=env)

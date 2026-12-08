"""Tests for host/vtpm-state-checks.py (the state_checks.json translation)."""
import importlib.util
import json
import os
import subprocess
import sys

TESTS = os.path.dirname(__file__)
REPO = os.path.dirname(TESTS)
SCRIPT = os.path.join(REPO, "host", "vtpm-state-checks.py")

ALL_MARKERS = [
    "Persistent attestation handle survived reload",
    "Shared-key cross-guest state swap rejected",
    "Same-guest older state rejected",
    "Missing guest state rejected",
    "Unrelated host TPM failure rejected as state evidence",
]

EXPECTED_NAMES = [
    "persistent-ak-reload",
    "cross-guest-swap-refusal",
    "nv-rollback-refusal",
    "missing-state-refusal",
    "host-tpm-failure-refusal",
]


def _import_build():
    spec = importlib.util.spec_from_file_location("vtpm_state_checks", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_all_markers_produce_five_pass_checks():
    mod = _import_build()
    records, missing = mod.build("\n".join(ALL_MARKERS))
    assert missing is None
    assert [r["name"] for r in records] == EXPECTED_NAMES
    assert all(r["verdict"] == "PASS" for r in records)
    assert all(r["detail"] for r in records)


def test_each_missing_marker_is_reported_individually():
    mod = _import_build()
    for index, marker in enumerate(ALL_MARKERS):
        text = "\n".join(m for i, m in enumerate(ALL_MARKERS) if i != index)
        records, missing = mod.build(text)
        assert records is None
        assert missing == [marker]


def test_cli_writes_ordered_json(tmp_path):
    log = tmp_path / "guest-trial.log"
    log.write_text("\n".join(ALL_MARKERS))
    out = tmp_path / "state_checks.json"
    proc = subprocess.run([sys.executable, SCRIPT, str(log), str(out)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    records = json.loads(out.read_text())
    assert [r["name"] for r in records] == EXPECTED_NAMES


def test_cli_rejects_a_missing_marker_and_writes_nothing(tmp_path):
    log = tmp_path / "guest-trial.log"
    log.write_text("\n".join(ALL_MARKERS[:-1]))
    out = tmp_path / "state_checks.json"
    proc = subprocess.run([sys.executable, SCRIPT, str(log), str(out)],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    assert "missing" in proc.stderr
    assert not out.exists()

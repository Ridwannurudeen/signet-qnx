#!/usr/bin/env python3
"""Map the guest trial log's five state-integrity markers to a state_checks.json.

The verifier's signet-vtpm-stage2-v1 profile reads a top-level state_checks.json
of five named checks, each with a PASS verdict, in a fixed order. This helper
derives it from the trial's stdout (guest-trial.log), which echoes one marker
per check, on its own line. The result is recorded-local observation data, not
remote attestation: it records that the trial printed each marker; it does not
cryptographically check the quotes or measurements the markers refer to.
"""
import json
import sys

CHECKS = [
    ("Persistent attestation handle survived reload", "persistent-ak-reload",
     "the persistent AK 0x81010002 survived a daemon reload"),
    ("Shared-key cross-guest state swap rejected", "cross-guest-swap-refusal",
     "state copied to a new guest-id under the same host key was rejected"),
    ("Same-guest older state rejected", "nv-rollback-refusal",
     "an older epoch state was rejected"),
    ("Missing guest state rejected", "missing-state-refusal",
     "a missing state file was rejected"),
    ("Unrelated host TPM failure rejected as state evidence", "host-tpm-failure-refusal",
     "an unrelated host TPM failure is not accepted as state evidence"),
]


def build(trial_log_text):
    lines = set(trial_log_text.splitlines())
    missing = [marker for marker, _, _ in CHECKS if marker not in lines]
    if missing:
        return None, missing
    records = [{"name": name, "verdict": "PASS", "detail": detail}
               for _, name, detail in CHECKS]
    return records, None


def main(argv):
    if len(argv) != 3:
        print("usage: vtpm-state-checks.py <guest-trial.log> <state_checks.json>",
              file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        print(f"vtpm-state-checks: cannot read {argv[1]}: {exc}", file=sys.stderr)
        return 1
    records, missing = build(text)
    if missing is not None:
        print("missing state check in the guest trial log: " + ", ".join(missing),
              file=sys.stderr)
        return 1
    with open(argv[2], "w", encoding="utf-8") as handle:
        handle.write(json.dumps(records) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

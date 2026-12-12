#!/bin/bash
# The judge's offline check, run from a full git clone: verifies all five committed evidence
# bundles against their own pins, requires each bundle to carry its expected profile, writes the
# host-chain report for host/inspect.html and says what that page should show. Every bundle is
# checked; the exit status is 1 if any expected bundle is missing, has the wrong profile or
# fails, or if an unexpected bundle is present.
#
#   $1 = where to write the host-chain report (default build/host-chain-report.json).
set -u
REPO=$(cd -- "$(dirname "$0")/.." >/dev/null && pwd)
REPORT=${1:-$REPO/build/host-chain-report.json}
EXPECTED=(
    "baseline signet-baseline-pcr8-10-v1"
    "firmware-root signet-firmware-root-v1"
    "vtpm signet-vtpm-stage2-v1"
    "host-chain signet-vtpm-host-chain-v1"
    "two-guest signet-vtpm-two-guest-v1"
)
sha() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }
failed=0
fail() { echo "FAIL $1: $2"; failed=$((failed + 1)); }
rm -f "$REPORT"
mkdir -p "$(dirname "$REPORT")"
for entry in "${EXPECTED[@]}"; do
    read -r name profile <<< "$entry"
    dir=$REPO/evidence/$name
    if [ ! -d "$dir/bundle" ] || [ ! -f "$dir/pins.txt" ]; then
        fail "$name" "evidence/$name/bundle or evidence/$name/pins.txt is missing"
        continue
    fi
    read -r -a pins < "$dir/pins.txt"
    declared=()
    for i in "${!pins[@]}"; do
        [ "${pins[$i]}" = --profile ] && declared+=("${pins[$((i + 1))]:-}")
    done
    if [ "${#declared[@]}" -ne 1 ] || [ "${declared[0]}" != "$profile" ]; then
        fail "$name" "pins.txt must name exactly one profile, $profile"
        continue
    fi
    json=()
    [ "$name" = host-chain ] && json=(--json "$REPORT")
    # --profile last: the bundle's manifest must match the expected profile, whatever the pins say.
    if python3 -I "$REPO/host/verify_evidence.py" verify "$dir/bundle" --source "$REPO" \
        "${pins[@]}" --profile "$profile" ${json[@]+"${json[@]}"}; then
        echo "PASS $name: $profile; pins.txt sha256 $(sha "$dir/pins.txt")"
    else
        fail "$name" "host/verify_evidence.py rejected evidence/$name/bundle"
    fi
done
for bundle in "$REPO"/evidence/*/bundle; do
    [ -d "$bundle" ] || continue
    name=$(basename "$(dirname "$bundle")")
    known=0
    for entry in "${EXPECTED[@]}"; do
        [ "${entry%% *}" = "$name" ] && known=1
    done
    [ "$known" = 1 ] || fail "$name" "evidence/$name/bundle is not one of the five expected bundles"
done
if [ "$failed" -ne 0 ]; then
    echo "FAIL: $failed problem(s); the evidence does not verify as published."
    exit 1
fi
if [ ! -s "$REPORT" ]; then
    echo "FAIL: the host-chain report was not written to $REPORT"
    exit 1
fi
cat <<EOF

PASS: all five bundles verify, each under its expected profile.
Compare the five pins.txt digests above with the ones published on the Devpost page and the site.

Host-chain report: $REPORT
Open $REPO/host/inspect.html in a browser and load that file with its file picker, or drop it
on the page. It should show:
  - profile signet-vtpm-host-chain-v1: PASS, evidence level L2
  - phase genuine, role host: PASS, no file differs
  - phase tampered, role host: FAIL, as intended: the changed host fails the release
    reference on PCR 8, and the one file that differs is CHANGED PCR 8 /data/vdev-tpm-tis.so
  - Gate: NA on both phases; this bundle records no gate observations
  - no restored phase: the bundle holds no restored host quote. The restored host's matching
    event log is an observation of the live demonstration, not part of the bundle
EOF

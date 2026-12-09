#!/bin/bash
# Host-side (Linux) assembly + verification of the two-guest evidence the demo
# collected in $WORK/l3 (guest-a/ and guest-b/, each with ak.pem, expected.pcrs,
# nonce.hex, eventlog, pcrs.bin, quote.msg, quote.sig). Builds and verifies the
# signet-vtpm-two-guest-v1 bundle.
#
#   $1 = trusted source repo, $2 = commit, $3 = demo work directory.
set -euo pipefail
SOURCE=$1
COMMIT=$2
WORK=$3
REPO=$(cd "$(dirname "$0")/.." && pwd)
L3=$WORK/l3
sha() { sha256sum "$1" | cut -d' ' -f1; }
pins=(
    --source "$SOURCE" --commit "$COMMIT" --profile signet-vtpm-two-guest-v1
    --ak-sha256 "$(sha "$L3/guest-a/ak.pem")"
    --reference-sha256 "$(sha "$L3/guest-a/expected.pcrs")"
    --guest-b-ak-sha256 "$(sha "$L3/guest-b/ak.pem")"
    --guest-b-reference-sha256 "$(sha "$L3/guest-b/expected.pcrs")"
)
verify() {
    python3 -I "$REPO/host/verify_evidence.py" "$@" "${pins[@]}"
}
write_pins() { # $1 = output file: pin arguments (without --source) and the archive digest
    local archive
    archive=$(git -C "$SOURCE" -c tar.umask=0002 archive --format=tar "$COMMIT" | sha256sum | cut -d' ' -f1)
    {
        printf '%s ' "${pins[@]:2}"
        echo
        echo "# git -c tar.umask=0002 archive --format=tar $COMMIT | sha256sum: $archive"
    } > "$1"
}
rm -rf "$L3/captures" "$L3/bundle"
mkdir -p "$L3/captures"
for guest in guest-a guest-b; do
    verify capture --phase "$guest" --work "$L3/$guest" --output "$L3/captures/$guest"
done
verify pack --captures "$L3/captures" --output "$L3/bundle" --evidence-class recorded-local
verify verify "$L3/bundle" --evidence-level L3
write_pins "$L3/pins.txt"
echo "two-guest bundle verified: $L3/bundle (pins: $L3/pins.txt)"

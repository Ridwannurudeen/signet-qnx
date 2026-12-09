#!/bin/bash
# Host-side (Linux) assembly + verification of the host-chain evidence the demo
# collected in $WORK/host-chain. Builds the signet-vtpm-host-chain-v1 bundle from
# the raw host files (genuine + tampered phases + the bind digest) and verifies it.
#
#   $1 = trusted source repo (its host/signet-verify is used), $2 = commit,
#   $3 = demo work directory.
#
# The host reference is $WORK/host-reference.pcrs, predicted on the build host from the
# built files before the host ran (host/vtpm-reference.py), not replayed from this
# run's own log. The run's genuine host log must replay to the same bytes.
set -euo pipefail
SOURCE=$1
COMMIT=$2
WORK=$3
REPO=$(cd "$(dirname "$0")/.." && pwd)
HC=$WORK/host-chain

extract() { # a line of the form "SIGNET_<key> <value>" from the host-chain log
    sed -n "s/^SIGNET_$1 //p" "$HC/host-chain.log" | tail -n 1
}
# Every log this release produces is event log v2. The expected format is fixed here, not
# read from the log, so a log cannot choose a weaker replay for itself.
log_format() { # $1 = a log file: fail unless its header line declares format 2
    [ "$(head -n 1 "$1" | tr -d '\r')" = '# signet-eventlog-v2' ] || {
        echo "verify-host-chain: $1 is not event log format v2" >&2
        return 1
    }
}
bind_digest=$(extract HOST_BIND_genuine)
bind_digest_tampered=$(extract HOST_BIND_tampered)
guest_ak_name=$(extract GUEST_AK_NAME)
bind_nonce=$(tr -d '\r\n' < "$WORK/host-bind-nonce.hex")
bind_nonce_tampered=$(tr -d '\r\n' < "$WORK/host-bind-nonce-tampered.hex")
[ -n "$bind_digest" ] && [ -n "$bind_digest_tampered" ] && [ -n "$guest_ak_name" ] &&
    [ -n "$bind_nonce" ] && [ -n "$bind_nonce_tampered" ] || {
    echo "verify-host-chain: missing bind digest, guest AK name or nonce" >&2
    exit 1
}
[ "$bind_nonce" != "$bind_nonce_tampered" ] || {
    echo "verify-host-chain: the two host quotes must use different nonces" >&2
    exit 1
}
printf '%s\n' "$bind_digest" > "$HC/nonce.hex"
printf '%s\n' "$bind_digest_tampered" > "$HC/nonce-tampered.hex"

# The reference comes from the build host's prediction. Both host logs (genuine and
# tampered) must be format v2 and the genuine one must replay to exactly that reference.
cp "$WORK/host-reference.pcrs" "$HC/reference.pcrs"
predicted_fmt=$(tr -d '\r\n' < "$WORK/host-reference.format")
[ "$predicted_fmt" = 2 ] || {
    echo "verify-host-chain: the build predicted v$predicted_fmt, expected v2" >&2
    exit 1
}
log_format "$HC/host-eventlog"
log_format "$HC/host-eventlog.tampered"
python3 "$REPO/host/signet-verify" reference --log-format 2 --eventlog "$HC/host-eventlog" \
    --pcrs "$HC/host-pcrs.bin" -o "$HC/replayed.pcrs" >"$HC/reference.log" 2>&1 || {
    cat "$HC/reference.log" >&2
    echo "verify-host-chain: the genuine host log does not replay to the quoted PCRs" >&2
    exit 1
}
cmp -s "$HC/replayed.pcrs" "$HC/reference.pcrs" || {
    echo "verify-host-chain: the genuine host measurement differs from the predicted reference" >&2
    exit 1
}
reference_sha=$(sha256sum "$HC/reference.pcrs" | cut -d' ' -f1)
ak_sha=$(sha256sum "$HC/host-ak.pem" | cut -d' ' -f1)
guest_ak_sha=$(sha256sum "$WORK/ak.pem" | cut -d' ' -f1)
# The guest's genuine release reference (PCRs 8/9/10): the bound guest quote must be a quote
# of exactly this state.
guest_reference_sha=$(sha256sum "$WORK/expected.pcrs" | cut -d' ' -f1)

capture() { # $1 = phase, then the per-phase host files
    phase=$1
    mkdir -p "$HC/capture-$phase"
    cp "$HC/host-ak.pem" "$HC/capture-$phase/ak.pem"
    cp "$HC/reference.pcrs" "$HC/capture-$phase/expected.pcrs"
    [ "$phase" = genuine ] \
        && cp "$HC/nonce.hex" "$HC/capture-$phase/nonce.hex" \
        || cp "$HC/nonce-tampered.hex" "$HC/capture-$phase/nonce.hex"
    [ "$phase" = genuine ] \
        && cp "$HC/host-eventlog" "$HC/capture-$phase/eventlog" \
        || cp "$HC/host-eventlog.tampered" "$HC/capture-$phase/eventlog"
    [ "$phase" = genuine ] \
        && cp "$HC/host-pcrs.bin" "$HC/capture-$phase/pcrs.bin" \
        || cp "$HC/host-pcrs.tampered.bin" "$HC/capture-$phase/pcrs.bin"
    [ "$phase" = genuine ] \
        && cp "$HC/host-quote.msg" "$HC/capture-$phase/quote.msg" \
        || cp "$HC/host-quote.tampered.msg" "$HC/capture-$phase/quote.msg"
    [ "$phase" = genuine ] \
        && cp "$HC/host-quote.sig" "$HC/capture-$phase/quote.sig" \
        || cp "$HC/host-quote.tampered.sig" "$HC/capture-$phase/quote.sig"
}

pins=(
    --source "$SOURCE" --commit "$COMMIT" --profile signet-vtpm-host-chain-v1
    --ak-sha256 "$ak_sha" --reference-sha256 "$reference_sha"
    --bind-nonce "$bind_nonce" --tampered-bind-nonce "$bind_nonce_tampered"
    --guest-id guest-a --guest-ak-name "$guest_ak_name" --guest-ak-sha256 "$guest_ak_sha"
    --guest-reference-sha256 "$guest_reference_sha"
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

rm -rf "$HC/captures" "$HC/bundle"
mkdir -p "$HC/captures"
for phase in genuine tampered; do
    capture "$phase"
    verify capture --phase "$phase" --work "$HC/capture-$phase" \
        --output "$HC/captures/$phase"
done
# The guest quote both host quotes bind to is the demo's genuine guest quote, with its
# signature and the guest AK it was signed under.
cp "$WORK/phase-genuine/quote.msg" "$HC/captures/bind-quote.msg"
cp "$WORK/phase-genuine/quote.sig" "$HC/captures/bind-quote.sig"
cp "$WORK/ak.pem" "$HC/captures/bind-ak.pem"
cp "$WORK/expected.pcrs" "$HC/captures/bind-reference.pcrs"
verify pack --captures "$HC/captures" --output "$HC/bundle" \
    --evidence-class recorded-local
verify verify "$HC/bundle"
write_pins "$HC/pins.txt"
echo "host-chain bundle verified: $HC/bundle (pins: $HC/pins.txt)"

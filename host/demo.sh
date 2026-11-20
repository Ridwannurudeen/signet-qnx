#!/bin/bash
# signet-demo: the whole Signet story on one guest, start to finish.
#
#   build      cross-build, build the image, boot it
#   reference  turn the golden boot's event log into the reference PCR file
#   provision  create the AK and seal a key to those PCRs
#   quote      ask the guest for a quote over a fresh nonce and verify it on the host
#   tamper     change one measured byte, reboot, and watch both checks refuse
#   restore    put the byte back and show the system is trusted again
#
# Every verdict is computed by host/signet-verify, outside the guest.
# Run it inside WSL, from anywhere:  bash host/demo.sh all
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
WORK=${SIGNET_WORK:-$HOME/signet-demo}
SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p $PORT root@127.0.0.1"
VERIFY=$REPO/host/signet-verify

guest() { $SSH "$@"; }
fetch() { $SSH "cat $1" > "$2"; }
push() { $SSH "cat > $2" < "$1"; }
say() { printf '\n== %s\n' "$*"; }

# Reads the live PCRs and the event log, replays one into the other, and writes the
# reference file named by $1.
reference() {
    guest 'tpm2_pcrread -o /tmp/signet-pcrs.bin sha256:8,9,10' >/dev/null
    fetch /dev/shmem/signet-eventlog "$WORK/eventlog"
    fetch /tmp/signet-pcrs.bin "$WORK/pcrs.bin"
    "$VERIFY" reference --eventlog "$WORK/eventlog" --pcrs "$WORK/pcrs.bin" -o "$1"
}

# Asks for a quote over a fresh nonce and checks it against the reference named by $1.
quote() {
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/nonce.hex"
    push "$WORK/nonce.hex" /tmp/signet-nonce.hex
    guest 'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote' >/dev/null
    fetch /tmp/signet-quote/quote.msg "$WORK/quote.msg"
    fetch /tmp/signet-quote/quote.sig "$WORK/quote.sig"
    fetch /tmp/signet-quote/eventlog "$WORK/quote-eventlog"
    "$VERIFY" verify --ak "$WORK/ak.pem" --nonce-file "$WORK/nonce.hex" \
        --quote "$WORK/quote.msg" --sig "$WORK/quote.sig" \
        --eventlog "$WORK/quote-eventlog" --expected "$1"
}

boot() {
    bash "$REPO/host/stop-vm.sh" >/dev/null 2>&1 || true
    bash "$REPO/host/run-vm.sh" >/dev/null
    for _ in $(seq 1 60); do
        guest true 2>/dev/null && return 0
        sleep 2
    done
    echo "signet-demo: the guest did not come up on port $PORT" >&2
    return 1
}

step_build() {
    say "build"
    . "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
    make -C "$REPO" clean all
    bash "$REPO/image/build-image.sh"
    boot
}

step_reference() {
    say "reference: replay a boot's event log into PCR 8, 9 and 10"
    mkdir -p "$WORK"
    reference "$WORK/reference.pcrs"
    cp "$WORK/eventlog" "$WORK/reference-eventlog"
    cp "$WORK/reference.pcrs" "$WORK/reference-orig.pcrs"
}

step_provision() {
    say "provision: AK and a key sealed to the reference PCRs"
    push "$WORK/reference.pcrs" /tmp/signet-reference.pcrs
    guest 'signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov'
    fetch /tmp/signet-prov/ak.pem "$WORK/ak.pem"
    fetch /tmp/signet-prov/key.fingerprint "$WORK/key.fingerprint"
    echo "sealed-key fingerprint: $(cat "$WORK/key.fingerprint")"
}

step_quote() {
    say "quote: a fresh nonce, signed by the AK, checked on the host"
    quote "$WORK/reference.pcrs"
}

# One byte appended to a measured binary: the file still runs, the measurement does not lie.
step_tamper() {
    say "tamper: one byte into /system/bin/signet-controller, then reboot"
    guest 'set -e
           cp /system/bin/signet-controller /data/signet-controller.orig
           cp /system/bin/signet-controller /system/bin/signet-controller.new
           printf x >> /system/bin/signet-controller.new
           mv -f /system/bin/signet-controller.new /system/bin/signet-controller
           sync'
    boot

    say "the tampered boot measures differently"
    reference "$WORK/tampered.pcrs"
    cp "$WORK/eventlog" "$WORK/tampered-eventlog"
    if cmp -s "$WORK/tampered.pcrs" "$WORK/reference-orig.pcrs"; then
        echo "signet-demo: FAIL, a tampered boot measured the same" >&2
        return 1
    fi
    echo "the tampered and release references differ in" \
        "$(cmp -l "$WORK/tampered.pcrs" "$WORK/reference-orig.pcrs" | wc -l) bytes"

    say "the quote from the tampered boot is rejected against the release reference"
    quote "$WORK/reference-orig.pcrs" && {
        echo "signet-demo: FAIL, a tampered boot verified" >&2
        return 1
    }

    say "the sealed key stays shut, so the controller does not start"
    if grep -q "signet-gate: key stays sealed" "$VM/output/serial.log"; then
        echo "signet-gate refused on the tampered boot"
    else
        echo "signet-demo: FAIL, no refusal on the tampered boot" >&2
        return 1
    fi
}

step_restore() {
    say "restore: the original byte comes back"
    guest 'set -e
           cp /data/signet-controller.orig /system/bin/signet-controller.new
           mv -f /system/bin/signet-controller.new /system/bin/signet-controller
           sync'
    boot
    grep -q "signet-gate: key unsealed; starting signet-controller" "$VM/output/serial.log" \
        && echo "the controller started on the restored boot" \
        || echo "signet-demo: the controller did not start on the restored boot" >&2
    quote "$WORK/reference-orig.pcrs"
}

all() {
    step_build
    step_reference
    step_provision
    step_quote
    step_tamper
    step_restore
}

mkdir -p "$WORK"
case ${1:-all} in
build) step_build ;;
reference) step_reference ;;
provision) step_provision ;;
quote) step_quote ;;
tamper) step_tamper ;;
restore) step_restore ;;
all) all ;;
*) echo "usage: $0 [build|reference|provision|quote|tamper|restore|all]" >&2; exit 2 ;;
esac

#!/bin/bash
# signet-demo: the whole Signet story on one guest, start to finish.
#
#   build      cross-build, build the image, boot it
#   reference  turn the golden boot's event log into the reference PCR file
#   provision  create the AK and seal a key to those PCRs
#   quote      ask the guest for a quote over a fresh nonce and verify it on the host
#   tamper     change one measured byte, reboot, and watch both checks refuse
#   restore    put the byte back and show the system is trusted again
#   attack     check root device denial and an authorized quote
#   boot-window check a second key release is refused
#   aarch64    run the aarch64 chain (raw loading by default; SIGNET_BOOT_MODE=uefi opts in)
#   firmware-root run the UEFI demo, then flip and restore a kernel byte
#
# Every verdict is computed by host/signet-verify, outside the guest.
# With SIGNET_CAPTURE_DIR set, all and firmware-root also boot the provisioned release
# once more and copy each phase's evidence into its own directory there.
# Run it inside WSL, from anywhere:  bash host/demo.sh all
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd -P)
VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
WORK=${SIGNET_WORK:-$HOME/signet-demo}
case ${1:-all} in
aarch64) export SIGNET_ARCH=aarch64le SIGNET_BOOT_MODE=${SIGNET_BOOT_MODE:-raw} ;;
firmware-root) export SIGNET_ARCH=${SIGNET_ARCH:-x86_64} SIGNET_BOOT_MODE=uefi ;;
esac
ARCH=${SIGNET_ARCH:-x86_64}
BOOT_MODE=${SIGNET_BOOT_MODE:-$([ "$ARCH" = aarch64le ] && echo raw || echo bios)}
export SIGNET_ARCH=$ARCH SIGNET_BOOT_MODE=$BOOT_MODE
PCRS=sha256:8,9,10
SEAL_PCRS=sha256:8,9,10,11
EFI=()
if [ "$BOOT_MODE" = uefi ]; then
    PCRS=sha256:4,8,9,10
    SEAL_PCRS=sha256:4,8,9,10,11
    EFI=(--efi "$WORK/release.efi")
fi
SSH_KEY_OPT=()
if [ -n "${SIGNET_SSH_KEY:-}" ]; then SSH_KEY_OPT=(-i "$SIGNET_SSH_KEY"); fi
SSH="ssh ${SSH_KEY_OPT[@]} -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p $PORT root@127.0.0.1"
VERIFY=${SIGNET_VERIFY:-$REPO/host/signet-verify}

guest() {
    local rc=0
    local command="$*"
    local limit=60
    case $command in 'signet-provision '*) limit=300 ;; esac
    command=${command//\'/\'\\\'\'}
    timeout --kill-after=5s "$((limit + 15))s" $SSH "TPM2TOOLS_TCTI=tabrm:/dev/tpmrm0 timeout -k 5 $limit sh -c '$command'" || rc=$?
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        echo "signet-demo: guest command timed out on port $PORT" >&2
    fi
    return "$rc"
}
fetch() { guest "cat $1" > "$2"; }
push() { guest "cat > $2" < "$1"; }
say() { printf '\n== %s\n' "$*"; }

# Reads the live PCRs and the event log, replays one into the other, and writes the
# reference file named by $1.
reference() {
    guest "if [ -f /proc/boot/secpol.bin ]; then
        TPM2TOOLS_TCTI=tabrm:/dev/tpmrm0 signet-tpm tpm2_pcrread -o /tmp/signet-pcrs.bin $PCRS
        else TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread -o /tmp/signet-pcrs.bin $PCRS; fi" >/dev/null
    fetch /dev/shmem/signet-eventlog "$WORK/eventlog"
    fetch /tmp/signet-pcrs.bin "$WORK/pcrs.bin"
    local efi=("${EFI[@]}")
    if [ "$#" -gt 1 ]; then efi=(--efi "$2"); fi
    "$VERIFY" reference --log-format 2 --eventlog "$WORK/eventlog" --pcrs "$WORK/pcrs.bin" "${efi[@]}" -o "$1"
}

# Asks for a quote over a fresh nonce and checks it against the reference named by $1.
quote() {
    local rc=0
    : > "$WORK/verifier.err" || return 2
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/nonce.hex" || return 2
    push "$WORK/nonce.hex" /tmp/signet-nonce.hex || return 2
    guest "signet-quote /tmp/signet-nonce.hex /tmp/signet-quote $PCRS" >/dev/null || return 2
    fetch /tmp/signet-quote/quote.msg "$WORK/quote.msg" || return 2
    fetch /tmp/signet-quote/quote.sig "$WORK/quote.sig" || return 2
    fetch /tmp/signet-quote/eventlog "$WORK/quote-eventlog" || return 2
    "$VERIFY" verify --log-format 2 --ak "$WORK/ak.pem" --nonce-file "$WORK/nonce.hex" \
        --quote "$WORK/quote.msg" --sig "$WORK/quote.sig" \
        --eventlog "$WORK/quote-eventlog" --reference-eventlog "$WORK/reference-eventlog" \
        --expected "$1" "${EFI[@]}" \
        2>"$WORK/verifier.err" || rc=$?
    cat "$WORK/verifier.err" >&2
    return "$rc"
}

reject_quote() {
    local expected=$1 rc=0
    quote "$WORK/reference-orig.pcrs" || rc=$?
    if [ "$rc" -ne 1 ] ||
       ! grep -Fxq "verdict: FAIL, $expected" "$WORK/verifier.err"; then
        echo "signet-demo: FAIL, expected verifier rejection (1): $expected; got $rc" >&2
        return 1
    fi
}

gate_closed() {
    if ! tr -d '\r' < "$VM/output/serial.log" |
       grep -Fx 'signet-gate: key stays sealed: measurements do not match the sealed policy; not starting signet-controller' >/dev/null ||
       grep -q 'signet-controller: armed' "$VM/output/serial.log"; then
        echo "signet-demo: FAIL, gate refusal or controller absence not proved" >&2
        return 1
    fi
    echo "signet-gate refused on the tampered boot"
    echo "no controller armed"
}

gate_open() {
    if ! grep -q 'signet-gate: key unsealed; starting signet-controller' "$VM/output/serial.log" ||
       ! grep -q 'signet-controller: armed' "$VM/output/serial.log"; then
        echo "signet-demo: FAIL, the restored controller did not start" >&2
        return 1
    fi
    echo "the controller started on the restored boot"
}

boot() {
    bash "$REPO/host/stop-vm.sh" >/dev/null
    bash "$REPO/host/run-vm.sh" >/dev/null
    for _ in $(seq 1 60); do
        guest true 2>/dev/null && return 0
        sleep 2
    done
    echo "signet-demo: the guest did not come up on port $PORT" >&2
    return 1
}

# Copies this boot's evidence into $SIGNET_CAPTURE_DIR/$1, which must not exist yet:
# the accepted reference and AK, the last quote, a fresh PCR read and the serial log.
capture() {
    if [ -z "${SIGNET_CAPTURE_DIR:-}" ]; then return 0; fi
    local out="$SIGNET_CAPTURE_DIR/$1"
    mkdir -p "$SIGNET_CAPTURE_DIR"
    mkdir "$out" || return
    guest "signet-tpm tpm2_pcrread -o /tmp/signet-pcrs.bin $PCRS" >/dev/null
    fetch /tmp/signet-pcrs.bin "$out/pcrs.bin"
    cp "$WORK/ak.pem" "$WORK/reference-orig.pcrs" "$WORK/key.fingerprint" "$WORK/nonce.hex" \
        "$WORK/quote.msg" "$WORK/quote.sig" "$WORK/quote-eventlog" "$VM/output/serial.log" "$out/"
    echo "captured $1 in $out"
}

step_build() {
    say "build"
    . "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
    bash "$REPO/host/stop-vm.sh" >/dev/null
    make -C "$REPO" ARCH="$ARCH" clean all
    bash "$REPO/image/build-image.sh"
    if [ "${#EFI[@]}" -gt 0 ]; then
        cp --remove-destination "$VM/output/ifs.bin" "$WORK/release.efi"
        chmod a-w "$WORK/release.efi"
    fi
    boot
}

step_reference() {
    say "reference: replay a boot's event log into PCR 8, 9 and 10"
    if [ "${#EFI[@]}" -gt 0 ]; then
        echo "firmware: predict PCR 4 from the release EFI application"
    fi
    mkdir -p "$WORK"
    reference "$WORK/reference.pcrs"
    cp "$WORK/eventlog" "$WORK/reference-eventlog"
    cp "$WORK/reference.pcrs" "$WORK/reference-orig.pcrs"
}

step_provision() {
    say "provision: AK and a key sealed to the reference PCRs"
    cat "$WORK/reference.pcrs" > "$WORK/seal-reference.pcrs"
    head -c 32 /dev/zero >> "$WORK/seal-reference.pcrs"
    push "$WORK/seal-reference.pcrs" /tmp/signet-reference.pcrs
    guest "signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov $SEAL_PCRS"
    fetch /tmp/signet-prov/ak.pem "$WORK/ak.pem"
    fetch /tmp/signet-prov/key.fingerprint "$WORK/key.fingerprint"
    echo "sealed-key fingerprint: $(cat "$WORK/key.fingerprint")"
}

step_quote() {
    say "quote: a fresh nonce, signed by the AK, checked on the host"
    quote "$WORK/reference.pcrs"
}

# The provisioning boot has no sealed key at startup, so evidence of the genuine
# system comes from the next boot, where the gate unseals.
step_genuine() {
    say "genuine: boot the provisioned release, then quote against the reference"
    boot
    gate_open
    step_boot_window
    quote "$WORK/reference-orig.pcrs"
    capture genuine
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
    reject_quote 'PCR 9 differs from the release reference'

    say "the sealed key stays shut, so the controller does not start"
    gate_closed
    capture tampered
}

step_restore() {
    say "restore: the original byte comes back"
    guest 'set -e
           cp /data/signet-controller.orig /system/bin/signet-controller.new
           mv -f /system/bin/signet-controller.new /system/bin/signet-controller
           sync'
    boot
    gate_open
    step_boot_window
    quote "$WORK/reference-orig.pcrs"
    capture restored
}

step_boot_window() {
    say "boot window: a second unseal must fail with policy refusal"
    local rc=0
    guest 'signet-gate signet-controller' >"$WORK/boot-window.out" 2>"$WORK/boot-window.err" || rc=$?
    if [ "$rc" -ne 1 ] ||
       ! grep -q '^ERROR: Esys_Unseal(0x99D)' "$WORK/boot-window.err" ||
       grep -q '^signet-tpm:' "$WORK/boot-window.err"; then
        cat "$WORK/boot-window.err" >&2
        echo "signet-demo: FAIL, second unseal did not return policy refusal 0x99D" >&2
        return 1
    fi
    guest 'signet-tpm tpm2_pcrread -o /tmp/signet-pcr11.bin sha256:11' >/dev/null
    fetch /tmp/signet-pcr11.bin "$WORK/boot-window.pcr"
    python3 - "$WORK/boot-window.pcr" <<'PY'
import hashlib
from pathlib import Path
import sys

closed = hashlib.sha256(bytes(32) + hashlib.sha256(b"signet-boot-window-closed").digest()).digest()
if Path(sys.argv[1]).read_bytes() != closed:
    sys.exit("signet-demo: FAIL, PCR 11 does not contain the boot-window close extension")
PY
    echo "boot-window closed: second unseal refused (0x99D)"
}

step_attack() {
    say "attack: root direct device open is denied, authorized quote succeeds"
    guest 'test "$(id -u)" = 0 && secpol -Q' >"$WORK/policy-id"
    if ! python3 - "$WORK/policy-id" <<'PY'
from pathlib import Path
import re
import sys

identifier = re.fullmatch(r"policy id:([0-9a-fA-F]{8}) \(immutable\)\r?\n?",
                          Path(sys.argv[1]).read_text(encoding="ascii"))
if identifier is None or int(identifier[1], 16) == 0:
    sys.exit(1)
PY
    then
        echo "signet-demo: FAIL, no active policy identifier" >&2
        return 1
    fi
    local rc=0
    guest 'LC_ALL=C tpmprobe /dev/tpm0' >"$WORK/attack.out" 2>"$WORK/attack.err" || rc=$?
    if [ "$rc" -ne 1 ] ||
       ! tr -d '\r' < "$WORK/attack.err" | grep -Fxq '/dev/tpm0: Operation not permitted'; then
        cat "$WORK/attack.err" >&2
        echo "signet-demo: FAIL, root device open did not return EPERM" >&2
        return 1
    fi
    quote "$WORK/reference-orig.pcrs"
    echo "root /dev/tpm0 open denied (EPERM); authorized quote passed"
}

step_firmware() {
    say "firmware tamper: flip one procnto-smp-instr byte without rebuilding the image"
    bash "$REPO/host/stop-vm.sh" >/dev/null
    . "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
    python3 "$REPO/host/firmware-image.py" flip --vm "$VM" --release "$WORK/release.efi"
    boot
    reference "$WORK/firmware-tampered.pcrs" "$VM/output/ifs.bin"
    if cmp -s <(head -c 32 "$WORK/firmware-tampered.pcrs") <(head -c 32 "$WORK/reference-orig.pcrs"); then
        echo "signet-demo: FAIL, kernel tamper did not move PCR 4" >&2
        return 1
    fi
    if ! cmp -s <(tail -c +33 "$WORK/firmware-tampered.pcrs") <(tail -c +33 "$WORK/reference-orig.pcrs"); then
        echo "signet-demo: FAIL, kernel tamper changed PCRs 8-10" >&2
        return 1
    fi
    guest 'signet-tpm tpm2_pcrread -o /tmp/signet-firmware-pcr11.bin sha256:11' >/dev/null
    fetch /tmp/signet-firmware-pcr11.bin "$WORK/firmware-pcr11.bin"
    if ! cmp -s "$WORK/firmware-pcr11.bin" <(head -c 32 /dev/zero); then
        echo "signet-demo: FAIL, firmware rejection changed PCR 11 from the enrollment reference" >&2
        return 1
    fi
    echo "only PCR 4 moved; PCRs 8-11 match the enrollment reference"
    reject_quote 'the firmware PCR 4 prediction does not match the quoted PCR digest'
    gate_closed
    capture firmware-tampered
    say "firmware restore: restore the exact release bytes without rebuilding"
    bash "$REPO/host/stop-vm.sh" >/dev/null
    python3 "$REPO/host/firmware-image.py" restore --vm "$VM" --release "$WORK/release.efi"
    boot
    reference "$WORK/firmware-restored.pcrs"
    cmp "$WORK/firmware-restored.pcrs" "$WORK/reference-orig.pcrs"
    gate_open
    step_boot_window
    quote "$WORK/reference-orig.pcrs"
    capture firmware-restored
}

all() {
    step_build
    step_reference
    step_provision
    step_quote
    if [ -n "${SIGNET_CAPTURE_DIR:-}" ]; then step_genuine; fi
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
attack) step_attack ;;
boot-window) step_boot_window ;;
all|aarch64) all ;;
firmware-root) all; step_firmware ;;
*) echo "usage: $0 [build|reference|provision|quote|tamper|restore|attack|boot-window|all|aarch64|firmware-root]" >&2
   exit 2 ;;
esac

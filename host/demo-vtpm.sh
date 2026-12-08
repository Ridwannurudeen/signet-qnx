#!/bin/bash
set -euo pipefail
[[ $# = 0 || ( $# = 1 && $1 = --run-only ) ]] || exit 2
: "${SIGNET_VM:?set an allocated VM directory}"
: "${SIGNET_PORT:?set its SSH port}"
: "${SIGNET_WORK:?set an evidence directory}"
REPO=$(cd "$(dirname "$0")/.." && pwd)
ROOT=${SIGNET_ARM_TOOLS:-$HOME/aarch64-tools/root}
SWTPM=${SIGNET_SWTPM:-$HOME/signet-tools/prefix/bin/swtpm}
TPM_PORT=${SIGNET_VTPM_PORT:-23250}
STAGE2=${SIGNET_STAGE2:-0}
[[ $SIGNET_PORT =~ ^[0-9]+$ && $TPM_PORT =~ ^[0-9]+$ ]] || exit 2
[[ $STAGE2 = 0 || $STAGE2 = 1 ]] || exit 2
[[ $SIGNET_VM = /* && $SIGNET_WORK = /* ]] || exit 2
mkdir -p "$SIGNET_VM" "$SIGNET_WORK"
SIGNET_VM=$(cd "$SIGNET_VM" && pwd -P)
SIGNET_WORK=$(cd "$SIGNET_WORK" && pwd -P)
exec 9>"$SIGNET_VM/vtpm.lock"
flock -n 9 || { echo 'the allocated VM is in use' >&2; exit 1; }
test ! -e "$SIGNET_VM/output/qemu.pid"
PORTS=("$SIGNET_PORT")
if [[ $STAGE2 = 0 ]]; then PORTS+=("$TPM_PORT"); fi
for port in "${PORTS[@]}"; do
    if [ -n "$(ss -H -ltn "sport = :$port")" ]; then
        echo "port $port is already in use" >&2
        exit 1
    fi
done
qemu_supervisor=
backend_supervisor=
cleanup() {
    status=$?
    trap - EXIT
    trap '' PIPE
    # Announce to the backend supervisor that the peer (QEMU) is about to stop,
    # so a peer-driven daemon exit that follows is accepted as a normal stop.
    if [ -n "$backend_supervisor" ] && [[ $STAGE2 = 1 ]]; then
        printf p >&"$backend_input" || { [ "$status" -ne 0 ] || status=1; }
    fi
    if [ -n "$qemu_supervisor" ]; then
        cp "$SIGNET_VM/output/serial.log" "$SIGNET_WORK/serial.log" || { [ "$status" -ne 0 ] || status=1; }
        printf s >&"$qemu_input" || { [ "$status" -ne 0 ] || status=1; }
        exec {qemu_input}>&-
        wait "$qemu_supervisor" || { [ "$status" -ne 0 ] || status=1; }
    fi
    if [ -n "$backend_supervisor" ]; then
        printf s >&"$backend_input" || { [ "$status" -ne 0 ] || status=1; }
        exec {backend_input}>&-
        wait "$backend_supervisor" || { [ "$status" -ne 0 ] || status=1; }
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ ${1:-} != --run-only ]]; then
    if [[ $STAGE2 = 1 ]]; then
        bash "$REPO/vtpmd/build-qnx.sh" aarch64le > "$SIGNET_WORK/vtpmd-build.log" 2>&1
    fi
    bash "$REPO/image/build-vtpm-images.sh" > "$SIGNET_WORK/build.log" 2>&1
fi
TPM_STATE=$(mktemp -d "$SIGNET_WORK/tpm.XXXXXX")
BACKEND_ARGS=()
QEMU_TPM=()
if [[ $STAGE2 = 0 ]]; then
    BACKEND_ARGS=(--server "type=tcp,port=$TPM_PORT,bindaddr=127.0.0.1")
else
    QEMU_TPM=(-chardev "socket,id=chrtpm,path=$TPM_STATE/control.sock"
              -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis-device,tpmdev=tpm0)
fi
coproc BACKEND { exec python3 "$REPO/host/vtpm-process.py" "$TPM_STATE/swtpm.pid" -- \
    "$SWTPM" socket --tpm2 --tpmstate "dir=$TPM_STATE" "${BACKEND_ARGS[@]}" \
    --ctrl "type=unixio,path=$TPM_STATE/control.sock" \
    --flags not-need-init,startup-clear --pid "file=$TPM_STATE/swtpm.pid" \
    --log "file=$TPM_STATE/swtpm.log,level=1" --daemon; }
exec {backend_input}>&"${BACKEND[1]}"
backend_supervisor=$BACKEND_PID
read -r -t 15 readiness <&"${BACKEND[0]}"
[[ $readiness = ready ]]
cd "$SIGNET_VM"
coproc QEMU { exec env LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu" \
    python3 "$REPO/host/vtpm-process.py" --disk "$SIGNET_VM/output/disk-qemu.vmdk" \
    "$SIGNET_VM/output/qemu.pid" -- \
    "$ROOT/usr/bin/qemu-system-aarch64" -L "$ROOT/usr/share/qemu" \
    -daemonize -pidfile output/qemu.pid -display none -serial file:output/serial.log \
    -machine virt-4.2,virtualization=on,gic-version=3 -accel tcg -cpu cortex-a57 -smp 2 -m 2G \
    -kernel output/ifs.bin \
    -drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device virtio-blk-device,drive=drv0 \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SIGNET_PORT-:22" -device virtio-net-device,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0 \
    "${QEMU_TPM[@]}"; }
exec {qemu_input}>&"${QEMU[1]}"
qemu_supervisor=$QEMU_PID
read -r -t 15 readiness <&"${QEMU[0]}"
[[ $readiness = ready ]]
for _ in $(seq 1 60); do
    grep -q 'Startup complete' output/serial.log && break
    sleep 2
done
grep -q 'Startup complete' output/serial.log
KEY_OPT=()
if [ -n "${SIGNET_SSH_KEY:-}" ]; then KEY_OPT=(-i "$SIGNET_SSH_KEY"); fi
SSH=("${KEY_OPT[@]}" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -p "$SIGNET_PORT")
SCP=(-O "${KEY_OPT[@]}" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SIGNET_PORT")
ready=no
for _ in $(seq 1 12); do
    if timeout 15 ssh "${SSH[@]}" root@127.0.0.1 true > "$SIGNET_WORK/ssh-ready.log" 2>&1; then
        ready=yes
        break
    fi
    sleep 2
done
if [ "$ready" != yes ]; then cat "$SIGNET_WORK/ssh-ready.log" >&2; exit 1; fi
timeout 30 ssh "${SSH[@]}" root@127.0.0.1 qvm-check > "$SIGNET_WORK/qvm-check.log" 2>&1
if [[ $STAGE2 = 1 ]]; then
    timeout 90 scp "${SCP[@]}" "$REPO/build/aarch64le/vtpmd" "$REPO/build/aarch64le/vtpm-state-probe" \
        "$REPO/build/vtpm-release/devc-tpm" "$REPO/build/vtpm-release/tpmprobe" root@127.0.0.1:/data/
    timeout 90 scp "${SCP[@]}" "$REPO/build/stage2-root-aarch64le/tmp/signet-stage2/lib/libtpms.so.10" root@127.0.0.1:/data/
    for library in "$REPO"/build/vtpm-host-libs-aarch64le/*; do
        timeout 90 scp "${SCP[@]}" "$library" root@127.0.0.1:/data/
    done
fi
if [[ $STAGE2 = 1 ]]; then
    endpoint=unix:/data/vtpmd-guest-a/backend.sock
else
    endpoint=10.0.2.2:$TPM_PORT
fi
cat > "$SIGNET_WORK/guest.conf" <<CONF
system signet-tpm-guest
logger error,fatal,internal,warn,info stderr
ram 0x80000000,256M
cpu
load /data/inner.ifs
vdev gic
    version 3
vdev pl011
    hostdev >/data/guest-console.log
    loc 0x1c090000
    intr gic:37
vdev tpm-tis
    loc 0x21000000
    backend $endpoint
CONF
timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/inner.ifs" root@127.0.0.1:/data/inner.ifs
timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/guest.conf" "$REPO/host/vtpm-trial.sh" \
    "$REPO/build/aarch64le/vdev-tpm-tis.so" root@127.0.0.1:/data/
trial_status=0
timeout 600 ssh "${SSH[@]}" root@127.0.0.1 "sh /data/vtpm-trial.sh $STAGE2" > "$SIGNET_WORK/guest-trial.log" 2>&1 || trial_status=$?
for file in guest-console.log inner.log; do
    timeout 30 ssh "${SSH[@]}" root@127.0.0.1 "if test -f /data/$file; then cat /data/$file; fi" > "$SIGNET_WORK/$file"
done
if [[ $STAGE2 = 1 ]]; then
    timeout 30 ssh "${SSH[@]}" root@127.0.0.1 \
        'for f in /data/host-driver.log /data/host-probe.log /data/vtpmd-a.log /data/vtpmd-a-reload.log /data/state-swap.log /data/state-rollback.log /data/state-missing.log /data/state-host-failure.log /data/vtpmd-a-recovered.log; do if test -f "$f"; then echo "$f"; cat "$f"; fi; done' \
        > "$SIGNET_WORK/state-checks.log"
fi
cat "$SIGNET_WORK/guest-trial.log"
if [ "$trial_status" -ne 0 ]; then
    cat "$SIGNET_WORK/inner.log" >&2
    exit "$trial_status"
fi
python3 - "$SIGNET_WORK/guest-console.log" "$SIGNET_WORK" <<'PY'
from pathlib import Path
import base64, re, sys
text = Path(sys.argv[1]).read_text(errors='replace')
rows = re.findall(r'^SIGNET_ARTIFACT ([a-z.]+) ([A-Za-z0-9+/=]+)\r?$', text, flags=re.M)
expected = {'ak.pem', 'quote.msg', 'quote.sig', 'eventlog', 'pcrs.bin'}
if len(rows) != len(expected) or {name for name, _ in rows} != expected:
    raise SystemExit('missing or duplicate guest attestation artifact')
for name, encoded in rows:
    data = base64.b64decode(encoded, validate=True)
    if not data or len(data) > 65536:
        raise SystemExit('invalid guest attestation artifact size')
    Path(sys.argv[2], name).write_bytes(data)
PY
python3 "$REPO/host/signet-verify" reference --log-format 2 --eventlog "$SIGNET_WORK/eventlog" \
    --pcrs "$SIGNET_WORK/pcrs.bin" -o "$SIGNET_WORK/replayed.pcrs"
cmp "$SIGNET_WORK/replayed.pcrs" "$SIGNET_WORK/expected.pcrs"
python3 "$REPO/host/signet-verify" verify --log-format 2 --require-signet-pcrs --ak "$SIGNET_WORK/ak.pem" \
    --nonce-file "$SIGNET_WORK/nonce.hex" --quote "$SIGNET_WORK/quote.msg" \
    --sig "$SIGNET_WORK/quote.sig" --eventlog "$SIGNET_WORK/eventlog" \
    --expected "$SIGNET_WORK/expected.pcrs"
echo 'Hypervisor guest quote verified against the host release reference'

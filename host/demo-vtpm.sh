#!/bin/bash
set -euo pipefail
[[ $# = 0 || ( $# = 1 && $1 = --run-only ) ]] || exit 2
: "${SIGNET_VM:?set an allocated VM directory}"
: "${SIGNET_PORT:?set its SSH port}"
: "${SIGNET_WORK:?set an evidence directory}"
REPO=$(cd "$(dirname "$0")/.." && pwd)
ROOT=${SIGNET_ARM_TOOLS:-$HOME/aarch64-tools/root}
if [ -n "${SIGNET_SWTPM:-}" ]; then
    SWTPM=$SIGNET_SWTPM
else
    SWTPM=$HOME/signet-tools/prefix/bin/swtpm
fi
[[ -n $SWTPM && -x $SWTPM ]] || { echo "swtpm not found at $SWTPM (set SIGNET_SWTPM or install swtpm)" >&2; exit 2; }
TPM_PORT=${SIGNET_VTPM_PORT:-23250}
STAGE2=${SIGNET_STAGE2:-0}
HOST_CHAIN=${SIGNET_HOST_CHAIN:-0}
TWO_GUEST=${SIGNET_TWO_GUEST:-0}
[[ $SIGNET_PORT =~ ^[0-9]+$ && $TPM_PORT =~ ^[0-9]+$ ]] || exit 2
[[ $STAGE2 = 0 || $STAGE2 = 1 ]] || exit 2
[[ $HOST_CHAIN = 0 || ( $HOST_CHAIN = 1 && $STAGE2 = 1 ) ]] || exit 2
[[ $TWO_GUEST = 0 || ( $TWO_GUEST = 1 && $STAGE2 = 1 ) ]] || exit 2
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
load /data/current.ifs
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
timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/inner-provision.ifs" root@127.0.0.1:/data/inner-provision.ifs
timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/inner-genuine.ifs" root@127.0.0.1:/data/inner-genuine.ifs
if [[ $STAGE2 = 1 ]]; then
    timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/inner-tampered.ifs" root@127.0.0.1:/data/inner-tampered.ifs
    timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/inner-restored.ifs" root@127.0.0.1:/data/inner-restored.ifs
fi
timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/guest.conf" "$REPO/host/vtpm-trial.sh" \
    "$REPO/build/aarch64le/vdev-tpm-tis.so" root@127.0.0.1:/data/
if [[ $HOST_CHAIN = 1 ]]; then
    # The host reference is predicted here, on the build host, from the files about to
    # be copied (the manifest in host/vtpm-host-measure.list), before the host runs
    # anything. It does not come from the run being verified. The log format is the one
    # the built signet-measure writes.
    HOST_LOG_FORMAT=$(python3 "$REPO/host/vtpm-reference.py" format "$REPO/build/vtpm-release/signet-measure")
    python3 "$REPO/host/vtpm-reference.py" predict --list "$REPO/host/vtpm-host-measure.list" \
        --log-format "$HOST_LOG_FORMAT" -o "$SIGNET_WORK/host-reference.pcrs" \
        --file /data/vdev-tpm-tis.so="$REPO/build/aarch64le/vdev-tpm-tis.so" \
        --file /data/vtpmd="$REPO/build/aarch64le/vtpmd" \
        --file /data/libtpms.so.10="$REPO/build/stage2-root-aarch64le/tmp/signet-stage2/lib/libtpms.so.10" \
        --file /data/devc-tpm="$REPO/build/vtpm-release/devc-tpm" \
        --file /data/guest.conf="$SIGNET_WORK/guest.conf" \
        --file /data/inner-genuine.ifs="$SIGNET_WORK/inner-genuine.ifs"
    printf '%s\n' "$HOST_LOG_FORMAT" > "$SIGNET_WORK/host-reference.format"
    # Host-chain host tools: our host measurer + TCTI, the host manifest and step script, and
    # the SDP's tpm2-tools and shutdown (copied to the VM only, never into the tree).
    : "${QNX_TARGET:?source qnxsdp-env.sh for the host tpm2-tools}"
    HOST_TOOLS=("$REPO/build/vtpm-release/signet-measure" "$REPO/build/vtpm-release/libtss2-tcti-device.so.0"
                "$REPO/host/vtpm-host-measure.list" "$REPO/host/vtpm-host-chain.sh"
                "$QNX_TARGET/aarch64le/sbin/shutdown")
    for tool in tpm2_createek tpm2_createak tpm2_evictcontrol tpm2_flushcontext \
        tpm2_readpublic tpm2_pcrread tpm2_quote; do
        HOST_TOOLS+=("$QNX_TARGET/aarch64le/usr/bin/$tool")
    done
    timeout 120 scp "${SCP[@]}" "${HOST_TOOLS[@]}" root@127.0.0.1:/data/
fi
trial_status=0
timeout 900 ssh "${SSH[@]}" root@127.0.0.1 \
    "sh /data/vtpm-trial.sh $STAGE2 $HOST_CHAIN" 2>&1 | tee "$SIGNET_WORK/guest-trial.log" ||
    trial_status=${PIPESTATUS[0]}
for file in console-provision.log console-genuine.log console-tampered.log console-restored.log \
    inner-provision.log inner-genuine.log inner-tampered.log inner-restored.log; do
    timeout 30 ssh "${SSH[@]}" root@127.0.0.1 "if test -f /data/$file; then cat /data/$file; fi" > "$SIGNET_WORK/$file"
done
if [[ $STAGE2 = 1 ]]; then
    timeout 60 ssh "${SSH[@]}" root@127.0.0.1 \
        'for f in /data/host-driver.log /data/host-probe.log /data/vtpmd-a.log /data/vtpmd-a-reload.log /data/state-swap.log /data/state-rollback.log /data/state-missing.log /data/state-host-failure.log /data/vtpmd-a-recovered.log; do if test -f "$f"; then echo "$f"; cat "$f"; fi; done' \
        > "$SIGNET_WORK/state-checks.log"
fi
if [ "$trial_status" -ne 0 ]; then
    cat "$SIGNET_WORK/inner-provision.log" "$SIGNET_WORK/inner-genuine.log" "$SIGNET_WORK/inner-tampered.log" "$SIGNET_WORK/inner-restored.log" >&2
    exit "$trial_status"
fi
python3 - "$SIGNET_WORK" "$STAGE2" <<'PY'
from pathlib import Path
import base64, re, sys
work = Path(sys.argv[1])
multi = sys.argv[2] == '1'

def parse(source, names):
    text = Path(source).read_text(errors='replace')
    rows = re.findall(r'^SIGNET_ARTIFACT ([a-z.]+) ([A-Za-z0-9+/=]+)\r?$', text, flags=re.M)
    if len(rows) != len(names) or {name for name, _ in rows} != set(names):
        raise SystemExit(f'missing or duplicate guest artifact in {source}: {rows!r}')
    result = {}
    for name, encoded in rows:
        data = base64.b64decode(encoded, validate=True)
        if not data or len(data) > 65536:
            raise SystemExit(f'invalid guest artifact size for {name}')
        result[name] = data
    return result

provisioned = parse(work / 'console-provision.log', ['ak.pem', 'ak.name', 'ak.qname'])
(work / 'ak.pem').write_bytes(provisioned['ak.pem'])
(work / 'ak.name').write_bytes(provisioned['ak.name'])
(work / 'ak.qname').write_bytes(provisioned['ak.qname'])
phases = ('genuine', 'tampered', 'restored') if multi else ('genuine',)
names = ['quote.msg', 'quote.sig', 'eventlog', 'pcrs.bin']
for phase in phases:
    directory = work / f'phase-{phase}'
    directory.mkdir(exist_ok=True)
    for name, data in parse(work / f'console-{phase}.log', names).items():
        (directory / name).write_bytes(data)
PY
# Every log this build produces is event log v2, and the verifier is pinned to 2 so a log
# cannot choose a weaker replay for itself. The build also records the format it predicted;
# that record must exist and say 2.
predicted_format=$(tr -d '\r\n' < "$SIGNET_WORK/expected.log-format" 2>/dev/null) || predicted_format=
[ "$predicted_format" = 2 ] ||
    { echo "the build did not record event log format 2 (found '${predicted_format}')" >&2; exit 1; }
verify_phase() {
    phase=$1
    expect=$2
    dir="$SIGNET_WORK/phase-$phase"
    python3 "$REPO/host/signet-verify" reference --log-format 2 --eventlog "$dir/eventlog" \
        --pcrs "$dir/pcrs.bin" -o "$dir/replayed.pcrs" > "$dir/reference.log" 2>&1 ||
        { echo "$phase: event log does not replay to the quoted PCRs" >&2; cat "$dir/reference.log" >&2; return 1; }
    replay_ok=0
    cmp "$dir/replayed.pcrs" "$SIGNET_WORK/expected.pcrs" >/dev/null 2>&1 || replay_ok=1
    quote_args=(--require-signet-pcrs --log-format 2 --ak "$SIGNET_WORK/ak.pem"
        --nonce-file "$SIGNET_WORK/nonce-$phase.hex" --quote "$dir/quote.msg"
        --sig "$dir/quote.sig" --eventlog "$dir/eventlog")
    vrc=0
    python3 "$REPO/host/signet-verify" verify "${quote_args[@]}" \
        --expected "$SIGNET_WORK/expected.pcrs" > "$dir/verify.log" 2>&1 || vrc=$?
    if [ "$expect" = pass ]; then
        [ "$replay_ok" -eq 0 ] || { echo "$phase: reference replay disagrees (expected PASS)" >&2; cat "$dir/reference.log" >&2; return 1; }
        [ "$vrc" -eq 0 ] || { echo "$phase: verify failed (expected PASS)" >&2; cat "$dir/verify.log" >&2; return 1; }
        echo "$phase: PASS (quote verified against the host release reference)"
    else
        [ "$replay_ok" -ne 0 ] || { echo "$phase: reference replay unexpectedly matched (expected FAIL)" >&2; return 1; }
        # Exit 1 is a verdict. Any other status (usage or malformed input) is not a rejection.
        [ "$vrc" -eq 1 ] || { echo "$phase: verify exited $vrc (expected the FAIL verdict, 1)" >&2; cat "$dir/verify.log" >&2; return 1; }
        grep -Fxq 'verdict: FAIL, PCR 9 differs from the release reference' "$dir/verify.log" ||
            { echo "$phase: rejection is not the PCR 9 release mismatch" >&2; cat "$dir/verify.log" >&2; return 1; }
        # The same quote must be a genuine signed quote of the replayed (tampered) state.
        python3 "$REPO/host/signet-verify" verify "${quote_args[@]}" \
            --expected "$dir/replayed.pcrs" > "$dir/verify-replayed.log" 2>&1 ||
            { echo "$phase: the quote is not a genuine signed quote of the replayed state" >&2; cat "$dir/verify-replayed.log" >&2; return 1; }
        echo "$phase: FAIL (changed measurement rejected) — expected"
    fi
}
verify_phase genuine pass
if [[ $STAGE2 = 1 ]]; then
    verify_phase tampered fail
    verify_phase restored pass
fi
host_ssh() { timeout "$1" ssh "${SSH[@]}" root@127.0.0.1 "${@:2}"; }
reboot_host() {
    # Reboot the outer host inside the same QEMU process: the swtpm host TPM sees a
    # reset (PCRs cleared, NV + persistent host AK kept) and /data persists.
    host_ssh 30 'echo boot > /dev/shmem/signet-boot-marker; (sleep 2; /data/shutdown) </dev/null >/dev/null 2>&1 &' || true
    for _ in $(seq 1 60); do
        sleep 5
        if host_ssh 15 'test ! -e /dev/shmem/signet-boot-marker && test -x /data/vtpmd' \
            > "$SIGNET_WORK/ssh-reboot.log" 2>&1; then
            echo 'Outer host rebooted (host TPM reset, same swtpm state)'
            return 0
        fi
    done
    echo 'outer host did not come back after reboot' >&2
    cat "$SIGNET_WORK/ssh-reboot.log" >&2
    return 1
}
if [[ $HOST_CHAIN = 1 ]]; then
    # Host chain: the outer host's own quote binds the genuine guest quote, a
    # tampered host backend keeps the sealed vTPM state closed, and the restored host
    # opens it again. Each host step starts from a fresh host boot.
    BIND_NONCE=$(python3 -c 'import secrets; print(secrets.token_hex(32), end="")')
    printf '%s\n' "$BIND_NONCE" > "$SIGNET_WORK/host-bind-nonce.hex"
    BIND_NONCE_TAMPERED=$(python3 -c 'import secrets; print(secrets.token_hex(32), end="")')
    printf '%s\n' "$BIND_NONCE_TAMPERED" > "$SIGNET_WORK/host-bind-nonce-tampered.hex"
    GUEST_AK_NAME=$(python3 -c 'import sys; print(open(sys.argv[1], "rb").read().hex(), end="")' \
        "$SIGNET_WORK/ak.qname")
    HC=$SIGNET_WORK/host-chain
    rm -rf "$HC"
    mkdir -p "$HC"
    timeout 90 scp "${SCP[@]}" "$SIGNET_WORK/phase-genuine/quote.msg" root@127.0.0.1:/data/host-guest-quote.msg
    host_step() {
        local step_status=0
        host_ssh 600 "sh /data/vtpm-host-chain.sh $*" 2>&1 | tee -a "$HC/host-chain.log" ||
            step_status=${PIPESTATUS[0]}
        [ "$step_status" -eq 0 ] || { echo "host-chain step $1 failed" >&2; return 1; }
    }
    host_step genuine "$BIND_NONCE" "$GUEST_AK_NAME"
    reboot_host
    host_step tampered "$BIND_NONCE_TAMPERED" "$GUEST_AK_NAME"
    reboot_host
    host_step restored
    for file in host-quote.msg host-quote.sig host-eventlog host-pcrs.bin \
        host-ak.pem host-quote.tampered.msg host-quote.tampered.sig \
        host-eventlog.tampered host-pcrs.tampered.bin host-eventlog.restored \
        vtpmd-host-tampered.log vtpmd-host-restored.log host-measure.log; do
        host_ssh 30 "if test -f /data/$file; then cat /data/$file; fi" > "$HC/$file"
    done
fi
if [[ $TWO_GUEST = 1 ]]; then
    # Two guests at once: each with its own vtpmd, AK, nonce and reference.
    L3=$SIGNET_WORK/l3
    rm -rf "$L3"
    mkdir -p "$L3"
    for guest in a b; do
        sed -e "s|^system signet-tpm-guest\$|system signet-tpm-guest-$guest|" \
            -e "s|^load /data/current.ifs\$|load /data/l3-current-$guest.ifs|" \
            -e "s|hostdev >/data/guest-console.log\$|hostdev >/data/l3-console-$guest.log|" \
            -e "s|backend unix:/data/vtpmd-guest-a/backend.sock\$|backend unix:/data/vtpmd-l3-$guest/backend.sock|" \
            "$SIGNET_WORK/guest.conf" > "$L3/l3-guest-$guest.conf"
        grep -q "l3-current-$guest.ifs" "$L3/l3-guest-$guest.conf"
        grep -q "l3-console-$guest.log" "$L3/l3-guest-$guest.conf"
        grep -q "vtpmd-l3-$guest/backend.sock" "$L3/l3-guest-$guest.conf"
    done
    timeout 120 scp "${SCP[@]}" "$L3/l3-guest-a.conf" "$L3/l3-guest-b.conf" "$REPO/host/vtpm-two-guest.sh" \
        "$SIGNET_WORK/inner-l3a-provision.ifs" "$SIGNET_WORK/inner-l3a-genuine.ifs" \
        "$SIGNET_WORK/inner-l3b-provision.ifs" \
        "$SIGNET_WORK/inner-l3b-genuine.ifs" root@127.0.0.1:/data/
    l3_status=0
    timeout 1200 ssh "${SSH[@]}" root@127.0.0.1 "sh /data/vtpm-two-guest.sh" 2>&1 |
        tee "$L3/two-guest.log" || l3_status=${PIPESTATUS[0]}
    for guest in a b; do
        for phase in provision genuine; do
            timeout 30 ssh "${SSH[@]}" root@127.0.0.1 \
                "if test -f /data/l3-console-$guest-$phase.log; then cat /data/l3-console-$guest-$phase.log; fi" \
                > "$L3/console-$guest-$phase.log"
        done
    done
    [ "$l3_status" -eq 0 ] || { echo "two-guest trial failed ($l3_status)" >&2; exit "$l3_status"; }
    python3 - "$SIGNET_WORK" <<'PY'
from pathlib import Path
import base64, re, sys
work = Path(sys.argv[1])
l3 = work / 'l3'

def parse(source, names):
    text = Path(source).read_text(errors='replace')
    rows = re.findall(r'^SIGNET_ARTIFACT ([a-z.]+) ([A-Za-z0-9+/=]+)\r?$', text, flags=re.M)
    if len(rows) != len(names) or {name for name, _ in rows} != set(names):
        raise SystemExit(f'missing or duplicate guest artifact in {source}: {rows!r}')
    return {name: base64.b64decode(encoded, validate=True) for name, encoded in rows}

for guest in ('a', 'b'):
    directory = l3 / f'guest-{guest}'
    directory.mkdir(exist_ok=True)
    for name, data in parse(l3 / f'console-{guest}-provision.log', ['ak.pem', 'ak.name', 'ak.qname']).items():
        (directory / name).write_bytes(data)
    for name, data in parse(l3 / f'console-{guest}-genuine.log',
                            ['quote.msg', 'quote.sig', 'eventlog', 'pcrs.bin']).items():
        (directory / name).write_bytes(data)
PY
    cp "$SIGNET_WORK/expected.pcrs" "$L3/guest-a/expected.pcrs"
    cp "$SIGNET_WORK/expected-l3b.pcrs" "$L3/guest-b/expected.pcrs"
    cp "$SIGNET_WORK/nonce-l3a.hex" "$L3/guest-a/nonce.hex"
    cp "$SIGNET_WORK/nonce-l3b.hex" "$L3/guest-b/nonce.hex"
    for guest in a b; do
        dir=$L3/guest-$guest
        l3_verify=0
        python3 "$REPO/host/signet-verify" verify --require-signet-pcrs \
            --log-format 2 --ak "$dir/ak.pem" \
            --nonce-file "$dir/nonce.hex" --quote "$dir/quote.msg" --sig "$dir/quote.sig" \
            --eventlog "$dir/eventlog" --expected "$dir/expected.pcrs" > "$dir/verify.log" 2>&1 || l3_verify=$?
        [ "$l3_verify" -eq 0 ] || { echo "two-guest guest-$guest: verify failed" >&2; cat "$dir/verify.log" >&2; exit 1; }
        echo "two-guest guest-$guest: PASS (quote verified under its own AK and reference)"
    done
    if cmp -s "$L3/guest-a/ak.pem" "$L3/guest-b/ak.pem"; then
        echo 'two-guest: the two guests share an attestation key' >&2
        exit 1
    fi
    echo 'two-guest: both guests attested independently (distinct AKs, nonces, references)'
fi
echo 'Hypervisor guest quotes verified against the host release reference'

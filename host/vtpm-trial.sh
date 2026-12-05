#!/bin/sh
# Runs inside the allocated Hypervisor host; every child is reaped here.
set -eu
umask 077
stage=$1
export LD_LIBRARY_PATH=/data:/proc/boot:/system/lib:/system/lib/dll
qvm_pid=
daemon_pid=
driver_pid=
reject_pid=
stop_child() {
    term_sent=no
    if kill -0 "$1" 2>/dev/null; then
        if kill "$1"; then term_sent=yes; fi
    fi
    child_result=0
    wait "$1" || child_result=$?
    [ "$child_result" -eq 0 ] || { [ "$term_sent" = yes ] && [ "$child_result" -eq "${2:-143}" ]; }
}
stop_daemon() {
    daemon_result=0
    stop_child "$daemon_pid" 0 || daemon_result=$?
    daemon_pid=
    [ "$daemon_result" -eq 0 ] &&
        [ ! -e /data/vtpmd-guest-a/backend.sock ] && [ ! -L /data/vtpmd-guest-a/backend.sock ] &&
        [ ! -e /data/vtpmd.pid ] && [ ! -L /data/vtpmd.pid ]
}
cleanup() {
    result=$?
    trap - 0
    cleanup_failed=0
    if [ -n "$qvm_pid" ]; then stop_child "$qvm_pid" 3 || cleanup_failed=1; fi
    if [ -n "$reject_pid" ]; then stop_child "$reject_pid" || cleanup_failed=1; fi
    if [ -n "$daemon_pid" ]; then stop_daemon || cleanup_failed=1; fi
    if [ -n "$driver_pid" ]; then stop_child "$driver_pid" || cleanup_failed=1; fi
    [ "$result" -ne 0 ] || result=$cleanup_failed
    exit "$result"
}
trap cleanup 0
trap 'exit 1' 1 2 15
start_daemon() {
    log=$1
    shift
    /data/vtpmd --host-tpm device:/dev/tpm0 --state-dir /data/vtpmd-guest-a \
        --guest-id guest-a --socket /data/vtpmd-guest-a/backend.sock \
        --nv-index 0x01810001 --pid-file /data/vtpmd.pid ${1+"$@"} >"$log" 2>&1 &
    daemon_pid=$!
    tries=0
    until grep -q 'listening on' "$log"; do
        kill -0 "$daemon_pid" || { cat "$log" >&2; return 1; }
        tries=$((tries + 1))
        [ "$tries" -lt 120 ] || { cat "$log" >&2; return 1; }
        sleep 1
    done
}
reject_state() {
    id=$1
    directory=$2
    log=$3
    expected=$4
    /data/vtpmd --host-tpm "${5:-device:/dev/tpm0}" --state-dir "$directory" \
        --guest-id "$id" --socket "$directory/backend.sock" --nv-index 0x01810001 \
        --pid-file /data/rejected.pid >"$log" 2>&1 &
    reject_pid=$!
    tries=0
    while kill -0 "$reject_pid" 2>/dev/null; do
        if grep -q 'listening on' "$log"; then return 1; fi
        tries=$((tries + 1))
        [ "$tries" -lt 120 ] || return 1
        sleep 1
    done
    reject_result=0
    wait "$reject_pid" || reject_result=$?
    reject_pid=
    [ "$reject_result" -eq 1 ] && [ ! -e "$directory/backend.sock" ] &&
        ! grep -q 'listening on' "$log" &&
        grep -Fxq "vtpmd: $expected" "$log"
}
if [ "$stage" = 1 ]; then
    /data/devc-tpm -v -a 0x0c000000 -i tis > /data/host-driver.log 2>&1 &
    driver_pid=$!
    tries=0
    until [ -c /dev/tpm0 ]; do
        kill -0 "$driver_pid" || { cat /data/host-driver.log >&2; exit 1; }
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || exit 1
        sleep 1
    done
    /data/tpmprobe > /data/host-probe.log 2>&1
    mkdir -m 700 /data/vtpmd-guest-a
    start_daemon /data/vtpmd-a.log --provision yes
fi
: > /data/guest-console.log
qvm @/data/guest.conf > /data/inner.log 2>&1 &
qvm_pid=$!
tries=0
until grep -q 'SIGNET VTPM QUOTE READY' /data/guest-console.log; do
    if grep -q 'SIGNET VTPM FAILED' /data/guest-console.log; then
        cat /data/guest-console.log >&2
        exit 1
    fi
    kill -0 "$qvm_pid" || { cat /data/inner.log >&2; exit 1; }
    tries=$((tries + 1))
    [ "$tries" -lt 180 ] || { cat /data/inner.log >&2; exit 1; }
    sleep 1
done
stop_child "$qvm_pid" 3 || { qvm_pid=; exit 1; }
qvm_pid=
if [ "$stage" = 1 ]; then
    /data/vtpm-state-probe unix:/data/vtpmd-guest-a/backend.sock read > /data/ak-before.bin
    stop_daemon || exit 1
    test -s /data/vtpmd-guest-a/permanent.bin
    cp /data/vtpmd-guest-a/permanent.bin /data/older-state.bin
    mkdir -m 700 /data/vtpmd-guest-b
    cp /data/vtpmd-guest-a/host-key.bin /data/vtpmd-guest-b/host-key.bin
    cp /data/vtpmd-guest-a/permanent.bin /data/vtpmd-guest-b/permanent.bin
    reject_state guest-b /data/vtpmd-guest-b /data/state-swap.log 'state authentication failed'
    echo 'Shared-key cross-guest state swap rejected'
    start_daemon /data/vtpmd-a-reload.log
    /data/vtpm-state-probe unix:/data/vtpmd-guest-a/backend.sock read > /data/ak-after.bin
    cmp /data/ak-before.bin /data/ak-after.bin
    echo 'Persistent attestation handle survived reload'
    /data/vtpm-state-probe unix:/data/vtpmd-guest-a/backend.sock evict
    stop_daemon || exit 1
    cp /data/vtpmd-guest-a/permanent.bin /data/newer-state.bin
    if cmp /data/older-state.bin /data/newer-state.bin; then
        echo 'rollback test did not create newer state' >&2
        exit 1
    fi
    cp /data/older-state.bin /data/vtpmd-guest-a/permanent.bin
    reject_state guest-a /data/vtpmd-guest-a /data/state-rollback.log 'state epoch mismatch'
    echo 'Same-guest older state rejected'
    cp /data/newer-state.bin /data/vtpmd-guest-a/permanent.bin
    rm /data/vtpmd-guest-a/permanent.bin
    reject_state guest-a /data/vtpmd-guest-a /data/state-missing.log 'state missing'
    echo 'Missing guest state rejected'
    cp /data/newer-state.bin /data/vtpmd-guest-a/permanent.bin
    test ! -e /data/vtpmd-guest-a/unavailable-host-tpm
    if reject_state guest-a /data/vtpmd-guest-a /data/state-host-failure.log 'state missing' \
        device:/data/vtpmd-guest-a/unavailable-host-tpm; then
        echo 'unrelated host TPM failure accepted as state evidence' >&2
        exit 1
    fi
    grep -Fxq 'vtpmd: host TPM connection failed' /data/state-host-failure.log
    echo 'Unrelated host TPM failure rejected as state evidence'
    start_daemon /data/vtpmd-a-recovered.log
    stop_daemon || exit 1
    echo 'Newest guest state recovered and stopped'
fi
echo 'Guest trial finished; all guest TPM clients stopped'

#!/bin/sh
# Two concurrent Hypervisor guests, each with its own vtpmd instance (own state
# directory, socket, guest id and host NV epoch index). Both guests provision their
# own persistent EK + AK, then both attest at the same time with their own nonce.
# Runs inside the Hypervisor host after vtpm-trial.sh; every child is reaped here.
set -eu
umask 077
export LD_LIBRARY_PATH=/data:/proc/boot:/system/lib:/system/lib/dll
driver_pid=
pid_a=
pid_b=
qvm_a=
qvm_b=
stop_child() { # $1 = pid, $2 = accepted status after TERM (default 143)
    term_sent=no
    if kill -0 "$1" 2>/dev/null; then
        if kill "$1"; then term_sent=yes; fi
    fi
    child_result=0
    wait "$1" || child_result=$?
    [ "$child_result" -eq 0 ] || { [ "$term_sent" = yes ] && [ "$child_result" -eq "${2:-143}" ]; }
}
cleanup() {
    result=$?
    trap - 0
    failed=0
    for pid in "$qvm_a" "$qvm_b"; do
        if [ -n "$pid" ]; then stop_child "$pid" 3 || failed=1; fi
    done
    for pid in "$pid_a" "$pid_b"; do
        if [ -n "$pid" ]; then stop_child "$pid" 0 || failed=1; fi
    done
    if [ -n "$driver_pid" ]; then stop_child "$driver_pid" || failed=1; fi
    [ "$result" -ne 0 ] || result=$failed
    exit "$result"
}
trap cleanup 0
trap 'exit 1' 1 2 15

start_vtpmd() { # $1 = guest letter, $2 = NV index, $3 = log tag, rest = extra args
    guest=$1
    nv=$2
    log=/data/vtpmd-l3-$guest-$3.log
    shift 3
    dir=/data/vtpmd-l3-$guest
    /data/vtpmd --host-tpm device:/dev/tpm0 --state-dir "$dir" --guest-id "guest-$guest" \
        --socket "$dir/backend.sock" --nv-index "$nv" --pid-file "/data/vtpmd-l3-$guest.pid" \
        ${1+"$@"} >"$log" 2>&1 &
    pid=$!
    eval "pid_$guest=$pid"
    tries=0
    until grep -q 'listening on' "$log"; do
        kill -0 "$pid" || { cat "$log" >&2; return 1; }
        tries=$((tries + 1))
        [ "$tries" -lt 120 ] || { cat "$log" >&2; return 1; }
        sleep 1
    done
}
stop_vtpmds() {
    stop_child "$pid_a" 0 || return 1
    pid_a=
    stop_child "$pid_b" 0 || return 1
    pid_b=
}
ready() { # $1 = console log
    grep -q -e 'SIGNET VTPM QUOTE READY' -e 'SIGNET VTPM PROVISION READY' "$1"
}
boot_pair() { # $1 = phase, $2 = guest-a image, $3 = guest-b image
    phase=$1
    cp "$2" /data/l3-current-a.ifs
    cp "$3" /data/l3-current-b.ifs
    : > /data/l3-console-a.log
    : > /data/l3-console-b.log
    qvm @/data/l3-guest-a.conf > /data/l3-qvm-a-$phase.log 2>&1 &
    qvm_a=$!
    qvm @/data/l3-guest-b.conf > /data/l3-qvm-b-$phase.log 2>&1 &
    qvm_b=$!
    tries=0
    concurrent=no
    until ready /data/l3-console-a.log && ready /data/l3-console-b.log; do
        for guest in a b; do
            if grep -q 'SIGNET VTPM FAILED' /data/l3-console-$guest.log; then
                cat /data/l3-console-$guest.log >&2
                return 1
            fi
        done
        kill -0 "$qvm_a" || { cat /data/l3-qvm-a-$phase.log /data/l3-console-a.log >&2; return 1; }
        kill -0 "$qvm_b" || { cat /data/l3-qvm-b-$phase.log /data/l3-console-b.log >&2; return 1; }
        # Overlap is proven only at an instant when both guests have announced their start
        # and neither has reported ready: both started before either finished.
        if grep -q 'SIGNET VTPM GUEST STARTED' /data/l3-console-a.log &&
            grep -q 'SIGNET VTPM GUEST STARTED' /data/l3-console-b.log &&
            ! ready /data/l3-console-a.log && ! ready /data/l3-console-b.log; then
            concurrent=yes
        fi
        tries=$((tries + 1))
        [ "$tries" -lt 300 ] || { echo "=== two-guest $phase timeout ===" >&2; cat /data/l3-console-a.log /data/l3-console-b.log >&2; return 1; }
        sleep 1
    done
    [ "$concurrent" = yes ] || { echo "two-guest $phase: the two guests did not run at the same time" >&2; return 1; }
    echo "two-guest $phase: both guests running at once (both started before either finished: $concurrent)"
    stop_child "$qvm_a" 3 || { qvm_a=; return 1; }
    qvm_a=
    stop_child "$qvm_b" 3 || { qvm_b=; return 1; }
    qvm_b=
    cp /data/l3-console-a.log /data/l3-console-a-$phase.log
    cp /data/l3-console-b.log /data/l3-console-b-$phase.log
}

/data/devc-tpm -v -a 0x0c000000 -i tis > /data/l3-host-driver.log 2>&1 &
driver_pid=$!
tries=0
until [ -c /dev/tpm0 ]; do
    kill -0 "$driver_pid" || { cat /data/l3-host-driver.log >&2; exit 1; }
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || exit 1
    sleep 1
done
/data/tpmprobe > /data/l3-host-probe.log 2>&1
for guest in a b; do
    rm -rf "/data/vtpmd-l3-$guest"
    rm -f "/data/vtpmd-l3-$guest.pid"
    mkdir -m 700 "/data/vtpmd-l3-$guest"
done
start_vtpmd a 0x01810002 provision --provision yes
start_vtpmd b 0x01810003 provision --provision yes
echo 'two-guest: two vtpmd instances provisioned and listening (guest-a, guest-b)'
boot_pair provision /data/inner-l3a-provision.ifs /data/inner-l3b-provision.ifs
echo 'two-guest: both guests provisioned their own persistent EK + AK'
# Power-on TPM for the attest boots (the vdev cannot signal a guest reset).
stop_vtpmds
start_vtpmd a 0x01810002 attest
start_vtpmd b 0x01810003 attest
boot_pair genuine /data/inner-l3a-genuine.ifs /data/inner-l3b-genuine.ifs
echo 'two-guest: both guests quoted under their own AK with their own nonce'
stop_vtpmds
echo 'two-guest trial finished; all guest TPM clients stopped'

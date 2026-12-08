#!/bin/sh
# Host-chain evidence, run inside the Hypervisor host. vtpm-trial.sh has already
# measured the outer host (host/vtpm-host-measure.list) into host PCRs 8/9/10,
# created the persistent host AK and sealed the vtpmd state key under those PCRs.
# demo-vtpm.sh reboots the host between the steps below, so every step starts
# from host PCRs that hold exactly one measurement of the manifest.
#
#   genuine  <bind-nonce> <guest-ak-name>  host quote binding the guest quote, then
#                                          tamper /data/vdev-tpm-tis.so
#   tampered <bind-nonce> <guest-ak-name>  (after a reboot) re-measure, show the sealed
#                                          state refuses to open, host quote, restore
#
# The two steps take different nonces: each host quote is fresh for its own step.
#   restored                               (after a reboot) re-measure, show the sealed
#                                          state opens again
set -eu
umask 077
step=$1
export LD_LIBRARY_PATH=/data:/proc/boot:/system/lib:/system/lib/dll
export TPM2TOOLS_TCTI=device:/dev/tpm0
HOST_AK=0x81010011
driver_pid=
daemon_pid=
cleanup() {
    result=$?
    trap - 0
    if [ -n "$daemon_pid" ]; then kill "$daemon_pid" 2>/dev/null || true; wait "$daemon_pid" || true; fi
    if [ -n "$driver_pid" ]; then kill "$driver_pid" 2>/dev/null || true; wait "$driver_pid" || true; fi
    exit "$result"
}
trap cleanup 0
trap 'exit 1' 1 2 15

start_driver() {
    /data/devc-tpm -v -a 0x0c000000 -i tis > /data/host-driver-$step.log 2>&1 &
    driver_pid=$!
    tries=0
    until [ -c /dev/tpm0 ]; do
        kill -0 "$driver_pid" || { cat /data/host-driver-$step.log >&2; exit 1; }
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || exit 1
        sleep 1
    done
    /data/tpmprobe > /data/host-probe-$step.log 2>&1
}
measure() { # $1 = event log path
    rm -f "$1"
    /data/signet-measure -T device:/dev/tpm0 -l "$1" /data/vtpm-host-measure.list \
        > /data/host-measure-$step.log 2>&1 || { cat /data/host-measure-$step.log >&2; exit 1; }
}
bind() { # $1 = bind nonce, $2 = guest AK name
    bind_digest=$(/data/vtpmd --bind-quote "$1" guest-a "$2" /data/host-guest-quote.msg)
    echo "SIGNET_GUEST_AK_NAME $2"
    echo "SIGNET_HOST_BIND_$step $bind_digest"
}
host_quote() { # $1 = output suffix ("" or ".tampered")
    /data/tpm2_pcrread -o "/data/host-pcrs$1.bin" sha256:8,9,10 > /dev/null
    /data/tpm2_quote -c "$HOST_AK" -l sha256:8,9,10 -q "$bind_digest" -g sha256 \
        -m "/data/host-quote$1.msg" -s "/data/host-quote$1.sig" > /dev/null
}
open_sealed_state() { # $1 = log; returns 0 only if vtpmd reached "listening on"
    rm -f /data/vtpmd.pid
    /data/vtpmd --host-tpm device:/dev/tpm0 --state-dir /data/vtpmd-guest-a \
        --guest-id guest-a --socket /data/vtpmd-guest-a/backend.sock \
        --nv-index 0x01810001 --pid-file /data/vtpmd.pid \
        --host-pcr-policy 8,9,10 > "$1" 2>&1 &
    daemon_pid=$!
    tries=0
    until grep -q 'listening on' "$1"; do
        if ! kill -0 "$daemon_pid" 2>/dev/null; then
            daemon_result=0
            wait "$daemon_pid" || daemon_result=$?
            daemon_pid=
            cat "$1"
            return 1
        fi
        tries=$((tries + 1))
        [ "$tries" -lt 120 ] || { cat "$1"; return 1; }
        sleep 1
    done
    kill "$daemon_pid"
    daemon_result=0
    wait "$daemon_pid" || daemon_result=$?
    daemon_pid=
    [ "$daemon_result" -eq 0 ]
}

case "$step" in
genuine)
    start_driver
    bind "$2" "$3"
    host_quote ""
    echo 'SIGNET HOST QUOTE READY (genuine host)'
    # Tamper one measured host backend binary for the next boot.
    cp /data/vdev-tpm-tis.so /data/vdev-tpm-tis.so.genuine
    echo signet-host-tamper >> /data/vdev-tpm-tis.so
    echo 'Host backend /data/vdev-tpm-tis.so tampered for the next host boot'
    ;;
tampered)
    start_driver
    measure /data/host-eventlog.tampered
    if open_sealed_state /data/vtpmd-host-tampered.log; then
        echo 'host-tamper: sealed vTPM state opened on a tampered host' >&2
        exit 1
    fi
    grep -Fxq 'vtpmd: host key unseal failed rc=0x99d' /data/vtpmd-host-tampered.log
    echo 'Host-tamper negative: sealed vTPM state refused to open on the tampered host'
    bind "$2" "$3"
    host_quote .tampered
    echo 'SIGNET HOST QUOTE READY (tampered host)'
    cp /data/vdev-tpm-tis.so.genuine /data/vdev-tpm-tis.so
    rm /data/vdev-tpm-tis.so.genuine
    echo 'Host backend /data/vdev-tpm-tis.so restored for the next host boot'
    ;;
restored)
    start_driver
    measure /data/host-eventlog.restored
    cmp /data/host-eventlog /data/host-eventlog.restored
    open_sealed_state /data/vtpmd-host-restored.log
    echo 'Restored host: sealed vTPM state opened again under the same host measurement'
    ;;
*)
    exit 2
    ;;
esac

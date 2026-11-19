#!/bin/bash
# Stops the Signet guest by its own pidfile. Never pkill: other QEMU guests share this host.
VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
# QEMU drops whatever the guest has not flushed when it is killed, so ask the guest to
# sync first. If the guest is wedged or not up, the kill still goes ahead.
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o ConnectTimeout=5 -p "$PORT" root@127.0.0.1 sync >/dev/null 2>&1 || true
if [ -f "$VM/output/qemu.pid" ]; then
    pid=$(cat "$VM/output/qemu.pid")
    kill "$pid" 2>/dev/null && echo "stopped qemu $pid"
    rm -f "$VM/output/qemu.pid"
fi
# swtpm --terminate exits with QEMU; wait for it so the next boot can reuse the socket.
for _ in $(seq 1 20); do
    [ -f "$VM/tpm/swtpm.pid" ] && kill -0 "$(cat "$VM/tpm/swtpm.pid")" 2>/dev/null || break
    sleep 0.5
done

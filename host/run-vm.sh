#!/bin/bash
# Boots the Signet guest under QEMU/KVM with a software TPM 2.0 (swtpm) attached.
# SIGNET_TPM_IF=tis (default) or crb picks the TPM interface QEMU exposes.
# ssh: 127.0.0.1:$SIGNET_PORT (default 2226). The TPM state survives reboots in $VM/tpm.
set -euo pipefail

VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
TPM_IF=${SIGNET_TPM_IF:-tis}
SWTPM=${SIGNET_SWTPM:-$HOME/signet-tools/prefix/bin/swtpm}

case $TPM_IF in
tis) TPM_DEV=tpm-tis ;;
crb) TPM_DEV=tpm-crb ;;
*) echo "SIGNET_TPM_IF must be tis or crb" >&2; exit 2 ;;
esac

cd "$VM"
if [ -f output/qemu.pid ] && kill -0 "$(cat output/qemu.pid)" 2>/dev/null; then
    echo "guest already running (pid $(cat output/qemu.pid))" >&2
    exit 1
fi

mkdir -p tpm
# --terminate: swtpm exits when QEMU closes the control channel, so each boot starts fresh
# processes on the same persistent state.
"$SWTPM" socket --tpm2 --tpmstate dir="$VM/tpm" \
    --ctrl type=unixio,path="$VM/tpm/swtpm.sock" \
    --pid file="$VM/tpm/swtpm.pid" --log file="$VM/tpm/swtpm.log",level=1 \
    --terminate --daemon

: > output/serial.log
qemu-system-x86_64 -daemonize -pidfile output/qemu.pid -display none -serial file:output/serial.log \
    -smp 2 -enable-kvm -cpu host -m 1G \
    -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 -device virtio-net-pci,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -chardev socket,id=chrtpm,path="$VM/tpm/swtpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm -device "$TPM_DEV",tpmdev=tpm0 \
    -kernel output/ifs.bin $(cat output/build/qemu_options)

for _ in $(seq 1 60); do
    grep -q "Process count" output/serial.log && break
    sleep 2
done
tail -20 output/serial.log

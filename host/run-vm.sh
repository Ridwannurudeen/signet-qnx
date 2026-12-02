#!/bin/bash
# Boots the Signet guest under QEMU with a software TPM 2.0 (swtpm) attached.
# SIGNET_TPM_IF=tis (default) or crb picks the TPM interface QEMU exposes.
# ssh: 127.0.0.1:$SIGNET_PORT (default 2226). The TPM state survives reboots in $VM/tpm.
set -euo pipefail

VM=${SIGNET_VM:-$HOME/vm-signet}
PORT=${SIGNET_PORT:-2226}
ARCH=${SIGNET_ARCH:-x86_64}
BOOT_MODE=${SIGNET_BOOT_MODE:-bios}
TPM_IF=${SIGNET_TPM_IF:-tis}
SWTPM=${SIGNET_SWTPM:-$HOME/signet-tools/prefix/bin/swtpm}
printf 'signet-run: VM=%s port=%s\n' "$VM" "$PORT"

case $TPM_IF in
tis) TPM_DEV=tpm-tis ;;
crb) TPM_DEV=tpm-crb ;;
*) echo "SIGNET_TPM_IF must be tis or crb" >&2; exit 2 ;;
esac

cd "$VM"
VM=$(pwd -P)
if [ -f output/qemu.pid ]; then
    echo "guest pidfile exists; stop it before booting" >&2
    exit 1
fi

case $ARCH in
x86_64)
    QEMU=(qemu-system-x86_64)
    if [ -w /dev/kvm ]; then
        machine=(-enable-kvm -cpu host)
    else
        machine=(-accel tcg -cpu max)
    fi
    disk=(-drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device ide-hd,drive=drv0,bootindex=1)
    netdev=virtio-net-pci
    rngdev=virtio-rng-pci
    case $BOOT_MODE in
    bios) firmware=(-kernel output/ifs.bin) ;;
    uefi)
        cp /usr/share/OVMF/OVMF_VARS_4M.fd output/firmware-vars.fd
        firmware=(-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
                  -drive if=pflash,format=raw,file=output/firmware-vars.fd)
        ;;
    *) echo "SIGNET_BOOT_MODE must be bios or uefi" >&2; exit 2 ;;
    esac
    ;;
aarch64le)
    BOOT_MODE=${SIGNET_BOOT_MODE:-raw}
    if { [ "$BOOT_MODE" != uefi ] && [ "$BOOT_MODE" != raw ]; } || [ "$TPM_IF" != tis ]; then
        echo "aarch64le requires raw or uefi, and tis" >&2; exit 2
    fi
    ROOT=${SIGNET_ARM_TOOLS:-$HOME/aarch64-tools/root}
    QEMU=(env "LD_LIBRARY_PATH=$ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
          "$ROOT/usr/bin/qemu-system-aarch64" -L "$ROOT/usr/share/qemu")
    machine=(-machine virt-4.2 -accel tcg -cpu cortex-a57)
    disk=(-drive file=output/disk-qemu.vmdk,if=none,id=drv0 -device virtio-blk-device,drive=drv0,bootindex=1)
    netdev=virtio-net-device
    rngdev=virtio-rng-device
    TPM_DEV=tpm-tis-device
    if [ "$BOOT_MODE" = raw ]; then
        firmware=(-kernel output/ifs.bin)
    else
        machine[1]=virt-4.2,acpi=off
        cp "$ROOT/usr/share/AAVMF/AAVMF_VARS.fd" output/firmware-vars.fd
        # This firmware includes TPM image measurement; the fresh vars enroll no keys.
        firmware=(-drive "if=pflash,format=raw,readonly=on,file=$ROOT/usr/share/AAVMF/AAVMF_CODE.secboot.fd"
                  -drive if=pflash,format=raw,file=output/firmware-vars.fd)
    fi
    ;;
*) echo "SIGNET_ARCH must be x86_64 or aarch64le" >&2; exit 2 ;;
esac

mkdir -p tpm
# --terminate: swtpm exits when QEMU closes the control channel, so each boot starts fresh
# processes on the same persistent state.
"$SWTPM" socket --tpm2 --tpmstate dir="$VM/tpm" \
    --ctrl type=unixio,path="$VM/tpm/swtpm.sock" \
    --pid file="$VM/tpm/swtpm.pid" --log file="$VM/tpm/swtpm.log",level=1 \
    --terminate --daemon
trap 'if [ -f tpm/swtpm.pid ]; then kill "$(cat tpm/swtpm.pid)"; fi' ERR

: > output/serial.log
"${QEMU[@]}" -daemonize -pidfile output/qemu.pid -display none -serial file:output/serial.log \
    -smp 2 -m 1G "${machine[@]}" "${firmware[@]}" "${disk[@]}" \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 -device "$netdev",netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device "$rngdev",rng=rng0 \
    -chardev socket,id=chrtpm,path="$VM/tpm/swtpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm -device "$TPM_DEV",tpmdev=tpm0 \
    $(cat output/build/qemu_options)
trap - ERR

for _ in $(seq 1 90); do
    if grep -q "Process count" output/serial.log; then
        tail -20 output/serial.log
        exit 0
    fi
    sleep 2
done
tail -40 output/serial.log
echo "Signet startup did not complete" >&2
exit 1

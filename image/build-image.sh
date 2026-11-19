#!/bin/bash
# Builds the Signet QNX 8.0 x86_64 guest with mkqnximage in $SIGNET_VM (default ~/vm-signet).
# The image carries the SDP's own TCG stack (TSS libraries, tabrm, tpm2-tools) plus the
# Signet binaries from build/. Run `make` first. Nothing here is copied into the repo.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
VM=${SIGNET_VM:-$HOME/vm-signet}
source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null

mkdir -p "$VM/local/snippets"
SNIP=$VM/local/snippets

# The SDP's TCG package. mkqnximage's own --tcg option also wants an in-process TPM
# simulator and a TPM driver framework that this SDP does not ship, so list the files here.
{
    echo "# Signet: QNX TCG stack from the SDP"
    for f in usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 usr/lib/libtss2-rc.so.1 \
             usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1; do
        echo "lib/${f##*/}=$f"
    done
    echo "lib/libtss2_helper.so.1=lib/libtss2_helper.so.1"
    echo "lib/libtcti_tabrm.so.1=lib/libtcti_tabrm.so.1"
    # tctildr resolves the name "tabrm" to libtss2-tcti-tabrm.so.0; the SDP ships the same
    # library as libtcti_tabrm.so.1, so install it under both names.
    echo "lib/libtss2-tcti-tabrm.so.0=lib/libtcti_tabrm.so.1"
    echo "lib/dll/tabrm_rm_mod_intel.so=lib/dll/tabrm_rm_mod_intel.so"
    echo "[perms=0755] bin/tabrm=sbin/tabrm"
    for f in "$QNX_TARGET"/x86_64/usr/bin/tpm2_*; do
        case $f in *.sym) continue ;; esac
        echo "[perms=0755] bin/${f##*/}=usr/bin/${f##*/}"
    done
    echo "# Signet"
    for f in devc-tpm tpmprobe signet-measure signet-controller; do
        echo "[perms=0755] bin/$f=$REPO/build/$f"
    done
    for f in signet-gate signet-provision signet-quote; do
        echo "[perms=0755] bin/$f=$REPO/image/bin/$f"
    done
    echo "lib/libtss2-tcti-device.so.0=$REPO/build/libtss2-tcti-device.so.0"
    echo "etc/tabrm.cfg=$REPO/image/etc/tabrm.cfg"
    echo "etc/signet/measure.list=$REPO/image/etc/signet/measure.list"
} > "$SNIP/system_files.custom"

cp "$REPO/image/snippets/post_start.custom" "$REPO/image/snippets/profile.custom" "$SNIP/"

cd "$VM"
# --clean: mkqnximage otherwise rebuilds only when its options change, not when files do.
mkqnximage --clean --type=qemu --arch=x86_64 --hostname=signet --ssh-ident="$HOME/.ssh/id_ed25519.pub" \
    --cpu=2 --ram=1G --sys-size=80 --data-size=100

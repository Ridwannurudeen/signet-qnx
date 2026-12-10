#!/bin/bash
# Builds the Signet QNX 8.0 guest with mkqnximage in $SIGNET_VM (default ~/vm-signet).
# The image carries the SDP's own TCG stack (TSS libraries, tabrm, tpm2-tools) plus the
# Signet binaries from build/. Run `make` first. Nothing here is copied into the repo.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-946684800}

REPO=$(cd "$(dirname "$0")/.." && pwd -P)
VM=${SIGNET_VM:-$HOME/vm-signet}
ARCH=${SIGNET_ARCH:-x86_64}
BOOT_MODE=${SIGNET_BOOT_MODE:-bios}
case $ARCH in
x86_64) ;;
aarch64le)
    BOOT_MODE=${SIGNET_BOOT_MODE:-raw}
    : "${SIGNET_TPM_BASE:?set SIGNET_TPM_BASE to the platform TPM MMIO address}"
    [[ $SIGNET_TPM_BASE =~ ^0x[0-9a-fA-F]+$ ]] || { echo "invalid SIGNET_TPM_BASE" >&2; exit 2; }
    ;;
*) echo "SIGNET_ARCH must be x86_64 or aarch64le" >&2; exit 2 ;;
esac
case $ARCH:$BOOT_MODE in x86_64:bios|x86_64:uefi|aarch64le:raw|aarch64le:uefi) ;;
*) echo "unsupported architecture and boot mode" >&2
    exit 2
esac
SECPOL=${SIGNET_SECPOL:-$([ "$ARCH" = x86_64 ] && echo secure || echo no)}
case $ARCH:$SECPOL in x86_64:secure|x86_64:open|x86_64:no|aarch64le:no) ;;
*) echo "unsupported security policy mode for architecture" >&2; exit 2 ;;
esac
POLICY=()
if [ "$SECPOL" != no ]; then
    POLICY=(--policy="$REPO/image/secpol/signet.policy")
fi
source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null

if [ -f "$VM/output/qemu.pid" ]; then
    echo "stop the guest before rebuilding its image" >&2
    exit 1
fi

mkdir -p "$VM/local/snippets"
SNIP=$VM/local/snippets
: > "$SNIP/boot_files.custom"
echo "[perms=0755] signet-tpm=$REPO/build/$ARCH/signet-tpm" > "$SNIP/ifs_files.custom"
cp "$REPO/image/etc/signet/measure.list" "$VM/local/signet-measure.list"
if [ "$SECPOL" = secure ]; then
    echo '10 /proc/boot/secpol.bin' >> "$VM/local/signet-measure.list"
fi

# Every installed TPM program, library and configuration must be measured.
require_measured() {
    # Check the effective manifest that the image actually installs. An explicit
    # exclusion wins at runtime regardless of where it appears in the file.
    # scanf uses C whitespace, including CR in CRLF files; awk's default field
    # splitting does not. Keep the runtime's first-column comment/exclusion rule.
    awk -v pcr="$1" -v path="$2" '
        /^!/ { sub(/^!/, ""); gsub(/[[:space:]]/, " "); if ($1 == path) excluded=1; next }
        /^#/ { next }
        { gsub(/[[:space:]]/, " ") }
        $2 == path {
            records++
            if (NF == 2 && $1 ~ /^[0-9]+$/ && $1 >= 8 && $1 <= 15 && $1 != 11 && $1 == pcr) matching++
        }
        END { exit !(records == 1 && matching == 1 && !excluded) }
    ' "$VM/local/signet-measure.list" || {
        echo "$2 is not in image/etc/signet/measure.list as one non-excluded PCR $1 entry" >&2
        exit 1
    }
}

# The SDP's TCG package. mkqnximage's own --tcg option also wants an in-process TPM
# simulator and a TPM driver framework that this SDP does not ship, so list the files here.
{
    echo "# Signet: QNX TCG stack from the SDP"
    for f in usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 usr/lib/libtss2-rc.so.1 \
             usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1; do
        require_measured 9 "/system/lib/${f##*/}"
        echo "lib/${f##*/}=$f"
    done
    require_measured 9 "/system/lib/libtss2_helper.so.1"
    echo "lib/libtss2_helper.so.1=lib/libtss2_helper.so.1"
    require_measured 9 "/system/lib/libtcti_tabrm.so.1"
    echo "lib/libtcti_tabrm.so.1=lib/libtcti_tabrm.so.1"
    # tctildr resolves the name "tabrm" to libtss2-tcti-tabrm.so.0; the SDP ships the same
    # library as libtcti_tabrm.so.1, so install it under both names.
    require_measured 9 "/system/lib/libtss2-tcti-tabrm.so.0"
    echo "lib/libtss2-tcti-tabrm.so.0=lib/libtcti_tabrm.so.1"
    require_measured 9 "/system/lib/dll/tabrm_rm_mod_intel.so"
    echo "lib/dll/tabrm_rm_mod_intel.so=lib/dll/tabrm_rm_mod_intel.so"
    require_measured 9 /system/bin/tabrm
    echo "[perms=0755] bin/tabrm=sbin/tabrm"
    for f in "$QNX_TARGET"/"$ARCH"/usr/bin/tpm2_*; do
        case $f in *.sym) continue ;; esac
        require_measured 9 "/system/bin/${f##*/}"
        echo "[perms=0755] bin/${f##*/}=usr/bin/${f##*/}"
    done
    echo "# Signet"
    for f in devc-tpm tpmprobe signet-measure signet-controller; do
        require_measured 9 "/system/bin/$f"
        echo "[perms=0755] bin/$f=$REPO/build/$ARCH/$f"
    done
    for f in signet-gate signet-provision signet-quote; do
        require_measured 9 "/system/bin/$f"
        echo "[perms=0755] bin/$f=$REPO/image/bin/$f"
    done
    require_measured 9 "/system/lib/libtss2-tcti-device.so.0"
    echo "lib/libtss2-tcti-device.so.0=$REPO/build/$ARCH/libtss2-tcti-device.so.0"
    require_measured 10 "/system/etc/tabrm.cfg"
    echo "etc/tabrm.cfg=$REPO/image/etc/tabrm.cfg"
    echo "etc/signet/measure.list=$VM/local/signet-measure.list"
    echo "etc/signet/pcrs=$VM/local/signet-pcrs"
} > "$SNIP/system_files.custom"

cp "$REPO/image/snippets/post_start.custom" "$REPO/image/snippets/profile.custom" "$SNIP/"
cp "$REPO/image/snippets/definitions.~99.signet" "$SNIP/"
if [ "$SECPOL" != no ]; then
    sed -i 's|device:/dev/tpm0|tabrm:/dev/tpmrm0|' "$SNIP/profile.custom"
    sed -i -e 's|^devc-tpm$|on -T devc_tpm_t -u 70:70 devc-tpm|' \
        -e 's|^signet-measure |on -T signet_measure_t signet-measure |' \
        -e "s|^signet-gate |SIGNET_SECPOL=$SECPOL on -T signet_gate_t signet-gate |" \
        -e 's|^tabrm |on -T tabrm_t tabrm |' "$SNIP/post_start.custom"
fi
if [ -n "${SIGNET_TPM_IRQ:-}" ]; then
    # The value is the QNX interrupt number and the TIS SIRQ selector (4 bits, 0 is off).
    [[ $SIGNET_TPM_IRQ =~ ^([1-9]|1[0-5])$ ]] && [ "$ARCH" = x86_64 ] || { echo "invalid TPM IRQ: use 1-15 on x86_64" >&2; exit 2; }
    # signet.policy lets the driver attach interrupt 5 only.
    if [ "$SECPOL" != no ] && [ "$SIGNET_TPM_IRQ" != 5 ]; then
        echo "SIGNET_TPM_IRQ must be 5 with the Signet security policy" >&2
        exit 2
    fi
    sed -i "/devc-tpm$/s/$/ -q $SIGNET_TPM_IRQ/" "$SNIP/post_start.custom"
fi
if [ "$ARCH" = aarch64le ]; then
    sed -i "s/^devc-tpm$/devc-tpm -a $SIGNET_TPM_BASE -i tis/" "$SNIP/post_start.custom"
    if [ "$BOOT_MODE" = raw ]; then
        sed -i '/^devc-tpm /a signet-tpm tpm2_startup -c' "$SNIP/post_start.custom"
    fi
fi
if [ "$BOOT_MODE" = uefi ]; then
    echo sha256:4,8,9,10,11 > "$VM/local/signet-pcrs"
else
    echo sha256:8,9,10,11 > "$VM/local/signet-pcrs"
fi

cd "$VM"
SDK_BOOT_MODE=$BOOT_MODE
case $BOOT_MODE in bios|raw) SDK_BOOT_MODE=default ;; esac
# --clean: mkqnximage otherwise rebuilds only when its options change, not when files do.
TOOLS=$(mktemp -d)
trap 'rm -f "$TOOLS"/{mkifs,mkqnx6fsimg,mkfatfsimg,diskimage}; rmdir "$TOOLS"' EXIT
for tool in mkifs mkqnx6fsimg mkfatfsimg diskimage; do
    install -m 0755 "$REPO/image/repro-image.py" "$TOOLS/$tool"
done
if ! df -Pk -- . | awk 'NR > 1 && $4 < 1048576 { low = 1 } END { exit low }'; then
    echo "image build requires 1 GiB free in the build directory" >&2
    exit 1
fi
PATH="$TOOLS:$PATH" SIGNET_REPO="$REPO" SIGNET_ARCH="$ARCH" SIGNET_BOOT_MODE="$BOOT_MODE" \
    mkqnximage --clean --noprompt --type=qemu --arch="$ARCH" --boot-mode="$SDK_BOOT_MODE" --hostname=signet --ssh-ident="${SIGNET_SSH_IDENT:-$HOME/.ssh/id_ed25519.pub}" \
        --secpol="$SECPOL" "${POLICY[@]}" \
        --sshd-pregen=no --macaddr=02:00:00:53:47:01 --cpu=2 --ram=1G --sys-size=80 --data-size=100
if [ "$ARCH" = aarch64le ] && [ "$BOOT_MODE" = uefi ]; then
    bash "$REPO/image/build-arm-uefi.sh"
fi

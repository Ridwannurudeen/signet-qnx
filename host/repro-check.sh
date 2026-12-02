#!/bin/bash
# Build the same archived source tree twice and compare the measured release.
set -euo pipefail
umask 022
if [ "$#" -gt 1 ]; then echo "usage: $0 [revision]" >&2; exit 2; fi
: "${SIGNET_VM:?set SIGNET_VM to the allocated VM directory}"
: "${SIGNET_PORT:?set SIGNET_PORT to its dedicated SSH port}"
: "${SIGNET_WORK:?set SIGNET_WORK to a private work directory}"
export SIGNET_ARCH=${SIGNET_ARCH:-x86_64} SIGNET_BOOT_MODE=${SIGNET_BOOT_MODE:-uefi}
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-946684800} TZ=UTC LC_ALL=C
if ! [[ $SOURCE_DATE_EPOCH =~ ^0*([0-9]{1,10})$ ]] || (( 10#${BASH_REMATCH[1]} > 4294967295 )); then
    echo "SOURCE_DATE_EPOCH must be an unsigned 32-bit decimal timestamp" >&2
    exit 2
fi
SOURCE_DATE_EPOCH=$((10#${BASH_REMATCH[1]}))
case $SIGNET_ARCH:$SIGNET_BOOT_MODE in
x86_64:uefi|x86_64:bios) ;;
aarch64le:uefi|aarch64le:raw) : "${SIGNET_TPM_BASE:?set the platform TPM MMIO address}" ;;
*) echo "unsupported architecture and boot mode" >&2; exit 2 ;;
esac
reference_bytes=128
if [ "$SIGNET_BOOT_MODE" != uefi ]; then reference_bytes=96; fi
if ! [[ $SIGNET_PORT =~ ^[1-9][0-9]{0,4}$ ]] || (( SIGNET_PORT > 65535 )); then
    echo "invalid SSH port: $SIGNET_PORT" >&2
    exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd -P)
g=(git -C "$repo")
if ! "${g[@]}" rev-parse --git-dir >/dev/null 2>&1 && [ -f "$repo/.git" ]; then
    # A Windows-created linked worktree records its Git directory as a drive path.
    IFS= read -r pointer < "$repo/.git"
    pointer=${pointer%$'\r'}
    if [[ $pointer =~ ^gitdir:\ [A-Za-z]:[/\\] ]]; then
        gitdir=$(wslpath -u "${pointer#gitdir: }")
        g=(git "--git-dir=$gitdir" "--work-tree=$repo")
    fi
fi
tree=$("${g[@]}" rev-parse --verify --end-of-options "${1:-HEAD}^{tree}")
mkdir -p -m 700 -- "$SIGNET_VM" "$SIGNET_WORK"
allocation=$(cd "$SIGNET_VM" && pwd -P)
work=$(cd "$SIGNET_WORK" && pwd -P)
for dir in "$repo" "$work"; do
    case $dir/ in "$allocation/output/"*)
        echo "source and work directories must be outside the disposable VM output" >&2
        exit 2 ;;
    esac
done
exec 9<"$allocation"
flock -n 9 || { echo "another check owns $allocation" >&2; exit 1; }

check_space() {
    if ! df -Pk -- "$work" | awk 'NR > 1 && $4 < 1048576 { low = 1 } END { exit low }'; then
        echo "repro-check requires at least 1 GiB free in the build directory" >&2
        return 1
    fi
}

scratch=$(mktemp -d "$work/repro.XXXXXX")
a=$scratch/a
b=$scratch/b/deeper/path
active=
cleanup() {
    local rc=$? target
    if [ -n "$active" ] && { [ -e "$SIGNET_VM/output/qemu.pid" ] || [ -e "$SIGNET_VM/tpm/swtpm.pid" ]; }; then
        bash "$active/host/stop-vm.sh" 9<&- || exit 1
    fi
    if ! target=$(realpath -e -- "$scratch") || [ "$target" != "$scratch" ] ||
       [ "${target%/*}" != "$work" ] || [[ ${target##*/} != repro.?????? ]] || [ ! -d "$target" ]; then
        echo "refusing scratch cleanup: $scratch" >&2
        exit 1
    fi
    rm -rf -- "$target" || exit 1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'repro-check: source tree %s, epoch %s\n' "$tree" "$SOURCE_DATE_EPOCH"

for src in "$a" "$b"; do
    export SIGNET_VM=$src/vm
    for pidfile in "$allocation/output/qemu.pid" "$allocation/tpm/swtpm.pid" \
                   "$SIGNET_VM/output/qemu.pid" "$SIGNET_VM/tpm/swtpm.pid"; do
        if [ -e "$pidfile" ] || [ -L "$pidfile" ]; then
            echo "refusing existing VM pidfile: $pidfile" >&2
            exit 1
        fi
    done
    listener=$(ss -H -ltn "sport = :$SIGNET_PORT")
    if [ -n "$listener" ]; then echo "SSH port $SIGNET_PORT is in use" >&2; exit 1; fi
    check_space
    mkdir -p -- "$src"
    "${g[@]}" archive --format=tar --mtime="@$SOURCE_DATE_EPOCH +0000" "$tree" | tar -xf - -C "$src"
    export SIGNET_WORK=$src/build/repro-reference
    check_space
    active=$src
    bash "$src/host/demo.sh" build 9<&-
    if [ "$SIGNET_ARCH:$SIGNET_BOOT_MODE" = aarch64le:uefi ]; then
        cp -- "$SIGNET_VM/debug/arm-uefi.debug" "$SIGNET_WORK/arm-uefi.debug"
    fi
    check_space
    if [ "$SIGNET_BOOT_MODE" != uefi ]; then
        cp -- "$SIGNET_VM/output/ifs.bin" "$SIGNET_WORK/ifs.bin"
    fi
    bash "$src/host/demo.sh" reference 9<&-
    if [ "$(wc -c < "$SIGNET_WORK/reference.pcrs")" != "$reference_bytes" ]; then
        echo "invalid reference.pcrs size for $SIGNET_BOOT_MODE" >&2
        exit 1
    fi
    bash "$src/host/stop-vm.sh" 9<&-
    active=
    check_space
done

image=ifs.bin
if [ "$SIGNET_BOOT_MODE" = uefi ]; then image=release.efi; fi
artifacts=(build/"$SIGNET_ARCH"/{devc-tpm,tpmprobe,libtss2-tcti-device.so.0,signet-measure,signet-tpm,signet-controller}
           build/"$SIGNET_ARCH"/debug/{devc-tpm,tpmprobe,libtss2-tcti-device.so.0,signet-measure,signet-tpm,signet-controller}.debug
           build/repro-reference/"$image" build/repro-reference/reference.pcrs)
if [ "$SIGNET_ARCH:$SIGNET_BOOT_MODE" = aarch64le:uefi ]; then
    artifacts+=(build/repro-reference/arm-uefi.debug)
fi
result=0
for file in "${artifacts[@]}"; do
    clean=yes
    case $file in
    build/"$SIGNET_ARCH"/*|*.debug)
        for root in "$scratch" "$repo" "$HOME" "${QNX_HOST:-}" "${QNX_TARGET:-}"; do
            if [ -n "$root" ] && grep -aFq -- "$root" "$a/$file" "$b/$file"; then
                clean=no
            fi
        done ;;
    esac
    if [ "$clean" = yes ] && [ -s "$a/$file" ] && [ -s "$b/$file" ] && cmp -- "$a/$file" "$b/$file"; then
        printf 'match %s\n' "${file##*/}"
    else
        printf 'FAIL %s\n' "${file##*/}" >&2
        result=1
    fi
done
exit "$result"

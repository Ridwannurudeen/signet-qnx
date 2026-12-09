#!/bin/bash
# Wrap the generated raw IFS for a firmware-measured ARM boot.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-946684800}

REPO=$(cd "$(dirname "$0")/.." && pwd -P)
VM=${SIGNET_VM:?set SIGNET_VM}
cd -P "$VM"
VM=$(pwd -P)
test ! -e output/qemu.pid
TMP=$(mktemp -d output/build/arm-uefi.XXXXXX)
trap 'rm -f "$TMP/payload.S" "$TMP/payload.o" "$TMP/loader.o" "$TMP/loader.elf" "$TMP/arm-uefi.debug" "$TMP/ifs.efi" "$TMP/ifs.raw" "$TMP/previous.bin" "$TMP/boot_part.build" "$TMP/boot.part"; rmdir "$TMP"' EXIT
test -s output/ifs.bin
if cmp -s -n 2 output/ifs.bin <(printf MZ); then
    # A direct rerun sees our published EFI. The payload belongs to the preceding clean build.
    if [ ! -s output/ifs.raw ] || cmp -s -n 2 output/ifs.raw <(printf MZ); then
        echo "ARM EFI has no saved raw IFS; rebuild the image" >&2
        exit 1
    fi
else
    cp output/ifs.bin "$TMP/ifs.raw"
    mv "$TMP/ifs.raw" output/ifs.raw
fi
printf '.section .ifs,"a"\n.global raw_start,raw_end\nraw_start:\n.incbin "../../ifs.raw"\nraw_end:\n' > "$TMP/payload.S"
qcc -Vgcc_ntoaarch64le -g -O2 -Wall -Wextra -Werror -std=gnu11 -ffreestanding \
    "-ffile-prefix-map=$REPO=." "-fdebug-prefix-map=$REPO=." \
    "-ffile-prefix-map=$VM=." "-fdebug-prefix-map=$VM=." \
    "-ffile-prefix-map=$QNX_HOST=/qnx/host" "-fdebug-prefix-map=$QNX_HOST=/qnx/host" \
    "-ffile-prefix-map=$QNX_TARGET=/qnx/target" "-fdebug-prefix-map=$QNX_TARGET=/qnx/target" \
    -fno-builtin -fno-stack-protector -fno-pie -fno-pic \
    -c "$REPO/image/arm-uefi.c" -o "$TMP/loader.o"
(
    cd -P "$TMP"
    qcc -Vgcc_ntoaarch64le "-ffile-prefix-map=$VM=." "-fdebug-prefix-map=$VM=." \
        "-Wa,--debug-prefix-map,$PWD=." -c payload.S -o payload.o
)
ntoaarch64-ld -z noexecstack -T "$REPO/image/arm-uefi.ld" "$TMP/loader.o" "$TMP/payload.o" -o "$TMP/loader.elf"
ntoaarch64-objcopy --only-keep-debug "$TMP/loader.elf" "$TMP/arm-uefi.debug"
ntoaarch64-objcopy --strip-all -O pei-aarch64-little --image-base 0x50000000 \
    --subsystem 10 --section-alignment 4096 --file-alignment 512 \
    "$TMP/loader.elf" "$TMP/ifs.efi"
awk -v image="$TMP/ifs.efi" '
    tolower($0) ~ /^\/?efi\/boot\/bootaa64\.efi=output\/ifs\.bin$/ { fallback++ }
    { sub(/=output\/ifs\.bin$/, "=" image); print }
    END { if (fallback != 1) { print "expected one ARM EFI fallback mapping" > "/dev/stderr"; exit 1 } }
' output/build/boot_part.build > "$TMP/boot_part.build"
mkfatfsimg -nn "$TMP/boot_part.build" "$TMP/boot.part"
mkdir -p debug
python3 - "$REPO" "$TMP" <<'PY'
import os
from pathlib import Path
import runpy
import sys

esp_range = runpy.run_path(str(Path(sys.argv[1]) / "host/firmware-image.py"))["esp_range"]
staged = Path(sys.argv[2])
with Path("output/disk-qemu").open("r+b") as disk:
    start, size = esp_range(disk)
    data = (staged / "boot.part").read_bytes()
    if len(data) != size:
        raise ValueError("ARM ESP size differs from the GPT partition")
    disk.seek(start)
    previous = disk.read(size)
    if len(previous) != size:
        raise OSError("could not save the complete original ARM ESP")
    if Path("output/qemu.pid").exists():
        raise ValueError("QEMU pidfile appeared while preparing the ARM ESP")
    os.link("output/ifs.bin", staged / "previous.bin")
    try:
        disk.seek(start)
        disk.write(data)
        disk.flush()
        os.fsync(disk.fileno())
        disk.seek(start)
        if disk.read(size) != data:
            raise OSError("ARM ESP readback differs from the generated partition")
        (staged / "ifs.efi").replace("output/ifs.bin")
        (staged / "arm-uefi.debug").replace("debug/arm-uefi.debug")
    except BaseException:
        (staged / "previous.bin").replace("output/ifs.bin")
        disk.seek(start)
        disk.write(previous)
        disk.flush()
        os.fsync(disk.fileno())
        raise
PY

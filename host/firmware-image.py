#!/usr/bin/env python3
"""Flip or restore one IFS byte and replace only the stopped VM's GPT ESP."""

import argparse
import os
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import uuid


def target_offset(blob, listing=None):
    if len(blob) < 64 or blob[:2] != b"MZ":
        raise ValueError("release is not a PE image")
    pe = struct.unpack_from("<I", blob, 60)[0]
    if blob[pe : pe + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    count = struct.unpack_from("<H", blob, pe + 6)[0]
    optional_size = struct.unpack_from("<H", blob, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from("<H", blob, opt)[0] != 0x20B:
        raise ValueError("expected PE32+ release")
    base = struct.unpack_from("<Q", blob, opt + 24)[0]
    arm = struct.unpack_from("<H", blob, pe + 4)[0] == 0xAA64
    sections = []
    payloads = []
    for i in range(count):
        section = opt + optional_size + i * 40
        virtual, length, start = struct.unpack_from("<III", blob, section + 12)
        if start + length > len(blob):
            raise ValueError("PE section exceeds release")
        sections.append((virtual, length, start))
        if blob[section:section + 8].rstrip(b"\0") == b".ifs":
            payloads.append((length, start))
    if arm:
        if len(payloads) != 1:
            raise ValueError("ARM EFI must contain exactly one embedded .ifs section")
        length, start = payloads[0]
        base = 0x40080000
        sections = [(0, length, start)]
        image = blob[start:start + length]
    else:
        image = blob
    if listing is None:
        with tempfile.TemporaryDirectory(prefix="signet-ifs-") as tmp:
            path = Path(tmp) / "ifs.bin"
            path.write_bytes(image)
            listing = subprocess.check_output(["dumpifs", "-v", str(path)], text=True)
    matches = [
        line.split()
        for line in listing.splitlines()
        if line.split() and line.split()[-1] == "proc/boot/procnto-smp-instr"
    ]
    if len(matches) != 1:
        raise ValueError("dumpifs must identify exactly one IFS procnto-smp-instr")
    address = int(matches[0][0], 16) - base
    length = int(matches[0][1], 16)
    offsets = [raw + address - virtual for virtual, size, raw in sections
               if length > 0 and virtual <= address < address + length <= virtual + size]
    if len(offsets) != 1:
        raise ValueError("IFS procnto-smp-instr is outside the hashed PE sections")
    start = offsets[0]
    if length < 16 or blob[start:start + 6] != b"\x7fELF\x02\x01" or blob[start + 15] != 0:
        raise ValueError("IFS procnto-smp-instr must have a zero ELF64 padding byte")
    return start + 15


def esp_range(disk):
    disk.seek(0, 2)
    disk_size = disk.tell()
    disk.seek(512)
    header = disk.read(512)
    if header[:8] != b"EFI PART":
        raise ValueError("disk has no GPT header")
    table_lba, count, size = struct.unpack_from("<QII", header, 72)
    if not 1 <= count <= 4096 or size < 128 or size > 4096:
        raise ValueError("unsupported GPT entry table")
    table_start = table_lba * 512
    if table_start < 1024 or table_start + count * size > disk_size:
        raise ValueError("GPT table exceeds disk")
    disk.seek(table_start)
    entries = disk.read(count * size)
    spans = []
    found = []
    for i in range(count):
        entry = entries[i * size : (i + 1) * size]
        if not any(entry[:16]):
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        if (
            first > last
            or first * 512 < table_start + len(entries)
            or (last + 1) * 512 > disk_size
        ):
            raise ValueError("GPT partition exceeds usable disk bounds")
        spans.append((first, last))
        if uuid.UUID(bytes_le=entry[:16]) == uuid.UUID(
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        ):
            found.append((first * 512, (last - first + 1) * 512))
    if len(found) != 1:
        raise ValueError("expected exactly one GPT ESP")
    ordered = sorted(spans)
    if any(a[1] >= b[0] for a, b in zip(ordered, ordered[1:])):
        raise ValueError("GPT partitions overlap")
    return found[0]


def change(mode, vm, release):
    output = vm / "output"
    if (output / "qemu.pid").exists():
        raise ValueError("refusing to alter a disk with a QEMU pidfile")
    image = output / "ifs.bin"
    if image.samefile(release):
        raise ValueError("release must be an independent immutable copy")
    original = release.read_bytes()
    offset = target_offset(original)
    flipped = bytearray(original)
    flipped[offset] ^= 1
    before, after = (
        (original, bytes(flipped)) if mode == "flip" else (bytes(flipped), original)
    )
    if image.read_bytes() != before:
        raise ValueError(
            "current EFI does not match the expected release or single-byte tamper"
        )
    if sum(a != b for a, b in zip(before, after)) != 1:
        raise ValueError("tamper must change exactly one byte")
    with (output / "disk-qemu").open("r+b") as disk:
        start, size = esp_range(disk)
        disk.seek(start)
        previous = disk.read(size)
        with tempfile.TemporaryDirectory(prefix="signet-esp-", dir=output) as tmp:
            staged = Path(tmp) / "ifs.bin"
            staged.write_bytes(after)
            recipe = Path(tmp) / "boot_part.build"
            lines = (output / "build/boot_part.build").read_text().splitlines()
            if not any(line.endswith("=output/ifs.bin") for line in lines):
                raise ValueError("ESP recipe has no EFI image mapping")
            recipe.write_text("\n".join(
                line.removesuffix("output/ifs.bin") + str(staged)
                if line.endswith("=output/ifs.bin") else line
                for line in lines
            ) + "\n")
            part = Path(tmp) / "boot.part"
            subprocess.run(
                ["mkfatfsimg", "-nn", str(recipe), str(part)],
                cwd=vm,
                check=True,
            )
            data = part.read_bytes()
            if len(data) != size:
                raise ValueError(
                    "rebuilt ESP size differs from the GPT partition size"
                )
            if (output / "qemu.pid").exists():
                raise ValueError("QEMU pidfile appeared while preparing the ESP")
            saved = Path(tmp) / "previous.bin"
            os.link(image, saved)
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP})
            disk_modified = False
            try:
                disk.seek(start)
                disk_modified = True
                disk.write(data)
                disk.flush()
                os.fsync(disk.fileno())
                disk.seek(start)
                if disk.read(size) != data:
                    raise OSError("ESP readback differs from the generated partition")
                staged.replace(image)
            except BaseException:
                if not image.samefile(saved):
                    saved.replace(image)
                if disk_modified:
                    disk.seek(start)
                    if disk.read(size) != previous:
                        disk.seek(start)
                        disk.write(previous)
                        disk.flush()
                        os.fsync(disk.fileno())
                raise
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    if release.read_bytes() != original:
        raise ValueError("immutable release changed")
    print(
        f"{mode}: exactly one IFS byte at {offset:#x} (procnto-smp-instr ELF padding); ESP replaced within GPT bounds"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("flip", "restore"))
    parser.add_argument("--vm", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    args = parser.parse_args()
    try:
        change(args.mode, args.vm.resolve(), args.release.resolve())
    except (OSError, ValueError, struct.error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"firmware-image: {error}\n")


if __name__ == "__main__":
    main()

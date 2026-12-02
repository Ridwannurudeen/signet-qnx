#!/usr/bin/env python3
"""Apply release settings to the filesystem builders called by mkqnximage."""

import datetime
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import uuid


def portable_receipts(buildfile, repo):
    # Keep the build receipts visible in /proc/boot/build with relocatable host paths.
    mappings = [(repo, "${SIGNET_REPO}"), (str(Path(repo).resolve()), "${SIGNET_REPO}"),
                (str(Path.cwd()), "${SIGNET_VM}"),
                (os.environ["QNX_HOST"], "${QNX_HOST}"), (os.environ["QNX_TARGET"], "${QNX_TARGET}"),
                (str(Path.home()), "${HOME}")]
    target = buildfile.parent / "signet-receipts"
    target.mkdir(exist_ok=True)
    ifs = buildfile.read_text()
    # A writable system partition has no QTD signer or trust anchor.
    if "OPT_QTD='no'" in Path("local/options").read_text().splitlines():
        ifs = ifs.replace("qtd_public_key.pem=local/misc_files/qtd_public_key.pem\n", "")
    recipe = ifs

    for source in (Path("local/options"), Path("output/inc/options.inc"), buildfile,
                   buildfile.parent / "system.build", buildfile.parent / "data.build"):
        name = source.name
        original = f"[perms=0444] build/{name}={source}\n"
        if recipe.count(original) != 1:
            raise ValueError(f"expected a single {name} receipt in the generated IFS recipe")
        receipt = ifs if source == buildfile else source.read_text()
        for path, label in sorted(mappings, key=lambda pair: -len(pair[0])):
            if path:
                receipt = receipt.replace(path, label)
        (target / name).write_text(receipt)
        recipe = recipe.replace(original, f"[perms=0444] build/{name}={target / name}\n")
    path = target / "release.build"
    path.write_text(recipe)
    return str(path)


def set_efi_timestamp(path, epoch):
    # Only the unsigned x86_64 PE32+ output generated for this release is eligible.
    with path.open("r+b") as image:
        dos = image.read(64)
        if dos[:2] != b"MZ" or len(dos) != 64:
            raise ValueError("invalid release DOS header")
        pe = struct.unpack_from("<I", dos, 60)[0]
        image.seek(pe)
        header = image.read(264)
        if (len(header) != 264 or header[:6] != b"PE\0\0\x64\x86"
                or struct.unpack_from("<H", header, 20)[0] != 240
                or struct.unpack_from("<H", header, 24)[0] != 0x20B
                or any(header[88:92]) or any(header[168:176])):
            raise ValueError("expected unsigned x86_64 PE32+ image with an unset checksum")
        image.seek(pe + 8)
        image.write(struct.pack("<I", epoch))


def main():
    tool = Path(sys.argv[0]).name
    args = sys.argv[1:]
    binary = str(Path(os.environ["QNX_HOST"]) / "usr/bin" / tool)
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    if not 0 <= epoch <= 0xFFFFFFFF:
        raise ValueError("SOURCE_DATE_EPOCH must fit an unsigned PE timestamp")
    arch, mode = os.environ["SIGNET_ARCH"], os.environ["SIGNET_BOOT_MODE"]
    family = f"urn:signet:{arch}:{mode}"
    if tool == "diskimage":
        subprocess.run([binary, *args], check=True)
        if "-g" in args or "-G" in args:
            layout = Path(args[args.index("-c") + 1]).read_text()
            disk = args[args.index("-o") + 1]
            digest = hashlib.sha256(Path("output/ifs.bin").read_bytes()).hexdigest()
            release = uuid.uuid5(uuid.NAMESPACE_URL, f"{family}:{digest}")
            ids = [f"--partition-guid={n}:{uuid.uuid5(release, n)}"
                   for n in re.findall(r"^\[partition=(\d+)\b", layout, re.MULTILINE)]
            if not ids:
                raise ValueError("no GPT partitions in generated disk layout")
            subprocess.run(["sgdisk", f"--disk-guid={release}", *ids, disk], check=True)
        return

    # mkqnximage also invokes mkifs to resolve libraries before the release build.
    if len(args) >= 2 and args[-2].startswith("output/build/"):
        date = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
        Path("output/build/build.date").write_text(date.isoformat(timespec="seconds") + "\n")
    if tool == "mkqnx6fsimg":
        volume = uuid.uuid5(uuid.NAMESPACE_URL, f"{family}:{Path(args[-1]).name}")
        args = ["-l", f"[uuid={volume}]", *args]
    if tool == "mkifs" and args[-2:] == ["output/build/ifs.build", "output/ifs.bin"]:
        args[-2] = portable_receipts(Path(args[-2]), os.environ["SIGNET_REPO"])
        subprocess.run([binary, "-nn", *args], check=True)
        if (arch, mode) == ("x86_64", "uefi"):
            set_efi_timestamp(Path(args[-1]), epoch)
        return
    os.execv(binary, [binary, "-nn", *args])


if __name__ == "__main__":
    main()

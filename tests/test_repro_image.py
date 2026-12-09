import hashlib
import contextlib
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_firmware_image import release_image


REPO = Path(__file__).resolve().parents[1]
repro = runpy.run_path(str(REPO / "image/repro-image.py"))


class ReproImageTests(unittest.TestCase):
    def test_low_space_stops_before_the_image_generator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "qnxsdp-env.sh").write_text('export QNX_TARGET="$QNX_SDP/target"\n')
            (root / "target/x86_64/usr/bin").mkdir(parents=True)
            (root / "target/x86_64/usr/bin/tpm2_getrandom").touch()
            for name, script in {
                "df": "printf 'Filesystem blocks used avail capacity mounted\\nfs 50 49 1 98%% /\\n'",
                "mkqnximage": 'touch "$SIGNET_VM/generator-ran"',
            }.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + script + "\n")
                tool.chmod(0o755)
            env = dict(os.environ, QNX_SDP=tmp, SIGNET_VM=str(root / "vm"),
                       SIGNET_ARCH="x86_64", SIGNET_BOOT_MODE="bios",
                       PATH=tmp + os.pathsep + os.environ["PATH"])
            result = subprocess.run(["bash", str(REPO / "image/build-image.sh")],
                                    env=env, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("1 GiB", result.stderr)
            self.assertFalse((root / "vm/generator-ran").exists())

    def test_receipts_are_portable_and_keep_the_key_for_qtd_images(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
            root = Path.cwd()
            repo = str(root / "source")
            Path(repo).mkdir()
            alias = root / "checkout"
            alias.symlink_to(repo, target_is_directory=True)
            paths = [Path("local/options"), Path("output/inc/options.inc"),
                     *(Path("output/build") / n for n in ("ifs.build", "system.build", "data.build"))]
            for path in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"repo={repo} alias={alias} vm={root}\n")
            mappings = "".join(f"[perms=0444] build/{p.name}={p}\n" for p in paths)
            key = "qtd_public_key.pem=local/misc_files/qtd_public_key.pem\n"
            paths[2].write_text(mappings + key + f"devc-tpm={repo}/build/devc-tpm\n")
            for enabled in ("no", "yes"):
                with self.subTest(qtd=enabled), patch.dict(
                    os.environ, QNX_HOST="", QNX_TARGET="/example/sdk/target"
                ):
                    paths[0].write_text(f"OPT_QTD='{enabled}'\n")
                    packaged = Path(repro["portable_receipts"](paths[2], str(alias)))
                    self.assertEqual(key in packaged.read_text(), enabled == "yes")
                    for path in paths:
                        receipt = (packaged.parent / path.name).read_text()
                        self.assertNotIn(str(root), receipt)
                    self.assertEqual(key in (packaged.parent / "ifs.build").read_text(), enabled == "yes")
                    self.assertIn(f"devc-tpm={repo}/build/devc-tpm", packaged.read_text())

    def test_timestamp_changes_only_the_unsigned_pe_header(self):
        image = bytearray(release_image())
        struct.pack_into("<H", image, 132, 0x8664)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ifs.bin"
            path.write_bytes(image)
            repro["set_efi_timestamp"](path, 946684800)
            struct.pack_into("<I", image, 136, 946684800)
            self.assertEqual(path.read_bytes(), image)
            for offset in (216, 296):
                with self.subTest(offset=offset):
                    invalid = image.copy()
                    struct.pack_into("<I", invalid, offset, 1)
                    path.write_bytes(invalid)
                    with self.assertRaisesRegex(ValueError, "unsigned"):
                        repro["set_efi_timestamp"](path, 0)
                    self.assertEqual(path.read_bytes(), invalid)

    @unittest.skipUnless(shutil.which("mkqnx6fsimg"), "requires the SDP filesystem builder")
    def test_packaged_profile_preserves_the_shell_parameter_expansion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = (REPO / "image/snippets/profile.custom").read_text()
            recipe = "[num_sectors=2048]\n[+optional]\netc/profile={\n" + profile + "}\n"
            (root / "profile.build").write_text(recipe)
            subprocess.run(["mkqnx6fsimg", "-nn", "-f", "files", "profile.build", "image"],
                           cwd=root, check=True, capture_output=True)
            expected = profile.replace("\\}", "}").encode()
            self.assertIn(b"\nexport TPM2TOOLS_TCTI=${TPM2TOOLS_TCTI:-device:/dev/tpm0}\n", expected)
            entry = next(line for line in (root / "files").read_text().splitlines()
                         if line.startswith("/etc/profile "))
            self.assertEqual(entry.split()[-1], hashlib.sha256(expected).hexdigest())

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
# Signet's commands from 903199d; the broker now follows the direct boot chain.
PREVIOUS_COMMANDS = [
    "devc-tpm",
    "tabrm -C /system/etc/tabrm.cfg >/dev/null 2>&1",
    "waitfor /dev/tpmrm0",
    "signet-measure /system/etc/signet/measure.list",
    "signet-gate signet-controller",
]

IMAGE_GENERATOR = """#!/bin/sh
set -e
mkdir -p output
{
    printf '#!/bin/sh\\nsignet-test-before\\n'
    cat local/snippets/post_start.custom
    printf '\\nsignet-test-after\\n'
} > output/post_startup.sh
"""

COMMAND = r"""#!/usr/bin/python3
import os
from pathlib import Path
import sys
import time

name = Path(sys.argv[0]).name
root = Path(os.environ["SIGNET_TEST_STATE"])
if name == "on":
    args = sys.argv[1:]
    while args[0] in ("-T", "-u"):
        args = args[2:]
    os.execvp(args[0], args)
if name == "tabrm" and not (root / "gate").exists():
    sys.exit(90)
if name == "waitfor":
    end = time.monotonic() + 2
    while not (root / "broker").exists():
        if time.monotonic() >= end:
            sys.exit(91)
        time.sleep(0.01)
with (root / "calls").open("a") as stream:
    stream.write(name + "\n")
if name == "signet-gate":
    (root / "gate").touch()
    sys.exit(int(os.environ["SIGNET_TEST_GATE_STATUS"]))
if name == "tabrm":
    (root / "broker").touch()
"""


class StartupStructureTests(unittest.TestCase):
    """Exercise builder/snippet assembly without copying the SDP's shell template.

    The fixture models insertion between surrounding startup commands. Full SDK
    generation is an image integration check, not a claim made by this host test.
    """

    def test_generated_startup_retains_previous_structure_and_continues_after_gate(self):
        for arch, mode, secpol in (("x86_64", "bios", "no"), ("x86_64", "uefi", "no"),
                                   ("aarch64le", "raw", "no"), ("aarch64le", "uefi", "no"),
                                   ("x86_64", "bios", "secure"), ("x86_64", "uefi", "secure")):
            for gate_status in (0, 1):
                with self.subTest(arch=arch, mode=mode, gate_status=gate_status), \
                        tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    home, sdp, tools = root / "home", root / "sdp", root / "bin"
                    for path in (home, sdp, tools):
                        path.mkdir()
                    (sdp / "qnxsdp-env.sh").write_text(
                        'export QNX_TARGET="$SIGNET_TEST_TARGET"\n')
                    (root / "target" / arch / "usr/bin").mkdir(parents=True)
                    (root / "target" / arch / "usr/bin/tpm2_getrandom").touch()
                    generator = tools / "mkqnximage"
                    generator.write_text(IMAGE_GENERATOR)
                    generator.chmod(0o755)
                    commands = ["signet-test-before", "devc-tpm", "signet-tpm", "on",
                                "signet-measure", "signet-gate", "tabrm", "waitfor",
                                "signet-test-after"]
                    for name in commands:
                        command = tools / name
                        command.write_text(COMMAND)
                        command.chmod(0o755)
                    env = {key: value for key, value in os.environ.items()
                           if not key.startswith("SIGNET_") and key != "TPM2TOOLS_TCTI"}
                    env.update(HOME=str(home), PATH=str(tools) + os.pathsep + env["PATH"],
                               QNX_SDP=str(sdp), SIGNET_TEST_TARGET=str(root / "target"),
                               SIGNET_VM=str(root / "vm"), SIGNET_PORT="2232",
                               SIGNET_WORK=str(root / "work"), SIGNET_ARCH=arch,
                               SIGNET_BOOT_MODE=mode, SIGNET_TPM_BASE="0xc000000",
                               SIGNET_SECPOL=secpol,
                               SIGNET_TEST_STATE=str(root),
                               SIGNET_TEST_WRAPPER_LOG=str(root / "wrapper"),
                               SIGNET_TEST_GATE_STATUS=str(gate_status))
                    builder_source = (REPO / "image/build-image.sh").read_text()
                    repo_assignment = 'REPO=$(cd "$(dirname "$0")/.." && pwd -P)'
                    wrapper_call = 'bash "$REPO/image/build-arm-uefi.sh"'
                    self.assertEqual(builder_source.count(repo_assignment), 1)
                    self.assertEqual(builder_source.count(wrapper_call), 1)
                    builder_source = builder_source.replace(
                        repo_assignment, "REPO=" + shlex.quote(str(REPO)))
                    builder_source = builder_source.replace(
                        wrapper_call, 'printf "wrapped\\n" > "$SIGNET_TEST_WRAPPER_LOG"')
                    builder = root / "build-image.sh"
                    builder.write_text(builder_source)
                    build = subprocess.run(["bash", str(builder)],
                                           env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                    if arch == "aarch64le" and mode == "uefi":
                        self.assertEqual((root / "wrapper").read_text(), "wrapped\n")
                    else:
                        self.assertFalse((root / "wrapper").exists())
                    startup = root / "vm/output/post_startup.sh"
                    lines = [line.strip() for line in startup.read_text().splitlines()
                             if line.strip() and not line.lstrip().startswith("#")]
                    driver = PREVIOUS_COMMANDS[0]
                    if arch == "aarch64le":
                        driver += " -a 0xc000000 -i tis"
                    expected = ["signet-test-before", driver]
                    if mode == "raw":
                        expected.append("signet-tpm tpm2_startup -c")
                    expected += PREVIOUS_COMMANDS[3:] + [PREVIOUS_COMMANDS[1] + " &",
                                                        PREVIOUS_COMMANDS[2], "signet-test-after"]
                    if secpol == "secure":
                        expected = [line.replace("devc-tpm", "on -T devc_tpm_t -u 70:70 devc-tpm", 1)
                                    if line == "devc-tpm" else
                                    "on -T signet_measure_t " + line if line.startswith("signet-measure ") else
                                    "SIGNET_SECPOL=secure on -T signet_gate_t " + line if line.startswith("signet-gate ") else
                                    "on -T tabrm_t " + line if line.startswith("tabrm ") else line
                                    for line in expected]
                    self.assertEqual(lines, expected)
                    result = subprocess.run(["sh", str(startup)], env=env,
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    calls = (root / "calls").read_text().splitlines()
                    expected_calls = ["signet-test-before", "devc-tpm"]
                    if mode == "raw":
                        expected_calls.append("signet-tpm")
                    expected_calls += ["signet-measure", "signet-gate", "tabrm",
                                       "waitfor", "signet-test-after"]
                    self.assertEqual(calls, expected_calls)
                    self.assertEqual(list(home.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

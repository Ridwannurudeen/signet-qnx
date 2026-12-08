import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]


class DemoTests(unittest.TestCase):
    def test_reference_selects_broker_only_for_installed_policy(self):
        result = self.functions(r'''
guest() { eval "${*//\/proc\/boot\/secpol.bin/$WORK/policy}"; }
signet-tpm() { printf '%s\n' "$TPM2TOOLS_TCTI" >> "$WORK/transports"; }
fetch() { : > "$2"; }
VERIFY=true
reference "$WORK/reference.pcrs"
touch "$WORK/policy"
reference "$WORK/reference.pcrs"
cat "$WORK/transports"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["device:/dev/tpm0", "tabrm:/dev/tpmrm0"])

    def test_reference_and_quote_pin_v2_and_compare_files(self):
        result = self.functions(r'''
guest() { :; }
VERIFY=verifier
verifier() { printf '%s\n' "$*"; }
reference "$WORK/reference.pcrs"
quote "$WORK/reference.pcrs"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = result.stdout.splitlines()
        self.assertEqual(len(commands), 2)
        self.assertTrue(all("--log-format 2" in line for line in commands))
        self.assertIn("--reference-eventlog", commands[1])

    def test_provision_appends_zero_boot_window_pcr(self):
        def setup(root):
            (root / "reference.pcrs").write_bytes(bytes(range(128)))
        result = self.functions(r'''
push() { cp "$1" "$WORK/upload"; }
guest() { printf '%s\n' "$*"; }
fetch() { printf x > "$2"; }
step_provision
test "$(wc -c < "$WORK/upload")" -eq 160
tail -c 32 "$WORK/upload" | od -An -tu1
''', setup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("sha256:4,8,9,10,11", result.stdout)

    def test_boot_window_requires_policy_refusal(self):
        closed = bytes.fromhex("59bb32a3a269e39656f3aa7fcc829908bab6b6d01bdcfbcacc8274acf54c7aa2")
        for status, error, pcr in ((0, "", closed), (1, "ERROR: Esys_Unseal(0x99D)", closed),
                                  (1, "signet-tpm: watchdog expired", closed),
                                  (1, "ERROR: Esys_Unseal(0x99D)", bytes(32))):
            def setup(root):
                (root / "pcr11").write_bytes(pcr)
            result = self.functions(
                'fetch() { cp "$WORK/pcr11" "$2"; }\n'
                'guest() { case "$*" in *tpm2_pcrread*) return 0 ;; esac; printf \'%s\\n\' '
                + shlex.quote(error) + f" >&2; return {status}; }}\nstep_boot_window\n", setup)
            self.assertEqual(result.returncode == 0,
                             status == 1 and "0x99D" in error and pcr == closed, result.stderr)

    def test_attack_requires_valid_nonzero_policy_identifier(self):
        for output, status, accepted in (
            ("policy id:00000000\n", 0, False),
            ("policy id:00000000 (immutable)\n", 0, False),
            ("policy id:\n", 0, False),
            ("policy id:not-hex\n", 0, False),
            ("policy id:123456789\n", 0, False),
            ("policy id:00000001\n", 0, False),
            ("policy id:00000001 (mutable)\n", 0, False),
            ("policy id:99ddcfe0 (immutable)\r\n", 0, True),
            ("policy id:99ddcfe0 (immutable)\n", 0, True),
            ("policy id:99ddcfe0 (immutable)\n", 7, False),
        ):
            with self.subTest(output=output, status=status):
                def setup(root):
                    (root / "query-output").write_text(output)
                result = self.functions(r'''
guest() {
    case "$*" in
    *secpol*) cat "$WORK/query-output"; return QUERY_STATUS ;;
    *tpmprobe*) printf '/dev/tpm0: Operation not permitted\n' >&2; return 1 ;;
    *) return 99 ;;
    esac
}
quote() { echo authorized-quote; }
step_attack
'''.replace("QUERY_STATUS", str(status)), setup)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual("authorized-quote" in result.stdout, accepted)

    def functions(self, body, setup=None):
        source = (
            (REPO / "host/demo.sh").read_text().split('\nmkdir -p "$WORK"\ncase ')[0]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if setup:
                setup(root)
            env = dict(
                os.environ,
                SIGNET_VM=str(root / "vm"),
                SIGNET_PORT="2232",
                SIGNET_WORK=tmp,
                SIGNET_BOOT_MODE="uefi",
            )
            return subprocess.run(
                ["bash", "-c", source + "\n" + body, str(REPO / "host/demo.sh")],
                env=env,
                text=True,
                capture_output=True,
            )

    def test_arm_mode_selects_aarch64_and_reaches_build(self):
        bash = shutil.which("bash")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = root / "calls"
            (root / "bin").mkdir()
            (root / "qnxsdp-env.sh").write_text(":\n")
            for name, status in (("bash", 0), ("make", 99), ("ssh", 99)):
                stub = root / "bin" / name
                stub.write_text(
                    f'#!/bin/sh\nprintf "%s %s %s %s\\n" "{name}" '
                    f'"$SIGNET_ARCH" "$SIGNET_BOOT_MODE" "$*" >> "{calls}"\nexit {status}\n'
                )
                stub.chmod(0o755)
            env = dict(
                os.environ,
                PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                QNX_SDP=tmp,
                SIGNET_VM=str(root / "vm"),
                SIGNET_WORK=str(root / "work"),
                SIGNET_PORT="2233",
            )
            env.pop("SIGNET_BOOT_MODE", None)
            result = subprocess.run(
                [bash, str(REPO / "host/demo.sh"), "aarch64"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertIn("make aarch64le raw ", calls.read_text())
            self.assertIn("ARCH=aarch64le clean all", calls.read_text())
            self.assertNotIn("ssh ", calls.read_text())
        self.assertEqual(result.returncode, 99, result.stdout + result.stderr)

    def test_guest_timeout_fails_with_clear_message(self):
        result = self.functions("""
timeout() {
    printf '%s\\n' "$*" >&2
    return 124
}
guest signet-quote
""")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("--kill-after=5s 75s ssh", result.stderr)
        self.assertIn("signet-demo: guest command timed out", result.stderr)

    def test_provision_has_bounded_longer_guest_deadline(self):
        result = self.functions("""
timeout() {
    printf '%s\\n' "$*" >&2
    return 124
}
guest 'signet-provision /tmp/ref /tmp/out'
""")
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("--kill-after=5s 315s ssh", result.stderr)
        self.assertIn("timeout -k 5 300 sh -c ", result.stderr)
        self.assertIn("signet-demo: guest command timed out", result.stderr)

    def test_arm_alias_preserves_explicit_raw_mode(self):
        source = (REPO / "host/demo.sh").read_text().split("\nguest() {")[0]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(
                os.environ,
                SIGNET_VM=str(Path(tmp) / "vm"),
                SIGNET_PORT="2233",
                SIGNET_WORK=str(Path(tmp) / "work"),
                SIGNET_BOOT_MODE="raw",
            )
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    source
                    + '\nprintf "%s %s %s %s\\n" "$ARCH" "$BOOT_MODE" "$PCRS" "${#EFI[@]}"',
                    str(REPO / "host/demo.sh"),
                    "aarch64",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "aarch64le raw sha256:8,9,10 0\n")

    def test_guest_bounds_remote_command_and_preserves_quoting_and_stdin(self):
        result = self.functions(r"""
timeout() { shift 2; "$@"; }
remote() {
    printf '%s\n' "$1" >&2
    bash -c "$1"
}
SSH=remote
printf '%s\n' "one 'two' three" > "$WORK/source"
push "$WORK/source" "$WORK/remote"
fetch "$WORK/remote" "$WORK/copied"
cmp "$WORK/source" "$WORK/copied"
guest 'printf "%s\n" "literal '\''quote'\'' and $HOME"'
""")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("timeout -k 5 60 sh -c ", result.stderr)
        self.assertIn("literal 'quote' and ", result.stdout)

    def test_guest_watchdog_terminates_a_stalled_command(self):
        for command, status in (
            ("sleep 10", 124),
            ('trap "" TERM; exec sleep 10', 137),
        ):

            def setup(root):
                ssh = root / "ssh"
                ssh.write_text("#!/bin/sh\n" + command + "\n")
                ssh.chmod(0o755)

            with self.subTest(status=status):
                result = self.functions(
                    """
timeout() { command timeout --kill-after=.1s .1s "${@:3}"; }
SSH="$WORK/ssh"
guest true
""",
                    setup,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertIn("signet-demo: guest command timed out", result.stderr)

    def test_guest_preserves_command_failure_and_bounds_transfers(self):
        result = self.functions("""
timeout() { return 7; }
guest true
""")
        self.assertEqual(result.returncode, 7)
        self.assertNotIn("timed out", result.stderr)
        result = self.functions("""
guest() { printf '%s\\n' "$*" >&2; return 124; }
fetch /tmp/source "$WORK/destination"
""")
        self.assertEqual(result.returncode, 124)
        self.assertIn("cat /tmp/source", result.stderr)

    def test_legacy_reference_heading_matches_master(self):
        result = self.functions("""
EFI=()
reference() { : > "$WORK/eventlog"; : > "$1"; }
step_reference
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "== reference: replay a boot's event log into PCR 8, 9 and 10\n",
            result.stdout,
        )

    def test_tamper_rejection_requires_exact_status_and_phase_diagnostic(self):
        software = "PCR 9 differs from the release reference"
        firmware = "the firmware PCR 4 prediction does not match the quoted PCR digest"
        for expected in (software, firmware):
            for actual in (
                expected,
                "the quote answers a different nonce",
                "signature does not verify",
                firmware if expected == software else software,
                expected + " extra",
                "",
            ):
                for status in (0, 1, 2, 124):
                    with self.subTest(expected=expected, actual=actual, status=status):
                        diagnostic = "verdict: FAIL, " + actual
                        result = self.functions(
                            "guest() { :; }\nVERIFY=local_verifier\n"
                            + "local_verifier() { printf '%s\\n' " + shlex.quote(diagnostic)
                            + " >&2; return " + str(status) + "; }\n"
                            + "reject_quote " + shlex.quote(expected) + "\n"
                        )
                        self.assertEqual(
                            result.returncode == 0,
                            status == 1 and actual == expected,
                            result.stdout + result.stderr,
                        )
                        self.assertIn(diagnostic, result.stderr)

    def test_rejection_uses_only_local_verifier_diagnostic(self):
        phases = (
            "PCR 9 differs from the release reference",
            "the firmware PCR 4 prediction does not match the quoted PCR digest",
        )
        for expected in phases:
            for local in (expected, "the quote answers a different nonce", "signature does not verify"):
                for acquisition_status in (0, 1):
                    with self.subTest(expected=expected, local=local, acquisition_status=acquisition_status):
                        result = self.functions(
                            "guest() { printf '%s\\n' "
                            + shlex.quote("verdict: FAIL, " + expected)
                            + f" >&2; return {acquisition_status}; }}\n"
                            + "VERIFY=local_verifier\nlocal_verifier() { "
                            + "printf '%s\\n' " + shlex.quote("verdict: FAIL, " + local)
                            + " >&2; return 1; }\nreject_quote " + shlex.quote(expected)
                        )
                        self.assertEqual(
                            result.returncode == 0,
                            acquisition_status == 0 and local == expected,
                            result.stdout + result.stderr,
                        )
                        self.assertIn("verdict: FAIL, " + expected, result.stderr)

    def test_firmware_trial_rejects_any_software_pcr_change(self):
        body = """
VM="$WORK"
QNX_SDP="$WORK"
bash() { :; }
python3() { :; }
boot() { :; }
guest() { :; }
fetch() { cp "$WORK/pcr11" "$2"; }
reference() {
    case "$1" in
    *tampered*) cp "$WORK/candidate" "$1" ;;
    *) cp "$WORK/reference-orig.pcrs" "$1" ;;
    esac
}
reject_quote() { printf 'quote-rejected: %s\\n' "$1"; }
gate_closed() { echo gate-closed; }
gate_open() { :; }
step_boot_window() { :; }
quote() { :; }
step_firmware
"""
        for changed in (None, 32, 64, 96, 128):

            def setup(root):
                (root / "qnxsdp-env.sh").write_text(":\n")
                original = bytes(range(128))
                candidate = bytearray(original)
                candidate[0] ^= 1
                if changed is not None and changed < 128:
                    candidate[changed] ^= 1
                (root / "reference-orig.pcrs").write_bytes(original)
                (root / "candidate").write_bytes(candidate)
                (root / "pcr11").write_bytes(bytes([changed == 128]) + bytes(31))

            with self.subTest(changed=changed):
                result = self.functions(body, setup)
                self.assertEqual(result.returncode == 0, changed is None, result.stderr)
                self.assertEqual("gate-closed" in result.stdout, changed is None)
                if changed is None:
                    self.assertIn(
                        "quote-rejected: the firmware PCR 4 prediction does not match the quoted PCR digest\n",
                        result.stdout,
                    )

    def test_capture_is_opt_in_and_never_overwrites(self):
        body = """
guest() { :; }
fetch() { printf 'live %s\n' "$1" > "$2"; }
mkdir -p "$VM/output"
for f in ak.pem reference-orig.pcrs key.fingerprint nonce.hex quote.msg quote.sig quote-eventlog; do
    printf '%s\n' "$f" > "$WORK/$f"
done
printf 'serial\n' > "$VM/output/serial.log"
capture genuine
test ! -e "$WORK/captures"
SIGNET_CAPTURE_DIR=$WORK/captures
capture genuine
ls "$WORK/captures/genuine"
cat "$WORK/captures/genuine/pcrs.bin" "$WORK/captures/genuine/quote.msg"
if capture genuine; then echo overwrote; fi
"""
        result = self.functions(body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.split("captured genuine in ")[1].splitlines()[1:],
            sorted(
                "ak.pem reference-orig.pcrs key.fingerprint nonce.hex quote.msg "
                "quote.sig quote-eventlog serial.log pcrs.bin".split()
            )
            + ["live /tmp/signet-pcrs.bin", "quote.msg"],
        )
        self.assertNotIn("overwrote", result.stdout)

    def test_extra_genuine_boot_only_when_capturing(self):
        body = """
for step in build reference provision quote genuine tamper restore; do
    eval "step_$step() { printf '%s ' $step; }"
done
all; echo
SIGNET_CAPTURE_DIR=$WORK/captures
all; echo
"""
        result = self.functions(body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "build reference provision quote tamper restore ",
                "build reference provision quote genuine tamper restore ",
            ],
        )

    def test_gate_retains_master_output_and_controller_check(self):
        result = self.functions("""
VM="$WORK"
mkdir -p "$VM/output"
printf '%s\\r\\n' 'signet-gate: key stays sealed: measurements do not match the sealed policy; not starting signet-controller' > "$VM/output/serial.log"
gate_closed
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("signet-gate refused on the tampered boot\n", result.stdout)
        self.assertIn("no controller armed", result.stdout)

    def test_gate_rejects_tool_failure_or_incomplete_policy_refusal(self):
        for message in (
            "signet-gate: key stays sealed",
            "signet-gate: TPM call failed; not starting signet-controller",
            "signet-gate: key stays sealed: measurements do not match the sealed policy; not starting signet-controller extra",
        ):
            with self.subTest(message=message):
                result = self.functions(
                    """
VM="$WORK"
mkdir -p "$VM/output"
printf '%s\\n' "$SIGNET_TEST_GATE_MESSAGE" > "$VM/output/serial.log"
gate_closed
""".replace("$SIGNET_TEST_GATE_MESSAGE", message)
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("signet-gate refused", result.stdout)

    def test_arm_mode_is_in_usage_and_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = dict(
                os.environ,
                SIGNET_VM=str(root / "vm"),
                SIGNET_PORT="2232",
                SIGNET_WORK=str(root / "work"),
            )
            result = subprocess.run(
                ["bash", str(REPO / "host/demo.sh"), "invalid"],
                env=env,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("aarch64", result.stderr)
        self.assertNotIn("blocked", result.stderr)
        header = (REPO / "host/demo.sh").read_text().split("set -euo pipefail")[0]
        self.assertIn("aarch64 chain", header)
        self.assertIn("raw loading by default", header)
        self.assertIn("SIGNET_BOOT_MODE=uefi", header)
        self.assertNotIn("blocked", header)

    def test_tamper_keeps_master_byte_difference_output(self):
        def setup(root):
            (root / "reference-orig.pcrs").write_bytes(bytes(96))

        result = self.functions(
            """
guest() { :; }
boot() { :; }
reference() { printf x > "$1"; : > "$WORK/eventlog"; }
reject_quote() { printf 'quote-rejected: %s\\n' "$1"; }
gate_closed() { :; }
step_tamper
""",
            setup,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "the tampered and release references differ in 1 bytes\n", result.stdout
        )
        self.assertIn(
            "quote-rejected: PCR 9 differs from the release reference\n", result.stdout
        )

    def test_boot_disk_has_explicit_bootindex(self):
        source = (REPO / "host/run-vm.sh").read_text().split("\nmkdir -p tpm\n")[0]
        for arch, mode, device in (
            ("x86_64", "bios", "ide-hd"),
            ("x86_64", "uefi", "ide-hd"),
            ("aarch64le", "uefi", "virtio-blk-device"),
            ("aarch64le", "raw", "virtio-blk-device"),
        ):
            with (
                self.subTest(arch=arch, mode=mode),
                tempfile.TemporaryDirectory() as tmp,
            ):
                env = dict(
                    os.environ,
                    SIGNET_VM=tmp,
                    SIGNET_PORT="2232",
                    SIGNET_WORK=str(Path(tmp) / "work"),
                    SIGNET_ARCH=arch,
                    SIGNET_BOOT_MODE=mode,
                    SIGNET_TPM_IF="tis",
                )
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        "cp() { :; }\n"
                        + source
                        + '\nprintf "%s\\n" "${disk[@]}" "${machine[@]}" "${firmware[@]}"',
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "file=output/disk-qemu.vmdk,if=none,id=drv0\n", result.stdout
                )
                self.assertIn(f"{device},drive=drv0,bootindex=1\n", result.stdout)
                if arch == "aarch64le":
                    self.assertIn("virt-4.2", result.stdout)
                    if mode == "uefi":
                        self.assertIn("virt-4.2,acpi=off", result.stdout)
                        self.assertIn("AAVMF_CODE.secboot.fd", result.stdout)
                        self.assertNotIn("does not boot", result.stderr)
                if mode == "raw":
                    self.assertIn("-kernel\noutput/ifs.bin\n", result.stdout)
                    self.assertNotIn("pflash", result.stdout)

    def test_arm_runner_defaults_to_raw_loading(self):
        source = (REPO / "host/run-vm.sh").read_text().split("\nmkdir -p tpm\n")[0]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(
                os.environ,
                SIGNET_VM=tmp,
                SIGNET_PORT="2233",
                SIGNET_WORK=str(Path(tmp) / "work"),
                SIGNET_ARCH="aarch64le",
                SIGNET_TPM_IF="tis",
            )
            env.pop("SIGNET_BOOT_MODE", None)
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    source + '\nprintf "%s\\n" "$BOOT_MODE" "${firmware[@]}"',
                ],
                env=env,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("raw\n-kernel\noutput/ifs.bin\n", result.stdout)
        self.assertNotIn("pflash", result.stdout)

    def test_firmware_root_preserves_explicit_arm_architecture(self):
        source = (REPO / "host/demo.sh").read_text().split("\nguest() {")[0]
        for arch in ("x86_64", "aarch64le"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                env = dict(
                    os.environ,
                    SIGNET_VM=tmp,
                    SIGNET_PORT="2233",
                    SIGNET_WORK=tmp,
                    SIGNET_ARCH=arch,
                )
                result = subprocess.run(
                    [
                        "bash", "-c", source
                        + '\nprintf "%s %s %s %s\\n" "$ARCH" "$BOOT_MODE" "$PCRS" "${#EFI[@]}"',
                        str(REPO / "host/demo.sh"), "firmware-root",
                    ],
                    env=env, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"{arch} uefi sha256:4,8,9,10 2\n")


if __name__ == "__main__":
    unittest.main()

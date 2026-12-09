# Building and running Signet

Everything below runs on one Linux host (WSL2 with Ubuntu 24.04 was used). The guest is
QEMU; no TPM hardware is involved. Commands are written for a bash shell inside WSL.

## 1. Prerequisites

| Item | Why |
|---|---|
| QNX SDP 8.0 at `~/qnx800` (8.0.0 + patchsets) | `qcc`, `mkqnximage`, the TCG stack, `tabrm`, `tpm2-tools` |
| `qemu-system-x86_64` with TPM support | runs the guest and exposes the emulated TPM (`-tpmdev emulator`) |
| `swtpm` and `libtpms`, built from their sources (step 2) | the TPM 2.0 implementation behind QEMU |
| an ssh keypair (`~/.ssh/id_ed25519.pub`) | `mkqnximage --ssh-ident` authorises root logins |
| `python3` (3.8 or newer) | `host/signet-verify` |
| GNU coreutils `timeout` | bounds the demo's guest commands and transfers |
| `sgdisk` (`gdisk`) | sets reproducible GPT disk and partition identifiers |
| Git with `archive --mtime`, Linux `ss` and `flock` | source exports, dedicated-port checks and rebuild isolation |
| `openssl` (only if Python's `cryptography` is absent) | signature fallback in the verifier |

The QNX SDP is a free download, but the licence is accepted by a person, not by a script:
create a myQNX account, accept the non-commercial licence, install the SDP, then source it:

```bash
. ~/qnx800/qnxsdp-env.sh
```

## 2. Build the software TPM

Build libtpms and swtpm 0.10.2 from their upstream sources, without root:

```bash
bash host/build-swtpm.sh
~/signet-tools/prefix/bin/swtpm --version     # 0.10.2
```

This Ubuntu 24.04 script needs `gcc`, `g++`, `make`, `git`, `python3`, `pkg-config`,
`apt-get` and `dpkg-deb` already available. It downloads development packages and autotools
with `apt-get download` and unpacks them into a private directory; it never installs system
packages or invokes sudo. The configured Ubuntu apt sources must be reachable.

Each invocation creates fresh source and dependency directories under
`~/signet-tools/build.XXXXXX`, then installs into `~/signet-tools/prefix`. Keep the build
directory: the installed programs find its private shared libraries through their runtime
library paths. Debian's autotools contain absolute paths for their data files and helper
programs; the script relocates those paths as well as setting `PATH`.

Both upstream `v0.10.2` tags are checked against exact commits before the build:
[libtpms `03ff248`](https://github.com/stefanberger/libtpms/commit/03ff2481e133540be3b3ffe3daa1483d2a73d967)
and [swtpm `32b5a05`](https://github.com/stefanberger/swtpm/commit/32b5a0575991a73398de9749d63cafd847008af2).
libtpms is built first so swtpm finds its pkg-config file. The build includes OpenSSL and
GnuTLS, disables CUSE, SELinux and seccomp integration, and disables swtpm's optional test
suite dependencies. `host/demo.sh all` exercises the resulting TPM with the QNX guest.

To build into a new prefix and use it for the demonstration:

```bash
SIGNET_TOOLS=$HOME/signet-tools-new bash host/build-swtpm.sh
SIGNET_SWTPM=$HOME/signet-tools-new/prefix/bin/swtpm bash host/demo.sh all
```

`SIGNET_TOOLS` chooses the whole private tools directory. `SIGNET_SWTPM` tells
`host/run-vm.sh` which installed binary to run; no shell setup is needed to use it.

## 3. Cross-build the QNX parts

```bash
. ~/qnx800/qnxsdp-env.sh
make
```

This writes into `build/x86_64/` (gitignored): `devc-tpm`, `tpmprobe`, `libtss2-tcti-device.so.0`,
`signet-measure`, `signet-tpm`, `signet-controller`.
The image installs `signet-tpm` in the IFS as `/proc/boot/signet-tpm`, so PCR 8 covers
the bounded tool runner without changing the legacy measurement manifest.
`make ARCH=aarch64le` selects `qcc -Vgcc_ntoaarch64le` and writes into
`build/aarch64le/`; `make ARCH=x86_64` selects the default architecture explicitly.

The image inputs are stripped release binaries. Their matching debug ELFs remain in
`build/$ARCH/debug/`, identified by build ID, and are not copied into the image.
Compilation maps host paths, enables `_FORTIFY_SOURCE=2`, and links a non-executable
stack. The ARM EFI wrapper keeps its separate debug ELF at `$SIGNET_VM/debug/arm-uefi.debug`.

### Rebuild and compare

Use a stopped VM allocation and an unused SSH port. The checker exports the same Git
tree into two different directory depths, builds and boots each in private VM state,
then compares every Signet binary and debug ELF, the boot application and its predicted PCR
reference. It also checks Signet binaries and debug ELFs for build-host paths.

```bash
export SIGNET_VM=$HOME/vm-signet-repro SIGNET_PORT=2232
export SIGNET_WORK=$HOME/signet-repro
bash host/repro-check.sh
```

The default is x86_64 UEFI; for ARM use the settings below with `SIGNET_BOOT_MODE=uefi`.
`SOURCE_DATE_EPOCH` defaults to `946684800`; an optional revision selects another release
tree carrying these build scripts. Writable data partitions contain per-image account
state and filesystem metadata, so their complete bytes are outside this comparison.

## 4. Build and boot the image

```bash
bash image/build-image.sh            # builds ~/vm-signet with mkqnximage
bash host/run-vm.sh                  # boots it with swtpm attached, ssh on 2226
```

`image/build-image.sh` lists the SDP's TSS libraries, `tabrm`, `tpm2-tools` and the Signet
binaries for `mkqnximage`, and installs the boot snippet that starts the driver,
measurement and the gate, then the broker. `mkqnximage --clean` is used because it otherwise
rebuilds only when its options change, not when the files it copies change. No QNX binary
is ever copied into this repository.

On x86_64 the script applies the Signet security policy by default (`SIGNET_SECPOL=secure`),
which denies root `/dev/tpm0`. Section 5 opens that device as root, so build with
`SIGNET_SECPOL=no bash image/build-image.sh` to follow it as written; see `measurement.md`.

Useful environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `SIGNET_VM` | `~/vm-signet` | where `mkqnximage` builds and QEMU boots |
| `SIGNET_PORT` | `2226` | host port forwarded to the guest's sshd |
| `SIGNET_TPM_IF` | `tis` | `tis` or `crb`, the interface QEMU exposes and the driver drives |
| `SIGNET_SWTPM` | `~/signet-tools/prefix/bin/swtpm` | the software TPM binary |
| `SIGNET_WORK` | `~/signet-demo` | host-side work directory for the demo |
| `SIGNET_ARCH` | `x86_64` | image and runner architecture: `x86_64` or `aarch64le` |
| `SIGNET_BOOT_MODE` | `bios` on x86_64; `raw` on aarch64le | x86_64 supports `bios`/`uefi`; aarch64le defaults to `raw`, with opt-in `uefi` |
| `SIGNET_TPM_BASE` | required on aarch64le | hexadecimal TPM physical MMIO address obtained from the platform |
| `SIGNET_ARM_TOOLS` | `~/aarch64-tools/root` | unpacked rootless QEMU and AAVMF files for aarch64le |

Boot with the other interface:

```bash
bash host/stop-vm.sh
SIGNET_TPM_IF=crb bash host/run-vm.sh
```

For x86_64 UEFI, install firmware at `/usr/share/OVMF/OVMF_CODE_4M.fd` and
`/usr/share/OVMF/OVMF_VARS_4M.fd`, then select `SIGNET_BOOT_MODE=uefi` for both the
image builder and runner. The builder installs `image/snippets/definitions.~99.signet`
into the VM's local snippets. It sets the x86_64 UEFI image link address to 32 MiB,
above the firmware reservation that conflicts with the default fixed address. SDK files
are unchanged. The runner copies fresh firmware variables at each boot and uses KVM when
available, otherwise TCG. The boot disk has `bootindex=1` to pin the boot-option sequence
used by the PCR 4 predictor.

The aarch64 path requires a licensed QNX QEMU `virt` BSP supplying `startup-qemu-virt`.
The runner supports rootless QEMU under TCG, `tpm-tis-device` and a separately allocated
VM directory, with direct kernel loading or an EFI wrapper under AAVMF.
It selects `virt-4.2` to match the SDK's ARM platform configuration.
Obtain the translated physical TPM base from that platform's device tree; the builder
requires it in hexadecimal and generates `devc-tpm -a BASE -i tis`. Do not substitute the
x86_64 address or treat the bus-relative `reg` value as the physical address.

With that BSP installed, run the aarch64 user-space chain through the direct kernel loader:

```bash
export SIGNET_VM=$HOME/vm-signet-arm SIGNET_WORK=$HOME/signet-demo-arm SIGNET_PORT=2226
export SIGNET_ARCH=aarch64le SIGNET_BOOT_MODE=raw SIGNET_TPM_IF=tis
# Set SIGNET_TPM_BASE to the translated hexadecimal base from this platform's device tree.
: "${SIGNET_TPM_BASE:?set the platform TPM physical MMIO base}"
bash host/demo.sh aarch64
bash host/stop-vm.sh
```

Raw mode loads `output/ifs.bin` with QEMU's `-kernel` and initializes the TPM after the
driver, before measuring the PCRs 8,9,10 user-space chain. The `aarch64` alias defaults
to raw mode; UEFI is opt-in. The raw ARM path does not measure the kernel through firmware.

The raw-mode demo runs measured boot, provisioning, quoting, tamper rejection and gate
recovery. For the firmware-root workflow, retain the ARM VM, port, work directory and
TPM base above, then run:

```bash
SIGNET_ARCH=aarch64le bash host/demo.sh firmware-root
bash host/stop-vm.sh
```

The ARM wrapper embeds the complete raw IFS in an unsigned PE application. The runner
uses the secure-capable `AAVMF_CODE.secboot.fd` build with fresh, un-enrolled variables,
and disables ACPI to expose the platform device tree. The wrapper requires EL1 and the
configured QEMU `virt` memory layout. This provides firmware measurement, not Secure Boot
authentication; the raw loader remains the default.

## 5. Check the driver directly

`tpmprobe` speaks raw TPM 2.0 over `/dev/tpm0`, without the TSS, so the driver can be shown
on its own. Root can open `/dev/tpm0` only on an image built with `SIGNET_SECPOL=no`; with the
default x86_64 policy the open fails with `EPERM`, so use the broker commands below instead:

```bash
ssh -p 2226 root@127.0.0.1 tpmprobe
```

It sends `TPM2_Startup`, `TPM2_GetRandom` and three `TPM2_PCR_Read`s (PCRs 0-7, 8-15,
16-23) and prints the result of each.

Through the TSS stack instead:

```bash
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=tabrm signet-tpm tpm2_getrandom 16 | xxd'
# only on an image built with SIGNET_SECPOL=no:
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_getrandom 16 | xxd'
```

On an image built with `SIGNET_SECPOL=no`, Signet uses `device:/dev/tpm0` so boot measurement
and key release have independent TPM access; this is the guest profile default, and a new client can
use `TPM2TOOLS_TCTI=device:/dev/tpm0` or pass `-T device:/dev/tpm0` to `signet-measure`. With the
default x86_64 policy, root's profile selects `tabrm:/dev/tpmrm0` instead. Provisioning and the
gate track and flush their own objects and sessions; measurement and quoting allocate neither. See
`measurement.md` for cleanup limits after an uncatchable kill.
The `tabrm` examples use the broker path for shared clients; see
`measurement.md` for the boot order and runtime measurement access model.
Signet's configuration keeps the broker in the foreground; the boot script starts it
as a background job after the gate.

Keep `/data/signet` enrollment and public ownership receipts with the corresponding
TPM state across updates. Provisioning refuses occupied persistent slots whose public
objects do not match that enrollment. A full `mkqnximage --clean` rebuild replaces
`/data`; use a fresh `SIGNET_VM` directory for a new demonstration instead of pairing
an empty enrollment directory with an old software TPM. If an uncatchable interruption
leaves `/data/signet/provision.lock`, confirm the provisioning process and its tools
have stopped before removing that empty lock directory and retrying.

## 6. Run the demonstration

```bash
bash host/demo.sh all
```

For the virtual firmware root, use a separate VM and artifact directory:

```bash
SIGNET_VM=$HOME/vm-signet-uefi SIGNET_WORK=$HOME/signet-demo-uefi SIGNET_PORT=2226 \
    bash host/demo.sh firmware-root
SIGNET_VM=$HOME/vm-signet-uefi SIGNET_PORT=2226 bash host/stop-vm.sh
```

This selects x86_64 UEFI by default, quotes PCRs 4,8,9,10, seals to 4,8,9,10,11, and adds a kernel-byte
flip/restore trial after the binary tamper trial. The byte is ELF header padding inside
`procnto-smp-instr`, excluded from PCR 8. The trial requires unchanged PCRs 8-10 and
a changed PCR 4, then checks verifier rejection and gate refusal. Keep the host-held
`release.efi` immutable across these trials; it is the verifier's release input, not a file fetched
from the challenged guest. Enroll the AK on a trusted initial boot. The demo's AK
transfer alone does not authenticate a device independently.

Steps, each also runnable on its own:

| Step | What happens |
|---|---|
| `build` | cross-build, image, boot |
| `reference` | replay this boot's event log into the reference PCR file |
| `provision` | create the attestation key and seal a key to those PCRs |
| `quote` | fresh nonce, quote from the guest, verification on the host |
| `tamper` | append one byte to a measured binary, reboot, watch both checks refuse |
| `restore` | restore the byte, reboot, watch both checks pass again |
| `firmware-root` | UEFI: complete demo plus a kernel-byte flip proving PCR 4 alone, and exact restoration; defaults to x86_64, preserving explicit aarch64le |
| `aarch64` | user-space-chain demo under TCG, using raw boot by default |

Artifacts (event logs, quotes, reference PCR file, AK) are left in `$SIGNET_WORK`.
The demo bounds guest commands and transfers; provisioning has a longer overall limit,
while each TPM tool call retains its own watchdog.

For manual firmware references, read `sha256:4,8,9,10` with `signet-tpm tpm2_pcrread -o`,
then pass `--efi release.efi` to both `host/signet-verify reference` and `verify`. Add
`--log-format 2` to both for logs written by this release's `signet-measure` (the demo
scripts do).
The reference command requires `--pcrs` in this mode and compares independently predicted
PCR 4 with the guest's report. Default firmware references contain 128 bytes in PCR order
4,8,9,10; default legacy references contain 96 bytes in order 8,9,10 and omit `--efi`.
Other contiguous legacy selections start at PCR 8, so 128 bytes without `--efi` retain
the previous release's PCR 8-11 meaning. For sparse selections from PCRs 8-15, pass the
same explicit `--pcrs-selection` to both commands; include PCR 4 only with `--efi`.
The verifier requires the exact matching SHA-256 quote selection. Prediction supports the
successful boot profile and strict unsigned contiguous PE32+ layout described in
`measurement.md`.

## 7. When something does not work

- **`ERROR: Could not load tcti, got: "tabrm"`** — the guest's TCTI lookup builds the Linux
  name `libtss2-tcti-tabrm.so.0`, while the SDP ships the same library as
  `libtcti_tabrm.so.1`. `image/build-image.sh` installs it under both names. If you test a
  custom image, check `ls /system/lib/libtss2-tcti-tabrm.so.0`.
- **`tabrm` starts and clients still fail** — `tabrm`'s default config name is relative to
  the current directory. Start it as `tabrm -C /system/etc/tabrm.cfg`; its TCTI module must
  be `libtss2-tcti-device.so.0` with the config string `/dev/tpm0`, as in
  `image/etc/tabrm.cfg`.
- **Choosing a TCTI path** — Signet workflows use `device:/dev/tpm0`; shared clients
  can explicitly select `TPM2TOOLS_TCTI=tabrm`. See `measurement.md` for runtime access.
- **A change to a file in the guest disappears after a restart** — stopping QEMU with a
  signal drops whatever the guest has not flushed. `host/stop-vm.sh` asks the guest to
  `sync` first; do the same before any reboot of your own.
- **`signet-gate: no sealed key`** — the key has not been provisioned yet. Run the
  `provision` step; until then the gate refuses, which is the intended fail-closed state.
- **`signet-gate: key stays sealed`** — the measured PCRs differ from the ones the key was
  sealed to. That is the tamper case, or a reference file built from a different image.
- **The verifier says the log does not replay** — the event log and the quote must come from
  the same boot; `/dev/shmem` is cleared on every boot, so fetch both each time.
- **`cryptography` is missing on the host** — `host/signet-verify` falls back to
  `openssl dgst -sha256 -verify`; install `openssl` if that is missing too.

## 8. Repository layout

```
src/devc-tpm/      the TPM driver: resource manager, TIS and CRB
src/tcti/          libtss2-tcti-device.so.0
src/measure/       signet-measure
src/broker/        signet-tpm, the bounded tool runner
src/controller/    signet-controller, the application the gate protects
src/tpmprobe/      driver test without the TSS
vdev/vdev-tpm-tis/  the Hypervisor `vdev` that presents a TPM 2.0 TIS page to a guest (see VTPM.md)
vtpmd/             the in-host TPM daemon (libtpms) with sealed state, and its build script
image/             mkqnximage build script, boot snippet, manifest, guest tools
host/              QEMU control, swtpm build, demo, verifier, evidence tools
docs/              build notes, measurement design, evidence guide, codelab
tests/             host test suite and a native stack-permissions check
markdown/          the two codelabs (measured boot, hypervisor vTPM vdev)
```

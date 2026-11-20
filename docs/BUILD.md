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

This writes into `build/` (gitignored): `devc-tpm`, `tpmprobe`, `libtss2-tcti-device.so.0`,
`signet-measure`, `signet-controller`.

## 4. Build and boot the image

```bash
bash image/build-image.sh            # builds ~/vm-signet with mkqnximage
bash host/run-vm.sh                  # boots it with swtpm attached, ssh on 2226
```

`image/build-image.sh` lists the SDP's TSS libraries, `tabrm`, `tpm2-tools` and the Signet
binaries for `mkqnximage`, and installs the boot snippet that starts the driver, the broker,
measurement and the gate. `mkqnximage --clean` is used because it otherwise rebuilds only
when its options change, not when the files it copies change. No QNX binary is ever copied
into this repository.

Useful environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `SIGNET_VM` | `~/vm-signet` | where `mkqnximage` builds and QEMU boots |
| `SIGNET_PORT` | `2226` | host port forwarded to the guest's sshd |
| `SIGNET_TPM_IF` | `tis` | `tis` or `crb`, the interface QEMU exposes and the driver drives |
| `SIGNET_SWTPM` | `~/signet-tools/prefix/bin/swtpm` | the software TPM binary |
| `SIGNET_WORK` | `~/signet-demo` | host-side work directory for the demo |

Boot with the other interface:

```bash
bash host/stop-vm.sh
SIGNET_TPM_IF=crb bash host/run-vm.sh
```

## 5. Check the driver directly

`tpmprobe` speaks raw TPM 2.0 over `/dev/tpm0`, without the TSS, so the driver can be shown
on its own:

```bash
ssh -p 2226 root@127.0.0.1 tpmprobe
```

It sends `TPM2_Startup`, `TPM2_GetRandom` and three `TPM2_PCR_Read`s (PCRs 0-7, 8-15,
16-23) and prints the result of each.

Through the TSS stack instead:

```bash
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=tabrm tpm2_getrandom 16 | xxd'
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 tpm2_getrandom 16 | xxd'
```

The first goes through `tabrm`; the second bypasses the broker and talks to the driver
through the TCTI directly.

## 6. Run the demonstration

```bash
bash host/demo.sh all
```

Steps, each also runnable on its own:

| Step | What happens |
|---|---|
| `build` | cross-build, image, boot |
| `reference` | replay this boot's event log into the reference PCR file |
| `provision` | create the attestation key and seal a key to those PCRs |
| `quote` | fresh nonce, quote from the guest, verification on the host |
| `tamper` | append one byte to a measured binary, reboot, watch both checks refuse |
| `restore` | restore the byte, reboot, watch both checks pass again |

Artifacts (event logs, quotes, reference PCR file, AK) are left in `$SIGNET_WORK`.

## 7. When something does not work

- **`ERROR: Could not load tcti, got: "tabrm"`** — the guest's TCTI lookup builds the Linux
  name `libtss2-tcti-tabrm.so.0`, while the SDP ships the same library as
  `libtcti_tabrm.so.1`. `image/build-image.sh` installs it under both names. If you test a
  custom image, check `ls /system/lib/libtss2-tcti-tabrm.so.0`.
- **`tabrm` starts and clients still fail** — `tabrm`'s default config name is relative to
  the current directory. Start it as `tabrm -C /system/etc/tabrm.cfg`; its TCTI module must
  be `libtss2-tcti-device.so.0` with the config string `/dev/tpm0`, as in
  `image/etc/tabrm.cfg`.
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
src/controller/    signet-controller, the application the gate protects
src/tpmprobe/      driver test without the TSS
image/             mkqnximage build script, boot snippet, manifest, guest tools
host/              QEMU control, swtpm build, demo, verifier
docs/              build notes, measurement design, codelab
```

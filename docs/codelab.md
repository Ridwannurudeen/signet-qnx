# Codelab: TPM 2.0 on QNX 8.0, from the driver to a sealed secret

You will end with a QNX 8.0 guest that measures what it boots, proves that measurement to a
verifier outside the machine, and keeps a secret sealed unless the measurement is the one the
release was built with. Every step runs in QEMU with a software TPM; no TPM hardware is
needed.

The repository is the answer key: each step names the file that implements it, and every
command is ready to run.

Steps 1-2 are setup; steps 3-10 are the lab. Run the commands in a bash shell on the
host, from the repository root. Commands sent through ssh run on the guest. Keep the same
host shell open so the lab directory stays set.

This lab uses the default x86_64 BIOS path. It quotes PCRs 8,9,10 and seals to 8,9,10,11,
where PCR 11 is the gate's boot-window register. Its kernel image is outside
that user-space measurement chain. The x86_64 UEFI follow-on at the end adds firmware's
measurement of the kernel and complete IFS into PCR 4.

---

## Step 0. What you need

- Ubuntu 24.04 (WSL2 is fine), `qemu-system-x86_64`, `python3`, `openssl`, `git`.
- The QNX SDP 8.0 installed at `~/qnx800` (free download from QNX; the licence is accepted
  by a person).
- An ssh keypair: `~/.ssh/id_ed25519.pub`.

```bash
. ~/qnx800/qnxsdp-env.sh
LAB=$(mktemp -d "$HOME/signet-codelab.XXXXXX")
```

## Step 1. Give QEMU a TPM

A TPM 2.0 is a chip with a command interface at a fixed physical address and a small
protocol. QEMU can emulate the interface and hand the actual TPM work to `swtpm`.

Build the pinned libtpms and swtpm sources into a private prefix, without root (the
prerequisites and script are in `docs/BUILD.md`, step 2):

```bash
bash host/build-swtpm.sh
~/signet-tools/prefix/bin/swtpm --version
```

> **Why from source?** Ubuntu packages [libtpms](https://packages.ubuntu.com/noble/libtpms0)
> and [swtpm](https://packages.ubuntu.com/en/noble/swtpm), but this lab pins both upstream
> projects to 0.10.2. Build libtpms first, then swtpm against it. The script unpacks its
> build dependencies into a private directory; it does not install system packages.

QEMU needs three things (`host/run-vm.sh`): a `swtpm` process listening on a unix socket, a
`-chardev socket` pointing at it, and `-tpmdev emulator` plus `-device tpm-tis` (or
`tpm-crb`) to expose it as the PC Client TPM at `0xFED40000`.

## Step 2. Build the guest

```bash
make
SIGNET_SECPOL=no bash image/build-image.sh
bash host/run-vm.sh
```

`make` cross-compiles the QNX binaries with `qcc -Vgcc_ntox86_64` into `build/x86_64/`.
`image/build-image.sh` copies them, plus the SDP's TCG stack, into a `mkqnximage` image.
The tool runner `signet-tpm` lives in the IFS at `/proc/boot/signet-tpm`, which PCR 8
measures.

On x86_64, `build-image.sh` enforces the Signet security policy by default. Root is then
denied `/dev/tpm0`, and shared clients use `tabrm:/dev/tpmrm0`. The commands below that
read the TPM as root through `device:/dev/tpm0` were written for an image without a
policy, so the build above sets `SIGNET_SECPOL=no`. Leave it out to get the default
policy image.

Check what the boot did:

```bash
ssh -p 2226 root@127.0.0.1 'ls -l /dev/tpm0 /dev/tpmrm0'
ssh -p 2226 root@127.0.0.1 'cat /dev/shmem/signet-eventlog | head'
```

`/dev/tpm0` is Signet's driver, `/dev/tpmrm0` is the SDP broker sitting on top of it, and
the event log is the list of files measured during this boot.

## Step 3. Talk to the TPM with no software stack at all

The TPM command interface is a set of memory-mapped registers. On the TIS interface:

| Offset | Register | Use |
|---|---|---|
| `0x00` | ACCESS | request and release the locality |
| `0x18` | STS | status: `commandReady`, `go`, `dataAvail`, `expect`, burst count |
| `0x24` | DATA_FIFO | write the command bytes, read the response bytes |
| `0xF00` | DID_VID | device and vendor id; all-ones means "no TPM here" |

A command is a 10-byte header (`tag`, `size`, `commandCode`) followed by its parameters:

```
80 01              TPM_ST_NO_SESSIONS
00 00 00 0c        size = 12
00 00 01 7b        TPM_CC_GetRandom
00 10              bytesRequested = 16
```

`src/tpmprobe/tpmprobe.c` sends exactly that, plus `TPM2_Startup` and `TPM2_PCR_Read`, with
no libraries at all:

```bash
ssh -p 2226 root@127.0.0.1 tpmprobe
```

You should see `TPM2_Startup: already started by firmware` (SeaBIOS starts the TPM before
QNX), a random value, and the PCR values for 0-7, 8-15 and 16-23.

> **Why polling?** This driver waits for command completion by polling, so it needs no
> interrupt setup. `src/devc-tpm/tis.c` polls `STS` with explicit timeouts. The same file shows
> the FIFO burst protocol: write up to `burstCount` bytes, wait for `expect` to reflect
> whether more is wanted, then set `go`.

## Step 4. Put the TPM behind a resource manager

`src/devc-tpm/main.c` registers `/dev/tpm0` as a QNX resource manager and implements the
contract every TPM stack expects:

- `write()` carries one whole command and runs it inside the call;
- `read()` returns the response, and may be called more than once for a partial read;
- a second `write()` before the response is consumed fails with `EBUSY`;
- the single dispatch thread serialises clients.

The driver supports both PC Client interfaces. `-i tis` and `-i crb` force one; with neither,
it reads the interface id register. The CRB path maps the command and response buffers the
TPM publishes in its control area, which is why `src/devc-tpm/crb.c` maps two extra regions.

Try both interfaces explicitly:

```bash
bash host/stop-vm.sh
SIGNET_TPM_IF=tis bash host/run-vm.sh
ssh -p 2226 root@127.0.0.1 tpmprobe
bash host/stop-vm.sh
SIGNET_TPM_IF=crb bash host/run-vm.sh
ssh -p 2226 root@127.0.0.1 tpmprobe
```

Both probes should show the same successful command types; random bytes differ.

## Step 5. Teach the TSS to reach the device

The SDP ships the TSS (`libtss2-esys`, `libtss2-tctildr`), `tabrm` and `tpm2-tools`, but no
TCTI that can talk to a TPM device. Without Signet's device TCTI and its `tabrm`
library alias, the tools have no TCTI to load for `TPM2TOOLS_TCTI=device:/dev/tpm0`
or `TPM2TOOLS_TCTI=tabrm`, so nothing reaches the TPM even when `/dev/tpm0` exists.

`src/tcti/tcti-device.c` is that missing piece: a standard TCTI (transmit/receive/finalize,
`Tss2_Tcti_Info`, the same `device:/dev/tpm0` config string Linux uses). It reads the 10-byte
response header first to learn the response size, then the rest, which is what makes it work
against a character device that returns one response at a time.

Two ways to use it:

```bash
# the default direct-device path
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_getrandom 16 | xxd'

# the optional SDP broker path for shared clients
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=tabrm signet-tpm tpm2_getrandom 16 | xxd'
```

> **The one trap in this step.** `tabrm` looks for its TCTI module and its config by name:
> `libtabrm_tcti_mod.so` and `tabrm.cfg` by default, neither of which the SDP ships. The
> boot script passes `-C /system/etc/tabrm.cfg`, and that file names Signet's TCTI:
>
> ```json
> "tcti_module_name": "libtss2-tcti-device.so.0",
> "tcti_mod_config": "/dev/tpm0"
> ```
>
> On the client side, `tctildr` translates the name `tabrm` into
> `libtss2-tcti-tabrm.so.0`, while the SDP ships the same library as `libtcti_tabrm.so.1`.
> `image/build-image.sh` installs it under both names.

Signet uses `device:/dev/tpm0` so boot measurement and key release have independent TPM
access. Provisioning and the gate track and flush their own sessions and transient
objects; measurement and quoting allocate neither. An uncatchable kill between
allocation and recording a handle can require manual recovery. The optional `tabrm`
path provides session and transient-object management for shared
clients. See `docs/measurement.md` for the boot order and runtime access model.

## Step 6. Measure the boot

The measurement manifest is `/system/etc/signet/measure.list`:

```
8  /proc/boot
9  /system/bin/devc-tpm
...
10 /system/etc/signet/measure.list
```

For each file, `src/measure/signet-measure.c` hashes the bytes and extends the PCR with a
digest that also binds the file's path:

```
PCR_new = SHA256(PCR_old || SHA256("signet-file-v1" 0x00 path 0x00 SHA256(file)))
```

and appends `<pcr> <digest> <path>` to `/dev/shmem/signet-eventlog`. Look at it:

```bash
ssh -p 2226 root@127.0.0.1 'head /dev/shmem/signet-eventlog'
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread sha256:8,9,10'
```

With no other TPM clients running, run the measurement by hand and watch the same PCRs move:

```bash
ssh -p 2226 root@127.0.0.1 'signet-measure /system/etc/signet/measure.list'
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread sha256:8,9,10'
```

**Reboot now, before step 7.** The second run extended PCRs 8-10 again. A reference
from this state would seal the secret to a measurement that no clean boot reproduces.

```bash
bash host/stop-vm.sh
bash host/run-vm.sh
```

This cold boot resets the PCRs and measures once, as a normal boot does.

> **What the exclusion is about.** `/proc/boot/procnto-smp-instr`, the kernel entry, is
> excluded in the manifest. Signet excludes the kernel entry so that Signet's PCR 8 reference
> values stay reproducible, and tests kernel coverage separately on UEFI, where our one-byte
> change moved only PCR 4. On the configured UEFI paths, firmware measures the kernel into
> PCR 4 instead. `docs/measurement.md` says what that leaves uncovered.

## Step 7. Replay the log on the host

The guest's log is not evidence on its own: anyone with root in the guest can write a log.
It becomes evidence when the TPM's signed digest of the PCRs equals the digest the log
produces.

```bash
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread -o /tmp/pcrs.bin sha256:8,9,10'
scp -P 2226 root@127.0.0.1:/dev/shmem/signet-eventlog "$LAB/"
scp -P 2226 root@127.0.0.1:/tmp/pcrs.bin "$LAB/"
python3 host/signet-verify reference --log-format 2 --eventlog "$LAB/signet-eventlog" \
    --pcrs "$LAB/pcrs.bin" -o "$LAB/reference.pcrs"
```

`--log-format 2` pins the replay to the path-bound log format that `signet-measure` writes;
the verifier rejects a log whose header declares another version.

`signet-verify reference` replays the log and refuses to write the file unless the replay
equals what the guest's `tpm2_pcrread` reported. That file is the release reference: the
three 32-byte PCR values this image is supposed to boot into.

## Step 8. Seal a secret to that measurement

```bash
cat "$LAB/reference.pcrs" > "$LAB/seal-reference.pcrs"
head -c 32 /dev/zero >> "$LAB/seal-reference.pcrs"
scp -P 2226 "$LAB/seal-reference.pcrs" root@127.0.0.1:/tmp/signet-reference.pcrs
ssh -p 2226 root@127.0.0.1 'signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov'
scp -P 2226 root@127.0.0.1:/tmp/signet-prov/ak.pem "$LAB/"
```

The script is a short, readable sequence of `tpm2-tools` calls:

1. an ECC P-256 storage key (SRK) in the owner hierarchy, made persistent;
2. an endorsement key and an RSA-2048 attestation key (AK) under it, made persistent;
3. 32 random bytes, sealed to a policy over PCRs 8, 9, 10 and 11 of the reference;
4. `ak.pem` written out, so the verifier outside the machine can check signatures.

PCR 11 is the boot window. The sealing reference is the 96 bytes for PCRs 8, 9 and 10
followed by 32 zero bytes for PCR 11, which is its value until `signet-gate` releases the
key; `signet-provision` refuses a reference without PCR 11 or with a non-zero value there.
The quote in step 9 leaves PCR 11 out.

The policy is the hinge: `tpm2_createpolicy --policy-pcr -l sha256:8,9,10,11 -f seal-reference.pcrs`
turns the reference PCR values into a policy digest, and `tpm2_create -L` binds the sealed
object to it. The TPM will only release the secret to a session that has proved those exact
PCR values.

Now watch the gate use it:

```bash
ssh -p 2226 root@127.0.0.1 'signet-gate signet-controller'
```

`signet-gate` starts a policy session, satisfies it with `tpm2_policypcr`, calls
`tpm2_unseal`, and runs the program with the key. The controller prints the key's
fingerprint, never the key.

## Step 9. Ask for a quote, and verify it from outside

```bash
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/nonce.hex"
scp -P 2226 "$LAB/nonce.hex" root@127.0.0.1:/tmp/nonce.hex
ssh -p 2226 root@127.0.0.1 'signet-quote /tmp/nonce.hex /tmp/quote'
scp -P 2226 root@127.0.0.1:/tmp/quote/quote.msg "$LAB/"
scp -P 2226 root@127.0.0.1:/tmp/quote/quote.sig "$LAB/"
scp -P 2226 root@127.0.0.1:/tmp/quote/eventlog "$LAB/"
python3 host/signet-verify verify --log-format 2 --ak "$LAB/ak.pem" --nonce-file "$LAB/nonce.hex" \
    --quote "$LAB/quote.msg" --sig "$LAB/quote.sig" --eventlog "$LAB/eventlog" \
    --expected "$LAB/reference.pcrs"
```

You should see `verdict: PASS`: the signature is valid, the log replays, and the measured
PCRs match the release reference.

The verifier checks four things, in order, and the order matters:

1. the RSA signature over the `TPMS_ATTEST` structure verifies with the AK's public key;
2. the nonce inside the quote is the one just generated (no replay of an old quote);
3. the log replays to the signed `pcrDigest` (the log describes the PCRs that were signed);
4. those PCRs equal the release reference (this is the release that was provisioned).

## Step 10. Break it, and watch what happens

```bash
ssh -p 2226 root@127.0.0.1 'set -e
cp /system/bin/signet-controller /data/signet-controller.orig
cp /system/bin/signet-controller /system/bin/signet-controller.new
printf x >> /system/bin/signet-controller.new
mv -f /system/bin/signet-controller.new /system/bin/signet-controller
sync'
bash host/stop-vm.sh
bash host/run-vm.sh
```

The temporary copy and rename matter: QNX can refuse writes to a file that has been
executed with `Resource busy`. `set -e` stops the command if the change fails; `sync`
flushes it before QEMU stops.

Keep `reference.pcrs`: it is still the release reference. Replay the tampered boot into a
separate file, so it cannot replace the values the secret was sealed to:

```bash
ssh -p 2226 root@127.0.0.1 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread -o /tmp/pcrs.bin sha256:8,9,10'
scp -P 2226 root@127.0.0.1:/dev/shmem/signet-eventlog "$LAB/"
scp -P 2226 root@127.0.0.1:/tmp/pcrs.bin "$LAB/"
python3 host/signet-verify reference --log-format 2 --eventlog "$LAB/signet-eventlog" \
    --pcrs "$LAB/pcrs.bin" -o "$LAB/tampered.pcrs"
grep 'signet-gate:' ~/vm-signet/output/serial.log
```

The replay passes because the tampered boot's log is internally consistent. The boot log
shows `signet-gate: key stays sealed: measurements do not match the sealed policy;
not starting signet-controller`.

Repeat the commands in step 9. Verification must exit non-zero with `verdict: FAIL, PCR 9
differs from the release reference`. Do not repeat step 8: provisioning now would bind a
new secret to the tampered state.

Restore the original file and reboot:

```bash
ssh -p 2226 root@127.0.0.1 'set -e
cp /data/signet-controller.orig /system/bin/signet-controller.new
mv -f /system/bin/signet-controller.new /system/bin/signet-controller
sync'
bash host/stop-vm.sh
bash host/run-vm.sh
grep 'signet-gate:' ~/vm-signet/output/serial.log
```

The gate now reports `key unsealed; starting signet-controller`. Repeat step 9 again: the
quote verifies with `verdict: PASS` against the same release reference.

`bash host/demo.sh all` runs this whole sequence without you.

## Where to go next

- **Hardware.** The driver speaks the same TIS/CRB protocol a discrete TPM uses; an SPI or
  LPC TPM module would replace the MMIO mapping in `src/devc-tpm/`, not the protocol code.
- **A virtual firmware root.** Run the x86_64 UEFI follow-on below to add PCR 4 coverage
  of the kernel and complete IFS; `docs/measurement.md` explains the remaining boundaries.
- **Policy that survives an update.** Sealing to exact PCR values means every legitimate
  change needs a re-provision. A real deployment would seal to a signing key and authorise
  new measurements with `TPM2_PolicyAuthorize`.
- **More of the TPM.** The same driver carries any command: NV storage for counters, HMAC
  sessions, `TPM2_Certify` for keys, EK certificates for remote identity.

## Follow-on: firmware measures the boot image

With the firmware prerequisites in `BUILD.md`, use a separate VM and work directory:

```bash
SIGNET_VM=$HOME/vm-signet-uefi SIGNET_WORK=$HOME/signet-demo-uefi SIGNET_PORT=2226 \
    bash host/demo.sh firmware-root
SIGNET_VM=$HOME/vm-signet-uefi SIGNET_PORT=2226 bash host/stop-vm.sh
```

This selects x86_64 UEFI, quotes PCRs 4,8,9,10, seals to 4,8,9,10,11, and flips an ELF header padding
byte inside `procnto-smp-instr` in the firmware-measured EFI application. The kernel is
excluded from PCR 8; the trial requires PCRs 8-10 to equal the release and PCR 4 alone to
change before checking rejection and gate refusal. The host predicts PCR 4 from its
immutable release EFI file using the fixed successful boot profile; the changed image
must fail verification and keep the gate shut, and exact restoration must recover both.
Manual `reference` and `verify` calls require `--efi release.efi`; use `sha256:4,8,9,10`
when reading the guest PCRs. Trust the initial AK enrollment and host release inputs.
The root remains virtual because the host controls firmware and the software TPM.

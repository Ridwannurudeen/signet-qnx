# Codelab: TPM 2.0 on QNX 8.0, from the driver to a sealed secret

You will end with a QNX 8.0 guest that measures what it boots, proves that measurement to a
verifier outside the machine, and keeps a secret sealed unless the measurement is the one the
release was built with. Every step runs in QEMU with a software TPM; no TPM hardware is
needed.

The repository is the answer key: each step names the file that implements it, and every
command is the one the demonstration runs.

Time: about an hour on a machine that already has the QNX SDP. Steps 1-2 are setup, 3-9 are
the lab.

---

## Step 0. What you need

- Ubuntu 24.04 (WSL2 is fine), `qemu-system-x86_64`, `python3`, `openssl`, `git`.
- The QNX SDP 8.0 installed at `~/qnx800` (free download from QNX; the licence is accepted
  by a person).
- An ssh keypair: `~/.ssh/id_ed25519.pub`.

```bash
git clone <this repository> signet
cd signet
. ~/qnx800/qnxsdp-env.sh
```

## Step 1. Give QEMU a TPM

A TPM 2.0 is a chip with a command interface at a fixed physical address and a small
protocol. QEMU can emulate the interface and hand the actual TPM work to `swtpm`.

Ubuntu does not package `libtpms`, so build both projects from their own sources into a
private prefix (the commands and their prerequisites are in `docs/BUILD.md`, step 2):

```bash
~/signet-tools/prefix/bin/swtpm --version
```

> **Why from source?** `swtpm` links `libtpms`, which Ubuntu 24.04 does not ship. Build
> `libtpms` first, then `swtpm` against it, both out of tree. If you have root the
> development packages are one `apt-get install`; without it they can be unpacked from their
> `.deb` files into a private directory, which is what this project's host did.

QEMU needs three things (`host/run-vm.sh`): a `swtpm` process listening on a unix socket, a
`-chardev socket` pointing at it, and `-tpmdev emulator` plus `-device tpm-tis` (or
`tpm-crb`) to expose it as the PC Client TPM at `0xFED40000`.

## Step 2. Build the guest

```bash
make
bash image/build-image.sh
bash host/run-vm.sh
```

`make` cross-compiles the QNX binaries with `qcc -Vgcc_ntox86_64` into `build/`.
`image/build-image.sh` copies them, plus the SDP's TCG stack, into a `mkqnximage` image.

Log in:

```bash
ssh -p 2226 root@127.0.0.1
```

Check what the boot did:

```
ls -l /dev/tpm0 /dev/tpmrm0
cat /dev/shmem/signet-eventlog | head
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

```
tpmprobe
```

You should see `TPM2_Startup: already started by firmware` (SeaBIOS starts the TPM before
QNX), a random value, and the PCR values for 0-7, 8-15 and 16-23.

> **Why polling?** QNX 8.0 has no `InterruptAttach()` for drivers, and a TPM command is short
> and rare. `src/devc-tpm/tis.c` polls `STS` with the spec's timeouts. The same file shows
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

Try it over the other interface:

```bash
# on the host
bash host/stop-vm.sh
SIGNET_TPM_IF=crb bash host/run-vm.sh
# on the guest
tpmprobe
```

## Step 5. Teach the TSS to reach the device

The SDP ships the TSS (`libtss2-esys`, `libtss2-tctildr`), `tabrm` and `tpm2-tools`, but no
TCTI that can talk to a TPM device. Without Signet's device TCTI and its `tabrm`
library alias, the SDP's `tpm2_getrandom` (5.2.0) reports `Could not load tcti`
for both `TPM2TOOLS_TCTI=device:/dev/tpm0` and `TPM2TOOLS_TCTI=tabrm`. With the
variable unset, it prints an incomplete loader error and then `Memory fault (core dumped)`.
Those are loader failures even when `/dev/tpm0` exists.

`src/tcti/tcti-device.c` is that missing piece: a standard TCTI (transmit/receive/finalize,
`Tss2_Tcti_Info`, the same `device:/dev/tpm0` config string Linux uses). It reads the 10-byte
response header first to learn the response size, then the rest, which is what makes it work
against a character device that returns one response at a time.

Two ways to use it:

```bash
# straight to the driver, no broker
TPM2TOOLS_TCTI=device:/dev/tpm0 tpm2_getrandom 16 | xxd

# through the SDP's TPM access broker, which is what the boot script uses
TPM2TOOLS_TCTI=tabrm tpm2_getrandom 16 | xxd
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

`tabrm` matters because it is a resource manager: it virtualises PCRs, sessions and
transient objects so several processes can use one TPM without stepping on each other. The
measurement, the provisioning tool and the gate all go through it.

## Step 6. Measure the boot

The measurement manifest is `/system/etc/signet/measure.list`:

```
8  /proc/boot
9  /system/bin/devc-tpm
...
10 /system/etc/signet/measure.list
```

For each file, `src/measure/signet-measure.c` hashes the bytes and extends the PCR:

```
PCR_new = SHA256(PCR_old || SHA256(file))
```

and appends `<pcr> <digest> <path>` to `/dev/shmem/signet-eventlog`. Look at it:

```
head /dev/shmem/signet-eventlog
TPM2TOOLS_TCTI=tabrm tpm2_pcrread sha256:8,9,10
```

Run the measurement by hand and watch the same PCRs move:

```
signet-measure /system/etc/signet/measure.list
TPM2TOOLS_TCTI=tabrm tpm2_pcrread sha256:8,9,10
```

(PCRs only reset at `TPM2_Startup`, so a second run extends on top of the first. Reboot to
get back to a clean state.)

> **What the exclusion is about.** `/proc/boot/procnto-smp-instr` is excluded in the
> manifest. QNX imagefs serves that entry from the running kernel's memory image, not from
> the file on disk: two `cksum` calls in the same boot disagree. A value that changes on
> every read cannot be a measurement. `docs/measurement.md` has the evidence, and says what
> that leaves uncovered.

## Step 7. Replay the log on the host

The guest's log is not evidence on its own: anyone with root in the guest can write a log.
It becomes evidence when the TPM's signed digest of the PCRs equals the digest the log
produces.

```bash
# on the guest
TPM2TOOLS_TCTI=tabrm tpm2_pcrread -o /tmp/pcrs.bin sha256:8,9,10

# on the host
scp -P 2226 root@127.0.0.1:/dev/shmem/signet-eventlog .
scp -P 2226 root@127.0.0.1:/tmp/pcrs.bin .
python3 host/signet-verify reference --eventlog signet-eventlog --pcrs pcrs.bin -o reference.pcrs
```

`signet-verify reference` replays the log and refuses to write the file unless the replay
equals what the guest's `tpm2_pcrread` reported. That file is the release reference: the
three 32-byte PCR values this image is supposed to boot into.

## Step 8. Seal a secret to that measurement

```
signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov   # on the guest
```

The script is a short, readable sequence of `tpm2-tools` calls:

1. an RSA storage key (SRK) in the owner hierarchy, made persistent;
2. an endorsement key and an RSA-2048 attestation key (AK) under it, made persistent;
3. 32 random bytes, sealed to a policy over PCRs 8, 9 and 10 of the reference;
4. `ak.pem` written out, so the verifier outside the machine can check signatures.

The policy is the hinge: `tpm2_createpolicy --policy-pcr -l sha256:8,9,10 -f reference.pcrs`
turns the reference PCR values into a policy digest, and `tpm2_create -L` binds the sealed
object to it. The TPM will only release the secret to a session that has proved those exact
PCR values.

Now watch the gate use it:

```
signet-gate signet-controller
```

`signet-gate` starts a policy session, satisfies it with `tpm2_policypcr`, calls
`tpm2_unseal`, and runs the program with the key. The controller prints the key's
fingerprint, never the key.

## Step 9. Ask for a quote, and verify it from outside

```
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > nonce.hex   # on the host
scp -P 2226 nonce.hex root@127.0.0.1:/tmp/nonce.hex
ssh -p 2226 root@127.0.0.1 'signet-quote /tmp/nonce.hex /tmp/quote'
scp -P 2226 root@127.0.0.1:/tmp/quote/quote.msg .
scp -P 2226 root@127.0.0.1:/tmp/quote/quote.sig .
scp -P 2226 root@127.0.0.1:/tmp/quote/eventlog .
python3 host/signet-verify verify --ak ak.pem --nonce-file nonce.hex \
    --quote quote.msg --sig quote.sig --eventlog eventlog --expected reference.pcrs
```

The verifier checks four things, in order, and the order matters:

1. the RSA signature over the `TPMS_ATTEST` structure verifies with the AK's public key;
2. the nonce inside the quote is the one just generated (no replay of an old quote);
3. the log replays to the signed `pcrDigest` (the log describes the PCRs that were signed);
4. those PCRs equal the release reference (this is the release that was provisioned).

## Step 10. Break it, and watch what happens

```
# on the guest
cp /system/bin/signet-controller /data/signet-controller.orig
printf x >> /system/bin/signet-controller
sync                                  # QEMU drops unflushed writes when it is killed
```

Reboot, then repeat steps 7 and 9 against the original reference:

- the replay still passes on its own, because the tampered boot's log is internally
  consistent;
- verification against the release reference fails, naming PCR 9;
- the boot log shows `signet-gate: key stays sealed: measurements do not match the sealed
  policy; not starting signet-controller`.

Restore the byte, `sync`, reboot: the quote verifies again and the gate starts the
controller.

`bash host/demo.sh all` runs this whole sequence without you.

## Where to go next

- **Hardware.** The driver speaks the same TIS/CRB protocol a discrete TPM uses; an SPI or
  LPC TPM module would replace the MMIO mapping in `src/devc-tpm/`, not the protocol code.
- **A root of trust.** Measure the kernel before it runs. That is startup or firmware work,
  not user space; `docs/measurement.md` explains the boundary.
- **Policy that survives an update.** Sealing to exact PCR values means every legitimate
  change needs a re-provision. A real deployment would seal to a signing key and authorise
  new measurements with `TPM2_PolicyAuthorize`.
- **More of the TPM.** The same driver carries any command: NV storage for counters, HMAC
  sessions, `TPM2_Certify` for keys, EK certificates for remote identity.

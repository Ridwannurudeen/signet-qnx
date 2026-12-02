# Signet: TPM 2.0 on QNX 8.0

A TPM 2.0 driver for QNX 8.0, written as a resource manager, with the rest of a measured
boot around it: the boot image, the code and the configuration are measured into PCRs, a
remote verifier checks a quoted measurement, and a key sealed to those PCRs only unseals
when the measurement still matches the one the release was built with.

Signet is an entry in the QNX Global Hackathon 2026, Low-level Software category. It runs
entirely in QEMU: an x86_64 or aarch64 QNX 8.0 guest with a software TPM 2.0 (swtpm),
using TIS on either architecture or CRB on x86_64. No TPM hardware is needed.

The UEFI paths add a virtual root: firmware measures the release EFI application,
including the kernel and complete IFS, into PCR 4 before QNX starts. The host predicts that
PCR from its own release file, and the quote and seal policy include PCRs 4,8,9,10.
The default BIOS path retains the user-space chain over PCRs 8,9,10.

## The gap it fills

The QNX 8.0 SDP ships more than the research for this project expected: the TCG software
stack (`libtss2-esys`, `libtss2-sys`, `libtss2-mu`, `libtss2-tctildr`), the `tabrm` TPM
access broker, and `tpm2-tools`. What it does not ship is anything that reaches a TPM:
there is no TPM driver and no TCTI that speaks to a TPM device. In an image with the
stock SDP stack, without Signet's device TCTI or its `tabrm` library alias,
the tools have no TCTI to load for `device:/dev/tpm0` or `tabrm`, so no TPM command
reaches the device, even with Signet's driver exposing `/dev/tpm0`.

Signet adds the two missing pieces and a measurement chain on top:

| Piece | File | What it is |
|---|---|---|
| TPM driver | `src/devc-tpm/` → `/dev/tpm0` | Resource manager, TIS (PTP FIFO) and CRB interfaces, polled MMIO |
| TCTI | `src/tcti/tcti-device.c` → `libtss2-tcti-device.so.0` | Standard TCTI so ESYS, tpm2-tools and tabrm can use `/dev/tpm0` |
| Measurement | `src/measure/signet-measure.c` | Hashes the boot image, the code and the config into PCRs 8-10, writes an event log |
| Provisioning | `image/bin/signet-provision` | SRK, attestation key, and a secret sealed to the selected release PCRs |
| Quoting | `image/bin/signet-quote` | Quotes PCRs 4,8,9,10 on UEFI, or 8,9,10 on BIOS and ARM raw boot, over a verifier's nonce |
| Gate | `image/bin/signet-gate` | Unseals the secret; refuses to start the protected program when PCRs differ |
| Application | `src/controller/signet-controller.c` | Stands in for a safety application that must not run on a modified system |
| Verifier | `host/signet-verify` | Runs outside the guest: verifies the quote signature, replays the log, compares with the release |

## Why not port tpm2-tss

The SDP already ships tpm2-tss (ESYS, SYS, MU, tctildr), the `tabrm` access broker and
`tpm2-tools`; re-porting them would duplicate code QNX already maintains and tests. The one
missing piece is the TCTI that reaches a TPM device, so that is the only thing this
repository adds to the stack. Everything above the TCTI is the SDP's own library and tools,
which is also why the demonstration exercises the stack a QNX user would actually have.

## How the pieces fit

```
        QEMU guest (QNX 8.0, x86_64)                     host
  +----------------------------------------+   +---------------------------+
  | signet-controller  <- signet-gate      |   | signet-verify             |
  |        ^ sealed key   (tpm2_unseal)    |   |  - checks the AK signature|
  |        |                               |   |  - replays the event log  |
  | tpm2-tools ----+                       |   |  - compares with reference|
  | signet-measure |                       |   +-------------^-------------+
  |                v                       |                 |
  | TCTI device:/dev/tpm0                  |      quote, signature, log
  |                |                       |                 |
  | libtss2-tcti-device.so.0 (Signet)      |                 |
  |                v                       |                 |
  | devc-tpm  /dev/tpm0  (Signet)          |                 |
  |                |  MMIO 0xFED40000       |                 |
  +----------------|-----------------------+                 |
                   v                                         |
             swtpm, TPM 2.0 (host, unix socket) -------------+
```

Boot order, from `image/snippets/post_start.custom`: `devc-tpm` creates `/dev/tpm0`;
`signet-measure` extends PCRs 8-10; `signet-gate` unseals the controller's key and starts
it, or refuses; then the SDP's `tabrm` broker serves `/dev/tpmrm0` for shared clients.
Signet uses `device:/dev/tpm0` so boot measurement and key release have independent TPM
access.

## What the measurement covers

| PCR | What is measured |
|---|---|
| 4 | On the configured UEFI paths, firmware measures the EFI application containing the kernel and complete IFS |
| 8 | The boot image: every file in `/proc/boot` (startup, drivers, libraries, utilities) |
| 9 | Signet's own code: the driver, the TCTI, measurement, the gate, and the SDP TSS libraries |
| 10 | Configuration and policy: the measurement manifest, the broker config, the boot script |

PCRs 0-7 belong to firmware; Signet never extends them. PCR 4 joins the UEFI quote and
seal policy. PCRs 16-23 are the debug and DRTM ranges.
The event log records one line per measurement, and `host/signet-verify` replays it:
`PCR = SHA256(PCR || digest)`, starting from zero, exactly as the TPM does it.

One exclusion is deliberate and documented: `/proc/boot/procnto-smp-instr`. QNX's imagefs
serves the running kernel's memory image rather than the file on disk, so two reads of the
same boot differ in its data pages and no reproducible hash exists. See
`docs/measurement.md` for evidence and for what this does and does not leave uncovered.

## The demonstration

Two claims, each proved on the guest:

1. A good boot verifies. The host verifies the quote's signature with the attestation key,
   replays the event log, and finds every measured PCR equal to the release reference.
2. A tampered boot does not. One byte appended to a measured binary changes PCR 9; the
   verifier rejects the quote against the reference, and the gate cannot unseal the key, so
   the protected application does not start. Restoring the byte restores both.

`host/demo.sh all` runs both, with three boots, end to end.
`host/demo.sh firmware-root` runs the x86_64 UEFI path and additionally flips one byte
inside `procnto-smp-instr` in the EFI application, requires unchanged PCRs 8-10 and a
changed PCR 4, checks verifier rejection and gate refusal, then restores the exact release
bytes and checks recovery.
Set `SIGNET_ARCH=aarch64le` with the ARM VM settings in `docs/BUILD.md` to run the
same firmware-root workflow through the ARM EFI wrapper.

## Build and run

Requirements, image build, the demo and troubleshooting: `docs/BUILD.md`.
The step-by-step tutorial: `docs/codelab.md`.

## Honest scope

- The UEFI chain has a virtual root: firmware and the TPM are software controlled by the
  host. It provides no hardware root or protection against a hostile host or firmware.
- Firmware's PCR 4 measurement covers the kernel image and complete IFS on the configured
  UEFI paths. Legacy BIOS and ARM raw boot leave the kernel uncovered because PCR 8 excludes its
  changing in-memory representation.
- PCR 4 prediction supports one successful boot-option application: calling action,
  zero separator, then the PE Authenticode hash. It accepts only unsigned contiguous
  PE32+ images, rejecting certificates, gaps, overlaps and trailing data. It is not a
  predictor for arbitrary firmware or fallback boot sequences.
- The verifier trusts its host-held release EFI file, reference and enrolled AK public key.
  The demo's first-boot AK transfer is enrollment, not independent proof of device identity.
- PCRs 8-10 are measured by user-space code from the boot script. Firmware coverage of the
  IFS does not make later user-space measurements trustworthy against a compromised
  running kernel, or protect mutable system-partition files before their measurement.
- Measurement happens once, at boot. A file replaced later in the same boot is not
  caught until the next boot measures it.
- A release reference covers exact measured bytes. The legacy manifest and gate's
  success, policy-refusal and absent-key messages retain the previous release's interfaces,
  but changed Signet binaries, the added IFS tool runner, the reordered boot script and the broker
  configuration change PCRs 9, 8 and 10. Generate and provision a new reference for this release;
  a whole reference from the previous release cannot verify these changed inputs.
- swtpm is a software TPM. The driver talks the same MMIO protocol a discrete TPM uses, on
  both interfaces, but no hardware TPM was part of this build.
- aarch64 runs measured boot, quoting and the gate over PCRs 8,9,10 using QEMU's direct
  kernel loader by default. Its opt-in UEFI wrapper requires the configured EL1 QEMU
  profile and adds firmware PCR 4; see `docs/BUILD.md` for the firmware and boot settings.
- Counts and any measured values from this machine belong in `docs/*-private.md`, which is
  gitignored: the QNX licence does not allow publishing evaluation results, and QEMU is not
  real-time evidence either way.

## Licence

MIT. See `LICENSE`.

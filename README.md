# Signet: TPM 2.0 on QNX 8.0

A TPM 2.0 driver for QNX 8.0, written as a resource manager, with the rest of a measured
boot around it: the boot image, the code and the configuration are measured into PCRs, a
remote verifier checks a quoted measurement, and a key sealed to those PCRs only unseals
when the measurement still matches the one the release was built with.

Signet is an entry in the QNX Global Hackathon 2026, Low-level Software category. It runs
entirely in QEMU: an x86_64 QNX 8.0 guest with a software TPM 2.0 (swtpm) on the TIS or CRB
interface. No TPM hardware is needed to run any of it.

## The gap it fills

The QNX 8.0 SDP ships more than the research for this project expected: the TCG software
stack (`libtss2-esys`, `libtss2-sys`, `libtss2-mu`, `libtss2-tctildr`), the `tabrm` TPM
access broker, and `tpm2-tools`. What it does not ship is anything that reaches a TPM:
there is no TPM driver and no TCTI that speaks to a TPM device. In an image with the
stock SDP stack, without Signet's device TCTI or its `tabrm` library alias,
`tpm2_getrandom` cannot load either `device:/dev/tpm0` or `tabrm`. With
`TPM2TOOLS_TCTI` unset, it prints an incomplete TCTI loader error and then reports
`Memory fault (core dumped)`. This was checked with the SDP's `tpm2-tools` 5.2.0,
with Signet's driver still exposing `/dev/tpm0`; it is a loader failure, before a
TPM command reaches the device.

Signet adds the two missing pieces and a measurement chain on top:

| Piece | File | What it is |
|---|---|---|
| TPM driver | `src/devc-tpm/` → `/dev/tpm0` | Resource manager, TIS (PTP FIFO) and CRB interfaces, polled MMIO |
| TCTI | `src/tcti/tcti-device.c` → `libtss2-tcti-device.so.0` | Standard TCTI so ESYS, tpm2-tools and tabrm can use `/dev/tpm0` |
| Measurement | `src/measure/signet-measure.c` | Hashes the boot image, the code and the config into PCRs 8-10, writes an event log |
| Provisioning | `image/bin/signet-provision` | SRK, attestation key, and a secret sealed to PCRs 8-10 |
| Quoting | `image/bin/signet-quote` | Quotes PCRs 8-10 with the AK over a verifier's nonce |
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
  | signet-measure |  TCTI "tabrm"         |   +-------------^-------------+
  |                v                       |                 |
  | tabrm  /dev/tpmrm0  (SDP)              |      quote, signature, log
  |                |  TCTI device:/dev/tpm0 |                 |
  | libtss2-tcti-device.so.0 (Signet)      |                 |
  |                v                       |                 |
  | devc-tpm  /dev/tpm0  (Signet)          |                 |
  |                |  MMIO 0xFED40000       |                 |
  +----------------|-----------------------+                 |
                   v                                         |
             swtpm, TPM 2.0 (host, unix socket) -------------+
```

Boot order, from `image/snippets/post_start.custom`: `devc-tpm` creates `/dev/tpm0`;
`tabrm` puts the TPM access broker on top of it (`/dev/tpmrm0`) so several clients can share
sessions; `signet-measure` extends PCRs 8-10; `signet-gate` unseals the controller's key and
starts it, or refuses.

## What the measurement covers

| PCR | What is measured |
|---|---|
| 8 | The boot image: every file in `/proc/boot` (startup, drivers, libraries, utilities) |
| 9 | Signet's own code: the driver, the TCTI, measurement, the gate, and the SDP TSS libraries |
| 10 | Configuration and policy: the measurement manifest, the broker config, the boot script |

PCRs 0-7 belong to firmware and are left alone; 16-23 are the debug and DRTM ranges.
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

## Build and run

Requirements, image build, the demo and troubleshooting: `docs/BUILD.md`.
The step-by-step tutorial: `docs/codelab.md`.

## Honest scope

- The chain roots in the software TPM and the QEMU firmware. There is no hardware root of
  trust, no CRTM and no firmware event log; PCRs 0-7 are the firmware's own values.
- The kernel image is not measured by content, for the imagefs reason above. Everything
  else in the boot image is.
- The measurement runs from the boot script, so the measuring code is itself measured into
  PCR 9. That is what closes the loop for a software-only trust chain, but it cannot
  bootstrap trust: a system that lies from the first instruction onward is out of scope.
- Measurement happens once, at boot. A file replaced later in the same boot is not
  caught until the next boot measures it.
- swtpm is a software TPM. The driver talks the same MMIO protocol a discrete TPM uses, on
  both interfaces, but no hardware TPM was part of this build.
- Counts and any measured values from this machine belong in `docs/*-private.md`, which is
  gitignored: the QNX licence does not allow publishing evaluation results, and QEMU is not
  real-time evidence either way.

## Licence

MIT. See `LICENSE`.

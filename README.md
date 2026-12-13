# Signet: a virtual TPM for QNX Hypervisor guests

**The guest never changed. Its sealed TPM state refused to open because a measured file on
the host beneath it changed.**

Signet combines a QNX 8.0 resource-manager driver, a QNX Hypervisor virtual device and a
per-guest TPM daemon in the QNX host. Its host-chain demonstration binds a QNX guest's boot
evidence to the host's measured state.

**[Watch the demonstration](https://youtu.be/rX8gV-b65_0) · [Verify all five bundles: `bash host/judge.sh`](#verify-in-one-minute-without-qnx) · [Write a QNX Hypervisor virtual device](markdown/write-qnx-hypervisor-virtual-device/write-qnx-hypervisor-virtual-device.md)**

| Recorded host-chain demonstration | Guest | Host PCR 8 | Sealed guest state |
|---|---|---|---|
| Approved host | Unchanged | Matches the release reference (signed host quote) | Opens |
| One measured host file changed, `/data/vdev-tpm-tis.so` | Unchanged | Moved, and only that file's entry changed (a second signed host quote) | Refused: `vtpmd: host key unseal failed rc=0x99d` |
| Original file restored | Unchanged | Event log identical to the approved host's | Opens again |

One run, in QEMU on emulated aarch64 with software TPMs, at `70ff94e`; the host reboots
between the three states. The offline verifier checks all three quotes in
[`evidence/host-chain/`](evidence/host-chain/): the guest quote both host quotes bind, and the
two host quotes. The genuine host matches the release reference, while the changed host must
fail that comparison on PCR 8. Sealed-state outcomes and the restored host's matching event
log are observations required by the live demonstration (`host/vtpm-host-chain.sh`), not
part of the bundle. The
[evidence guide](docs/EVIDENCE.md#host-chain-exports) sets out what the bundle does and does
not establish, and [Scope](#scope) lists the limits.

Without the Hypervisor, the same driver gives bare QNX 8.0 a `/dev/tpm0`, with a measured
boot, a remote quote and a key that unseals only on the release it was built for. PCR 8
measures the selected boot-image files, excluding the kernel entry; on the configured UEFI
paths, firmware measures the kernel and complete IFS into PCR 4
([what the measurement covers](#what-the-measurement-covers)). A Linux
guest with an upstream kernel, driver and tools finds Signet's virtual TPM device with its own driver,
and a stock tool verifies its quote.

It is an entry in the QNX Global Hackathon 2026, Low-level Software category: a device driver
built as a resource manager, and a Hypervisor virtual device.

## What ran

All on QEMU with a software TPM: `vtpm`, `host-chain` and `two-guest` at commit `70ff94e`,
`baseline` and `firmware-root` at `1af88e3`; each bundle's `pins.txt` names its commit. Each
run left an evidence bundle, and all five are committed under [`evidence/`](evidence/):

| Bundle | What it shows |
|---|---|
| [`vtpm`](evidence/vtpm/) | A QNX guest runs Signet's driver through Signet's `qvm` TPM device, backed by `vtpmd` in the QNX host. Its genuine and restored boots verify, its tampered boot is rejected on PCR 9, and five state-integrity checks pass |
| [`host-chain`](evidence/host-chain/) | The host measures its own Hypervisor stack into its own TPM, and its quote binds the guest quote of the same run. A second host quote, taken after one host file was changed, shows that file and only that file moved PCR 8. In that run the guest's sealed state refused to open on the changed host and opened again once the file was restored |
| [`two-guest`](evidence/two-guest/) | Two guests, each with its own `vtpmd`, attestation key, nonce and reference |
| [`baseline`](evidence/baseline/) | Bare QNX 8.0: PCRs 8, 9 and 10, a verified quote, and a gate that refuses to unseal the key after one changed byte |
| [`firmware-root`](evidence/firmware-root/) | Firmware measures the release EFI application, kernel and complete IFS, into PCR 4 before QNX starts |

In the five bundles, the guests are QNX 8.0 guests running Signet's own driver. The CI
workflow verifies all five bundles and cross-checks every quote in them with the stock
`tpm2_checkquote`, a tool Signet did not write. Recorded test result: 854 passed, 3 skipped, from a fresh clone of this tree in WSL Ubuntu
(pytest, Python's `cryptography` package, a C compiler, Git and OpenSSL). Two tests set tight time limits (`tests/test_tpm_watchdog.py`,
`tests/test_vtpm_launcher.py`) and can fail on a slow or heavily loaded machine.

## A stock guest

A Linux 7.3.8 guest with an upstream kernel, driver and tools booted under the QNX
Hypervisor on aarch64 with Signet's
`vdev tpm-tis`, the device code at `70ff94e`. Its own kernel reported:

```
tpm_tis 21000000.tpm: 2.0 TPM (vendor-id 0x1234, device-id 0x1, rev-id 0)
```

Stock tpm2-tools in the guest read PCRs 0-10 and quoted them over a nonce the build machine
chose. The stock `tpm2_checkquote` verifies that quote, from a clone. It comes in the
`tpm2-tools` package (on Debian or Ubuntu: `sudo apt-get install tpm2-tools`):

```bash
E=evidence/stock-guest
tpm2_checkquote -u $E/ak.pem -m $E/quote.msg -s $E/quote.sig -f $E/quote.pcrs -g sha256 -q $(cat $E/nonce.hex)
```

The guest's kernel, driver and tools are upstream releases; its init script and the device-tree
overlay that gives it the TPM node are in [`examples/stock-guest/`](examples/stock-guest/),
with the steps to reproduce. The transcript and quote files are in
[`evidence/stock-guest/`](evidence/stock-guest/), and CI re-runs this check.

Scope: one run, on aarch64. The quote is checked with stock tools, not with Signet's verifier,
under the attestation key the guest printed in that run. The backend was swtpm on the build
machine, so this guest had no `vtpmd`, sealed state or host chain. PCRs 0-10 are all zero
because nothing was measured in that guest. A guest restart still needs the backend restarted,
as [below](#scope).

## The chain

```mermaid
flowchart TB
    subgraph host["QNX Hypervisor host"]
        boot["Host measured boot: signet-measure extends host PCRs 8, 9, 10 with the device, vtpmd, libtpms and the guest image"]
        htpm["Host TPM (software TPM in this demonstration)"]
        vtpmd["vtpmd: libtpms per guest, state sealed to the host PCRs"]
        vdev["qvm virtual device: vdev tpm-tis, one TIS register page"]
        hquote["Host quote over the host PCRs, bound to the guest quote"]
    end
    subgraph guest["QNX guest"]
        drv["devc-tpm driver and device TCTI: /dev/tpm0"]
        gquote["Guest quote over PCRs 8, 9, 10 and a verifier's nonce"]
    end
    verifier["Offline verifier: host/verify_evidence.py, plus stock tpm2_checkquote"]
    boot --> htpm
    htpm -->|"unseals the state key only on the measured host"| vtpmd
    vtpmd <-->|"Unix socket, mode 0600"| vdev
    vdev <-->|"MMIO"| drv
    drv --> gquote
    gquote --> hquote
    htpm --> hquote
    hquote --> verifier
    gquote --> verifier
```

## Verify in one minute, without QNX

From a full, non-shallow `git clone`, with Python 3.12, a Git that passes the verifier's offline
capability check ([prerequisites](docs/EVIDENCE.md#trust-and-prerequisites)), and either
Python's `cryptography` package or OpenSSL. A ZIP download is not enough: the verifier reads
each bundle's pinned source commit (`70ff94e` or `1af88e3`, as its `pins.txt` names) from the
clone's own Git objects and never fetches it.

```bash
bash host/judge.sh
```

It verifies the five bundles `baseline`, `firmware-root`, `vtpm`, `host-chain` and
`two-guest`, each under its expected profile, and prints `PASS` with the SHA-256 of that
bundle's `pins.txt`. It checks every bundle and exits 1 if any is missing, carries another
profile or fails, or if an unexpected bundle is present. No QNX, TPM, VM, SSH or network port
is needed. The opening line of each `pins.txt` holds that bundle's pins: the source commit,
the profile, and the hashes of the attestation key and the release reference. Compare the five
printed digests with the ones published on the Devpost page and the project site.

The command also writes `build/host-chain-report.json` and ends with what to open: load that
file into `host/inspect.html` in a browser. The page should show the host-chain profile
`PASS` at evidence level L2; the genuine host phase `PASS`; the tampered host phase `FAIL`, as
intended, because the changed host fails the release reference on PCR 8, with
`/data/vdev-tpm-tis.so` the one changed file; `NA` in both gate fields; and no restored phase,
because the bundle holds no restored host quote.

## Scope

- The Hypervisor path is verified on aarch64. The x86_64 Hypervisor path builds and has not
  been run.
- The TPMs are software TPMs. The driver speaks the same MMIO protocol a discrete TPM uses, on
  both interfaces; no hardware TPM was part of this build.
- `vtpmd` is restarted before each guest boot. The device's socket carries TPM command frames
  only, so a guest reset does not reach the daemon; the restart gives each boot a powered-on
  TPM, as a reset would on hardware. A guest that rebooted without it would keep its
  PCR values.

The remaining limits are listed under [Limits](#limits).

## For judges

| Criterion | Where to look |
|---|---|
| Technological Implementation | A `qvm` virtual device (`vdev/vdev-tpm-tis/`), a libtpms daemon in the QNX host with sealed, rollback-protected state (`vtpmd/`), a driver with TIS and CRB interfaces (`src/devc-tpm/`), and an offline verifier for five evidence profiles (`host/verify_evidence.py`). Five committed bundles, checked in CI |
| Design | One command, `bash host/judge.sh`, verifies all five bundles without QNX ([above](#verify-in-one-minute-without-qnx)). The [chain](#the-chain) is one picture. The evidence inspector (`host/inspect.html`) draws a verifier report |
| Potential Impact | Each QNX guest on a consolidated board gets its own identity and its own proof, and the host-chain run binds that proof to the host's measured state. See [Impact](#impact) |
| Innovation & AI Creativity | A TPM device for QNX Hypervisor guests, built on the Hypervisor's virtual-device interface, with a QNX guest's quote bound to the host's own measured boot in the host-chain run |

Each claim below has a demonstration to run on a VM and one offline check over its committed
bundle. `bash host/judge.sh` runs all five; to check one bundle on its own, run this from a
clone:

```bash
python3 host/verify_evidence.py verify evidence/<name>/bundle --source "$PWD" $(head -n 1 evidence/<name>/pins.txt)
```

| Claim | Run it on a VM | `<name>` |
|---|---|---|
| A QNX Hypervisor guest runs Signet's driver through Signet's `qvm` TPM device, backed by `vtpmd` running in the QNX host, with state sealed to the host TPM. | `SIGNET_STAGE2=1 bash host/demo-vtpm.sh` | `vtpm` |
| The QNX host measures its own boot into its TPM, and that host quote is bound to the guest quote of the same run; the guest state refuses to open on a changed host. | `SIGNET_STAGE2=1 SIGNET_HOST_CHAIN=1 bash host/demo-vtpm.sh` | `host-chain` |
| Two Hypervisor guests each attest under their own attestation key, nonce and reference. | `SIGNET_STAGE2=1 SIGNET_TWO_GUEST=1 bash host/demo-vtpm.sh` | `two-guest` |
| Signet's TPM resource manager and device TCTI measure selected files into PCRs 8/9/10; a host verifier replays the log, checks the signed quote over a nonce, and rejects a changed PCR 9. Separately, on the guest, the gate's sealing policy refuses to unseal the key when PCR 9 differs. | `bash host/demo.sh all` | `baseline` |
| On the configured UEFI path, firmware measures the release EFI application (kernel and complete IFS) into PCR 4 before QNX starts; the host predicts PCR 4. A flipped kernel byte moves PCR 4 while PCRs 8-10 stay unchanged, the verifier rejects and the gate stays shut; restoring the byte recovers. | `bash host/demo.sh firmware-root` | `firmware-root` |

The Hypervisor rows are verified on aarch64. The x86_64 Hypervisor path builds and has not been run.

The stock guest has quote files rather than a bundle, and its check is the stock tool:

| Claim | Run it on a VM | Check it from a clone |
|---|---|---|
| A Linux guest with an upstream kernel, driver and tools finds Signet's `qvm` TPM device with its own `tpm_tis` driver, and stock tpm2-tools in it make a quote that the stock `tpm2_checkquote` verifies. | [`examples/stock-guest/`](examples/stock-guest/README.md#reproduce-the-run) | `E=evidence/stock-guest; tpm2_checkquote -u $E/ak.pem -m $E/quote.msg -s $E/quote.sig -f $E/quote.pcrs -g sha256 -q $(cat $E/nonce.hex)` |

The second line of each `pins.txt` records the SHA-256 of
`git -c tar.umask=0002 archive --format=tar <commit>`, which anyone can recompute from the
repository; the explicit `tar.umask=0002` makes the digest independent of a reader's
`tar.umask` setting.

What the virtual-TPM bundles show is internal consistency. Guest and host signatures verify
under their respective run keys. Genuine measurements, and the `vtpm` bundle's restored guest,
match the applicable release references. The changed guest differs at PCR 9 and the changed
host at PCR 8. The `vtpm` and `two-guest` guest quotes answer a nonce generated on the host for
that capture and built into the guest image. Both host quotes bind the same signed guest
quote; that quote's nonce is read from the quote itself, so the host-chain bundle cannot
independently check the guest's challenge. That the run took place rests on the maintainers'
recorded run. The two-guest bundle
holds each guest's verified quote; that the guests ran at the same time is shown by the live
log of `host/vtpm-two-guest.sh`, not by the bundle ([evidence guide](docs/EVIDENCE.md#profile-checks)).

`host/demo-vtpm.sh` exits 2 unless it is given an allocated VM directory, its SSH port and an evidence
directory, all set before the command:

```bash
export SIGNET_VM=/absolute/path/to/an/unused/vm-directory SIGNET_PORT=2230 SIGNET_WORK=/absolute/path/to/evidence
```

The demo boots prebuilt ARM Hypervisor images; [docs/VTPM.md](docs/VTPM.md) lists the build steps and the `SIGNET_STAGE2` options.

The live firmware demo predicts PCR 4 from a locally held release image. The offline judge
instead uses PCR 4 from the independently pinned release reference; it checks signatures,
recorded nonces and PCR replay without QNX, the image or its digest. It does not independently
reconstruct the image. An SDP owner can privately rebuild and compare the Authenticode digest
using the [evidence guide](docs/EVIDENCE.md#trust-and-prerequisites); no third-party reproduction
is claimed.

## The Hypervisor TPM

A QNX Hypervisor guest sees a TPM through a virtual device, and Signet supplies that device.

- `vdev/vdev-tpm-tis/` builds `vdev-tpm-tis.so`, a `qvm` virtual device that presents a
  TPM 2.0 TIS FIFO page to a guest. The guest runs Signet's unchanged `devc-tpm` driver on
  that page. Each QNX guest gets its own backend and its own persistent state.
- `vtpmd/` is a TPM daemon for the Hypervisor host. It runs libtpms (pinned to a source
  commit and built with a QNX patch) inside the host, serves one guest per instance over a
  mode-0600 Unix socket, and seals each guest's state to the host TPM. The build is described
  in [docs/VTPM.md](docs/VTPM.md).
- The guest side is the same stack as a single-board QNX system: `devc-tpm`, the device
  TCTI, `signet-measure`, quoting and the gate. The host side is `host/signet-verify`.

The build and demo path is `image/build-vtpm-images.sh`, `host/demo-vtpm.sh` and
`host/verify_evidence.py`. The bundles are recorded-local and unsigned, and the attestation keys
are the run's own (see [Limits](#limits)).

See also: [evidence inspector (loads a report JSON)](host/inspect.html); the JSON shape is in
[docs/EVIDENCE.md](docs/EVIDENCE.md#report-json-for-the-evidence-inspector).

## What Signet adds

The SDP ships the TCG software stack (`libtss2-esys`, `libtss2-sys`, `libtss2-mu`,
`libtss2-tctildr`), the `tabrm` access broker and `tpm2-tools`. Signet adds the driver that
creates `/dev/tpm0`, the device TCTI that connects that stack to it, the Hypervisor device and
daemon, and the measured boot around them. Everything above the TCTI is the SDP's own libraries
and tools:

| Piece | Location | What it is |
|---|---|---|
| TPM driver | `src/devc-tpm/`, `/dev/tpm0` | Resource manager, TIS (PTP FIFO) and CRB interfaces. MMIO polled by default; TIS can use interrupt 5 (`SIGNET_TPM_IRQ=5`) and falls back to polling. On x86_64 it runs as uid 70 under a security policy |
| TCTI | `src/tcti/tcti-device.c`, `libtss2-tcti-device.so.0` | Standard TCTI so ESYS, tpm2-tools and tabrm can use `/dev/tpm0` |
| Hypervisor vdev | `vdev/vdev-tpm-tis/` | `qvm` virtual device that gives a guest a TIS TPM |
| Host TPM daemon | `vtpmd/` | libtpms inside the Hypervisor host, per-guest sealed state |
| Measurement | `src/measure/signet-measure.c` | Hashes the boot image, the code and the config into PCRs 8-10, writes an event log |
| Provisioning | `image/bin/signet-provision` | SRK, attestation key, and a secret sealed to the selected release PCRs |
| Quoting | `image/bin/signet-quote` | Quotes PCRs 4,8,9,10 on UEFI, or 8,9,10 on BIOS and ARM raw boot, over a verifier's nonce |
| Gate | `image/bin/signet-gate` | Unseals the secret; refuses to start the protected program when PCRs differ; then closes the boot window in PCR 11 so a second unseal fails |
| Application | `src/controller/signet-controller.c` | Stands in for a safety application that must not run on a modified system |
| Verifier | `host/signet-verify` | Runs outside the guest: verifies the quote signature, replays the log, compares with the release |

The runtime targets are x86_64 and aarch64 QNX 8.0 guests, with TIS on both and CRB on
x86_64. `host/repro-check.sh` tests reproducibility: it rebuilds the image and
compares it (see [docs/EVIDENCE.md](docs/EVIDENCE.md)).

The UEFI paths add a virtual root: firmware measures the release EFI application, including
the kernel and complete IFS, into PCR 4 before QNX starts. The host predicts that PCR from
its own release file, and the quote includes PCRs 4,8,9,10. The default BIOS path
retains the user-space chain over PCRs 8,9,10. The seal policy on both paths also covers
PCR 11, the boot window (below).

## Reusing the SDP's tools

Signet does not re-port tpm2-tss, `tabrm` or `tpm2-tools`. The demonstration runs the SDP's
own libraries and tools against Signet's driver and TCTI, which is the stack a QNX user
has when they install the SDP.

## QNX-specific technologies

| QNX technology | Where Signet uses it |
|---|---|
| Resource managers | `devc-tpm` publishes `/dev/tpm0` as a resource manager; the device TCTI is an ordinary client of it |
| Native message passing | Clients reach the driver through the resource manager's message interface; `tabrm` serves shared clients on `/dev/tpmrm0` |
| Microkernel architecture | The driver, measurement, gate and broker run as separate user-space processes |
| Startup and boot customization | `image/snippets/post_start.custom` orders driver start, measurement, the gate and `tabrm`; the Hypervisor host startup is described in [docs/VTPM.md](docs/VTPM.md) |
| Hypervisor `vdev` | `vdev-tpm-tis.so` is a `qvm` virtual device built against the Hypervisor's virtual-device interface ([Hypervisor user's guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.hypervisor.user/topic/about.html)) |
| Security policy (`secpol`) | On x86_64 the image enforces `image/secpol/signet.policy` by default: the driver runs as uid 70 in its own type, only the measurement, gate and broker types may connect to it, and root's open of `/dev/tpm0` is refused with `EPERM`. Verified on x86_64 QEMU/KVM only; aarch64 images are built without a policy |

Real-time services are not part of what Signet claims on this branch.

## How the pieces fit on one board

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
`signet-measure` and `signet-gate` use `device:/dev/tpm0` so boot measurement and key
release have independent TPM access. On images built with the security policy, root's own
tools (provisioning, quoting) go through the broker at `/dev/tpmrm0`, because root's open of
`/dev/tpm0` is refused.

## What the measurement covers

| PCR | What is measured |
|---|---|
| 4 | On the configured UEFI paths, firmware measures the EFI application containing the kernel and complete IFS |
| 8 | The boot image: the selected files in `/proc/boot` (startup, drivers, libraries, utilities), excluding the kernel entry |
| 9 | Signet's own code: the driver, the TCTI, measurement, the gate, and the SDP TSS libraries |
| 10 | Configuration and policy: the measurement manifest, the broker config, the boot script |
| 11 | The boot window: zero from boot until `signet-gate` releases the key, then extended once. The seal policy requires zero, so a second unseal in the same boot is refused. It is not part of the quote |

PCRs 0-7 belong to firmware; Signet never extends them. PCR 4 joins the UEFI quote and
seal policy. PCRs 16-23 are the debug and DRTM ranges.
The event log records one line per measurement, and `host/signet-verify` replays it:
`PCR = SHA256(PCR || extended)`, starting from zero, exactly as the TPM does it. The log is
format version 2: it starts with `# signet-eventlog-v2`, and each extended value binds the
file's path to its digest, so moving a file's content to another path changes the PCR.
Pass `--log-format 2` to `host/signet-verify` for these logs; the demo scripts and
`host/verify_evidence.py` do.

One exclusion is deliberate and documented: `/proc/boot/procnto-smp-instr`, the kernel
entry, which Signet's manifest does not measure. Signet excludes the kernel entry so that
Signet's PCR 8 reference values stay reproducible; we have not established reproducible PCR 8
coverage of the kernel entry. Signet tests kernel coverage separately on UEFI, where our one-byte change moved only PCR 4. On the configured UEFI paths, firmware's
PCR 4 measurement covers the kernel and the complete IFS. See `docs/measurement.md` for what
this does and does not leave uncovered.

## The demonstration

Two claims, each demonstrated on the guest:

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
The step-by-step tutorial: `docs/codelab.md`. Codelabs in the QNX Codelabs format:
[Write a QNX Hypervisor virtual device](markdown/write-qnx-hypervisor-virtual-device/write-qnx-hypervisor-virtual-device.md),
the tutorial submitted to `qnx/codelabs`, pinned to `2f5ed85`, and
[TPM measured boot on QNX](markdown/signet-tpm-measured-boot/signet-tpm-measured-boot.md).
Earlier virtual-device walkthrough, pinned to `d76cb3f`:
[Give a QNX Hypervisor 8.0 guest a virtual TPM](markdown/signet-hypervisor-vtpm-vdev/signet-hypervisor-vtpm-vdev.md).

## How the evidence check works

`host/verify_evidence.py` captures exported local files, packages them, and independently
checks a bundle with no QNX, TPM, VM, SSH or listening port. Five profiles are supported:
`signet-baseline-pcr8-10-v1` (SHA-256 PCRs 8/9/10), `signet-firmware-root-v1` (PCRs 4/8/9/10),
`signet-vtpm-stage2-v1` (three guest phases and the five state-integrity checks through the
`qvm` virtual TPM device), `signet-vtpm-host-chain-v1` (the outer host's own quote bound to the
guest quote) and `signet-vtpm-two-guest-v1` (two guests). Supply the expected
profile, the source commit, the public-AK file hash and the release-reference hash
independently of the bundle; the gate profiles also take the sealed-key fingerprint. Published
firmware evidence checks PCR 4 against the pinned release reference. Neither the release EFI
image nor its Authenticode digest is published. `verify --json <path>` writes the `signet-report-v1` summary the evidence inspector
renders.
The tool re-runs the pinned `host/signet-verify` and rejects any change to the signed quote,
the event log's digests or its PCR 9 path list, the PCR files, the recorded verifier
transcripts or the controller fingerprint relative to those external pins. In a v1 bundle the
other event-log paths are labels outside the signed digest; in a v2 bundle every path is
hashed into its extended digest and so is covered by the signed quote. Gate lines are unauthenticated observations, and a bundle
re-forged under a new key passes against pins taken from that bundle, so the pins must come
from the maintainers' published `pins.txt`, the one committed beside each bundle, not from the
bundle. [Capture instructions and format](docs/EVIDENCE.md)
name the exact commands and pins. `host/capture-evidence.sh` produces baseline, firmware-root
and vtpm. `host/verify-host-chain.sh` and `host/verify-two-guest.sh` package the other two live
runs.

Gate logs are recorded local evidence generated from the operator's serial log, not remote
attestation proof: gate observations are unauthenticated, synthetic test bundles are labeled
synthetic, and manifest hashes establish integrity relative to that manifest — they do
not authenticate a bundle.

## Limits

- The UEFI chain has a virtual root: firmware and the TPM are software controlled by the
  host. It provides no hardware root or protection against a hostile host or firmware.
- Firmware's PCR 4 measurement covers the kernel image and complete IFS on the configured
  UEFI paths. Legacy BIOS and ARM raw boot leave the kernel uncovered because Signet excludes
  the kernel entry from PCR 8.
- PCR 4 prediction supports one successful boot-option application: calling action,
  zero separator, then the PE Authenticode hash. It accepts unsigned contiguous
  PE32+ images and rejects certificates, gaps, overlaps and trailing data. It is not a
  predictor for arbitrary firmware or fallback boot sequences.
- The verifier trusts its host-held release EFI file, reference and enrolled AK public key.
  The demo's initial-boot AK transfer is enrollment, not independent proof of device identity.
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
- The security policy and the driver's privilege drop were exercised on x86_64 QEMU/KVM with
  swtpm only: TIS and CRB with BIOS, and TIS with UEFI. The policy lets the driver attach
  interrupt 5 and map the TPM register page `0xfed40000-0xfed40fff`, and carries rules for
  QEMU's UEFI network device and GPT partitions that may differ on other platforms. TIS
  interrupt 5 was exercised only when the image was built with `SIGNET_TPM_IRQ=5`, and no
  hardware TPM or other board was tested. `SIGNET_SECPOL=open` is built and unit-tested but
  was not run on a VM.
- Two limits of the security policy remain. The policy still carries the `qconn_t` type that
  open-mode policy generation produced for the SDP's `qconn` debug agent. It allows
  `xprocess_debug:29` and `xprocess_mem_read:29` for that type, plus attaching
  `/dev/profiler`. It was kept because removing it was not tested on a VM. Signet's own types
  do not hold these abilities.
  Second, `signet-gate` writes the unsealed 32-byte key to a mode-0600 file
  `/dev/shmem/signet-unseal.XXXXXX` and keeps it there while it extends PCR 11 and cleans up
  its TPM session. It then opens the file, unlinks it and passes the key to the controller
  over an anonymous pipe (`--key-fd 0`). A kill with `SIGKILL` inside that window leaves the
  file behind, and root can read it while it exists.
- The `vtpmd --host-pcr-policy` unseal uses a salted, parameter-encrypted policy session. It is
  tested for behaviour against swtpm (unseal succeeds, and is refused after a host PCR
  extend), not on the wire: no test inspects the host TPM transport bytes.
- The evidence bundles are recorded-local and unsigned, and the attestation keys are the run's
  own. The two-guest run does not apply the host PCR policy.
- aarch64 runs measured boot, quoting and the gate over PCRs 8,9,10 using QEMU's direct
  kernel loader by default. Its opt-in UEFI wrapper requires the configured EL1 QEMU
  profile and adds firmware PCR 4; see `docs/BUILD.md` for the firmware and boot settings.
- We publish no timing or evaluation of QNX software. The host suite is
  `python -m pytest tests/`; without the QNX SDP environment some tests skip. It needs pytest
  and Python's `cryptography` package (on Debian or Ubuntu:
  `sudo apt-get install python3-pytest python3-cryptography`; or in a venv:
  `python3 -m pip install pytest cryptography`), with a C compiler, Git and OpenSSL on the
  PATH. QEMU is not
  real-time evidence.

## Impact

A vehicle platform puts several guests on one board: a cluster, an infotainment system and
other domains, consolidated on one system-on-chip under a hypervisor.
[ACRN's design notes](https://projectacrn.github.io/latest/developer-guides/hld/hld-security.html)
describe that consolidation, with a software TPM for each guest. Each guest then needs its own
identity and its own proof of what it booted, and a verifier needs to know that the guest's
proof came from a host whose measured files match the release reference. Signet gives each QNX
guest under the QNX Hypervisor that identity and that proof, and its host-chain run binds the
proof to the host's own measured boot.

The users are the teams that build consolidated boards on the QNX Hypervisor and the
back-end services that must decide whether to trust each guest: before an update is installed,
before a key is released, or when a fleet reports its state.

Regulation and guidance point the same way:

- UN Regulations No. 155 (cyber security management) and No. 156 (software updates): the UK
  Vehicle Certification Agency lists EU application dates of 6 July 2022 for new whole-vehicle
  type approvals and 7 July 2024 for existing types (further R156 dates run to 2026 and 2029):
  [VCA summary](https://www.vehicle-certification-agency.gov.uk/connected-and-automated-vehicles/cyber-security-and-software-updating/).
- The EU Cyber Resilience Act's reporting obligations apply from 11 September 2026, and its
  main obligations from 11 December 2027:
  [European Commission](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act).
- [NIST SP 800-193](https://csrc.nist.gov/news/2018/nist-releases-sp-800-193) describes
  protecting a platform against unauthorized changes, detecting them, and recovering.

The per-file diff that `signet-verify` can print on a failure is a diagnostic read from the
guest's own event log; it is not attested.

## Prior art

- Xen's vTPM gives each guest its own emulated TPM, and a vTPM manager domain seals each
  vTPM's secrets to the physical TPM. Its documentation also describes deep quotes that
  combine a vTPM's PCRs with the physical TPM's:
  [Xen vTPM](https://xenbits.xen.org/docs/unstable/man/xen-vtpm.7.html).
- ACRN gives each user VM a TPM 2.0 that is emulated in software, one instance per VM:
  [ACRN security design](https://projectacrn.github.io/latest/developer-guides/hld/hld-security.html).

Signet applies the same per-guest model to the QNX Hypervisor, with a `qvm` device and a
host daemon for QNX.

## Licence

MIT. See `LICENSE`.

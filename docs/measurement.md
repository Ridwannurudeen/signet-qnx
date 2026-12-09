# Measurement and attestation design

This note explains what Signet measures, how the event log is built and replayed, and what
the result does and does not prove.

## 1. PCR map

| PCR | Owner | Content |
|---|---|---|
| 0-7 | firmware | the platform's own values; Signet never extends them |
| 4 | firmware | on the configured UEFI paths, the EFI application containing the kernel and complete IFS; included in the quote and seal |
| 8 | Signet | the boot image: every regular file in `/proc/boot`, by name |
| 9 | Signet | the code that holds and uses the TPM: driver, TCTI, broker modules, the SDP TSS libraries, measurement, gate, controller |
| 10 | Signet | configuration and policy: the manifest, the broker config, the boot script; with `SIGNET_SECPOL=secure`, the compiled policy |
| 11 | Signet gate | the boot window: zero until `signet-gate` releases the key, then extended once (section 4). Sealed to as zero; never quoted |
| 16-23 | firmware/debug | untouched |
| 17-22 | DRTM | reset to all ones on this TPM; untouched |

The split is deliberate: PCR 8 answers "which system booted", PCR 9 "which software touches
the secret", PCR 10 "which policy said so". A change to any of them changes the value the
sealed key and the verifier are bound to.
On UEFI, PCR 4 additionally binds the policy to the firmware-measured boot
application. The default BIOS path uses PCRs 8,9,10 and leaves the kernel uncovered.

## 2. The measurement run

`signet-measure` reads a manifest (`/system/etc/signet/measure.list`):

```
<pcr> <path>
```

A path that names a directory stands for every regular file in it, in `strcmp` name order.
A line starting with `!` excludes one exact path. PCRs 8-15 are accepted, except PCR 11,
which belongs to the gate and is rejected in a manifest. For every file the tool:

1. computes SHA-256 over the file's bytes, `d`,
2. extends `SHA256("signet-file-v1" || 0x00 || path || 0x00 || d)` into the PCR with
   `TPM2_PCR_Extend` (SHA-256 bank), which binds the path into the PCR,
3. appends `<pcr> <hex d> <path>` to the event log, after a first line
   `# signet-eventlog-v2`.

The log line is written after the extend succeeds, so the log can never claim a measurement
the PCRs do not hold. Any unreadable file stops the run with a non-zero status: the PCRs
then cannot match the release reference and the gate stays shut, which is the fail-closed
direction.

The event log is `/dev/shmem/signet-eventlog`: RAM, cleared at every boot, so a log always
belongs to exactly one boot.

`signet-measure` and `signet-gate` use `device:/dev/tpm0` so boot measurement and key
release have independent TPM access. Images built with the security policy differ for root's
own tools; see below.

### Security policy and driver confinement (x86_64)

`image/build-image.sh` builds x86_64 images with the Signet security policy
(`image/secpol/signet.policy`, `SIGNET_SECPOL=secure`) unless `SIGNET_SECPOL` says
otherwise (`open` or `no`); aarch64 images are built without a policy. With the policy,
`devc-tpm` runs as uid 70 in type `devc_tpm_t`, and only `signet_measure_t`,
`signet_gate_t` and `tabrm_t` may connect to it. Root's open of `/dev/tpm0` fails with
`EPERM`, and root's profile selects the broker at `tabrm:/dev/tpmrm0`, so provisioning and
quoting run through it. After mapping the
TPM registers the driver drops and locks the `mem_phys`, `io` and `pathspace` abilities.
When it runs polled (CRB, or TIS without `-q`) it also drops and locks `interrupt`; with
`-q 5` it keeps interrupt 5 and locks it. The policy lets the driver map only the TPM register
page `0xfed40000-0xfed40fff` and attach only interrupt 5, which fits QEMU's TIS
device. The gate starts the controller as `signet_controller_t` when a policy is present.

Two limits remain. The policy keeps the `qconn_t` type that open-mode policy generation
produced for the SDP's `qconn` debug agent. It allows `xprocess_debug:29` and
`xprocess_mem_read:29` for that type, and attaching `/dev/profiler`. It was kept because
removing it was not tested on a VM. Second, the gate writes the unsealed 32-byte key to a
mode-0600 file `/dev/shmem/signet-unseal.XXXXXX`, and the file exists while the gate extends
PCR 11 and flushes its TPM session. The gate then opens it on descriptor 3, unlinks it and
streams the key to the controller over an anonymous pipe (`--key-fd 0`). A `SIGKILL` in that
window leaves the file behind, and root can read it while it exists.

The policy also contains rules that follow QEMU's x86_64 layout and may need to change on
other platforms: the UEFI virtio network register page `0x81081000-0x81081fff`, three GPT
partition device nodes, and entropy access for root sessions.

The driver reads TIS interrupt 5 only when started with `-q 5` (build the image with
`SIGNET_TPM_IRQ=5`). The default image runs the driver polled. A TIS driver started with
`-q` falls back to polling if the first command sees no interrupt. CRB is always polled.

The manifest `image/etc/signet/measure.list` measures `/system/etc/signet/pcrs` into PCR 10
on every image, and the x86_64 builder appends `10 /proc/boot/secpol.bin` to its copy of the
manifest by default (`SIGNET_SECPOL=secure`). Adding the policy-selection file therefore
changes the PCR 10 inventory of the previous release's image.
PCR 9 changes when `signet-measure` or other measured Signet code changes.
PCR 8 also changes because `signet-tpm` is installed in `/proc/boot`, and PCR 10 changes
with the boot script's direct-device ordering and the broker's foreground configuration.
A reference enrolled from the previous release therefore cannot verify this release's
image; generate and provision the reference from the exact release being verified.

### TPM access and boot order

`devc-tpm` starts first. Measurement and the gate use `device:/dev/tpm0`. On images without
the policy, provisioning and quoting use it too; with the policy, root's profile sends them
through the broker at `/dev/tpmrm0`. Provisioning and the gate track and flush their own sessions and
transient objects; measurement and quoting allocate neither. An uncatchable kill
between allocation and recording a handle can require manual recovery.
The standard image builder requires one non-excluded PCR 9 entry for every program
it installs under `/system/bin`, including `/system/bin/tabrm` (installed from the
SDP's `sbin/tabrm`). Boot measures the image, runs the gate, then starts `tabrm`
for third-party clients on `/dev/tpmrm0`; the gate does not require the broker.

The gate hands the key to the controller over an anonymous pipe on its standard input and
does not use a fixed path for it (see the limits above for the short-lived temporary file).
Run one key-release workflow at a time, through controller exit. Provisioning serializes
its replacements and checks persistent objects against retained public enrollment
receipts before eviction. Other administrators must not reassign those slots
during a replacement.

## 3. Replay

PCR extend is not associative and order matters. The verifier reproduces it exactly:

```
pcr[p] = 00..00                       (32 zero bytes)
for each log line (p, d, path) in order:
    pcr[p] = SHA256(pcr[p] || e)      e = d            (log format 1)
                                      e = SHA256("signet-file-v1" 0x00 path 0x00 d)  (format 2)
```

### Event log versions and per-file diagnostics

A log whose first line is `# signet-eventlog-v2` is replayed path-bound: each entry
`(p, d, path)` extends `SHA256("signet-file-v1" || 0x00 || path (UTF-8) || 0x00 || d)`
instead of `d`. Moving a file's content to another path in the same PCR therefore changes
the PCR, which a raw-digest replay cannot see. A log without that header is the v1 format
and replays exactly as above. The header must precede every measurement.

`signet-measure` in this release writes v2 logs. The verifier pins the format
(`--log-format`, default 1, 2 on request) and rejects a log whose version differs, so a
log cannot pick its own replay. v2 binds paths only when the verifier is pinned to 2; a v1
pin ignores paths. `host/demo.sh`, `host/demo-vtpm.sh` and `host/verify_evidence.py` pass
`--log-format 2` for v2 logs. The evidence tool still accepts v1 logs, replayed with the
verifier pinned to the commit under test, so bundles from older commits stay verifiable.
Pass `--log-format 2` yourself when calling `signet-verify` on a log from this release.

`host/verify-host-chain.sh`, `image/build-vtpm-images.sh` and `host/vtpm-reference.py` also assume v2: the image build stops if the packed `signet-measure` does not write it, and the host reference is predicted with the path-bound extend.

`reference --save-eventlog FILE` keeps a copy of the log that produced the reference.
Given that copy as `verify --reference-eventlog FILE`, a FAIL names the files behind each
differing PCR in 8-15 on stderr (values here are illustrative):

```
  CHANGED PCR 9 /system/etc/signet/pcrs (expected 3f2a9c01d4e7b685..., got 91c0aa17e2b4d3f8...)
  MISSING PCR 8 /system/bin/signet-quote
  UNEXPECTED PCR 10 /tmp/extra
```
With `--pcrs`, `host/signet-verify reference` refuses to write a reference file unless the
replay equals the PCR values the guest reports (`tpm2_pcrread -o`), so a broken replay
implementation cannot become the baseline. `host/signet-verify verify` does it again from a
quote's event log and additionally checks:

1. the signature over the `TPMS_ATTEST` verifies with the attestation key's public half
   (RSASSA-PKCS1-v1_5, SHA-256),
2. the nonce inside the quote is the nonce the verifier just generated,
3. the replayed digest over the quoted PCR selection equals the signed `pcrDigest`,
4. every quoted PCR equals the release reference.

Step 3 is what ties the log to the TPM: the TPM signed a digest over live PCR values, and
the log has to produce that same digest. Step 4 is what ties the boot to the release: the
live values have to be the ones the release was provisioned against.

### Firmware PCR 4 prediction

The UEFI mode supplies `--efi release.efi` to both commands. The release file is a
trusted host input retained before the tamper trial, not fetched from the challenged guest.
`pe_authenticode_sha256` hashes the release PE/COFF application while excluding the PE
checksum and security-directory entry. It accepts only unsigned PE32+ EFI applications
with complete headers and contiguous, non-overlapping raw sections. Certificate tables,
gaps, trailing data, unsupported machine/header layouts and truncated inputs are rejected.
The supported machine fields are x86_64 and aarch64. The ARM wrapper places the complete
raw IFS inside its measured `.ifs` section and hands off under the configured EL1 profile.

`predict_firmware_pcr4` starts with 32 zero bytes and extends these SHA-256 digests in order:

1. `EV_EFI_ACTION`: the bytes `Calling EFI Application from Boot Option`, without a NUL;
2. `EV_SEPARATOR`: four zero bytes;
3. `EV_EFI_BOOT_SERVICES_APPLICATION`: the release application's Authenticode digest.

This is one successful boot-option application under the configured firmware. A fallback
attempt, additional application, changed event sequence or different firmware profile
does not match this prediction. The verifier does not trust a guest-supplied PCR 4 log or
substitute a plain file hash. The firmware measurement rules are described in the
[TCG PC Client Platform Firmware Profile](https://medias.cdn.trustedcomputinggroup.org/production/TCG_PC_Client_Platform_Firmware_Profile_Version_1_06_Revision_52_pub_3_1184065dfc.pdf).

In this mode `reference` requires `--pcrs` from `tpm2_pcrread -o ... sha256:4,8,9,10`.
It compares predicted PCR 4 and replayed PCRs 8-10 with the reported values, then writes
128 bytes in order 4,8,9,10. `verify` combines independently predicted PCR 4 with the
replayed user-space PCRs, checks the signed digest, and compares them with the release
reference. `--efi` explicitly adds PCR 4 to the selection.

Legacy references retain the previous release's raw format: 32 bytes per PCR in ascending
order, starting at PCR 8. Thus 96 bytes mean 8,9,10 and 128 bytes without `--efi` mean 8,9,10,11.
The event log can measure any PCRs from 8 through 15. For a sparse selection, pass the
same explicit `--pcrs-selection` to `reference` and `verify`, for example `8,10,15`, or
`4,15` with `--efi`. The selected PCRs must match the log and firmware input, and the
quote must carry that exact SHA-256 selection.
Set `/system/etc/signet/pcrs` to the selection the key is sealed to. Provisioning
requires PCR 11 in it, for example `sha256:8,9,10,11` or `sha256:4,8,9,10,11,12,13,14,15`.
Provisioning and the gate accept ordered unique PCRs 8-15 with optional PCR 4, and the gate
satisfies the policy over this same file.
`signet-quote` reads the same file but leaves PCR 11 out of the quote it builds, so the
quote selection for those examples is `8,9,10` and `4,8,9,10,12,13,14,15`. The verifier
needs the quoted PCRs to match its reference; a quote that omits any reference PCR fails
verification.

## 4. Sealing

`signet-provision` creates an RSA-2048 attestation key under an EK, then seals 32 random
bytes to a PCR policy over SHA-256 PCRs 4,8,9,10,11 on UEFI, or 8,9,10,11 on the legacy
path, using the reference (`tpm2_createpolicy
--policy-pcr ... -f reference.pcrs`). The reference holds 32 zero bytes for PCR 11, and
provisioning refuses any other value. The sealed object carries only
`fixedtpm|fixedparent`, so it cannot be duplicated off the TPM.

Re-provisioning retains the storage key and creates an inactive attestation-key and
sealed-key pair first. Enrollment files follow the same atomic generation selector
as the quote and gate; only after that switch does provisioning retire the old pair.
An interrupted replacement before the switch leaves the previous pair usable.

`signet-gate` starts a policy session, satisfies it with `tpm2_policypcr` over the same
selected PCRs, and calls `tpm2_unseal`. `/system/etc/signet/pcrs` selects the image's
policy; provision and quote also accept that selection as their final argument. If the
live PCRs are not the sealed ones the TPM
returns a policy failure and the gate exits without starting the protected program. Nothing
in the guest decides this: the check is inside the TPM.

PCR 11 closes the boot window. It is zero after boot, so the policy releases the key. Right
after a successful unseal the gate extends PCR 11 with `SHA256("signet-boot-window-closed")`.
From then until the next boot the policy cannot be satisfied, so a second unseal fails
with a policy failure (`0x99D`) even for root. If that extend fails, the gate does not hand
the key to the controller. The image's `/system/etc/signet/pcrs` selects PCR 11 together
with the file PCRs; `signet-quote` leaves PCR 11 out of the quote it builds from that
file, because the value it holds after boot differs from the sealed zero. The window
protects against a second release in the same boot. It does not protect a key after the
controller has it, and a cold boot resets PCR 11.

## 5. What is excluded, and why

`/proc/boot/procnto-smp-instr` is excluded by a `!` line in the manifest. QNX imagefs serves
that entry from the running kernel's memory image rather than from the file on disk, and its
data pages change between reads:

```
# two reads of the same boot, same file
cksum /proc/boot/procnto-smp-instr   # differs from the next line
cksum /proc/boot/procnto-smp-instr
cmp -l a.bin b.bin                   # differences start inside the image's data
```

No byte-exact measurement of that entry is possible, so measuring it would make every boot
unique and every reference meaningless. The rest of the boot image — startup, drivers,
libraries, utilities, the boot script — is measured and does not have this property.

PCR 8 cannot detect a tampered kernel inside the IFS. On the configured UEFI paths, the kernel
and complete IFS are bytes inside the EFI application's hashed PE section, so firmware
covers them in PCR 4 before QNX executes. `host/demo.sh firmware-root` changes a byte
inside the kernel's ELF header padding, requires PCRs 8-10 to equal the release while
PCR 4 changes, verifies refusal and gate closure, then restores the release exactly.
The helper translates `dumpifs` virtual addresses through the PE section's
`VirtualAddress` and `PointerToRawData` to locate the intended kernel byte.
Legacy BIOS and ARM raw boot retain the kernel exclusion and have no firmware-root claim.

## 6. Threat model

Detected:

- on the configured UEFI paths, a changed kernel or IFS byte in the firmware-measured application,
- a modified file that `measure.list` names: the boot image, the Signet binaries, the TSS
  libraries, the broker, every `tpm2_*` tool the image installs, the boot script and the
  configuration files. A file the manifest does not name is not measured,
- a modified measurement manifest or broker configuration,
- a quote that answers a different nonce, carries a bad signature, or whose event log does
  not replay to the signed digest,
- a boot whose measurements differ from the release the key was sealed to (the key does not
  unseal, and the verifier rejects the quote).

Not covered:

- the kernel image on legacy BIOS and ARM raw boot,
- hostile firmware or a hostile host: the root is virtual, and firmware and the software
  TPM are host-controlled; PCR 4 attests application bytes, not firmware integrity,
- a compromised running kernel falsifying user-space PCRs 8-10 measurements; measuring
  the IFS does not authenticate mutable system-partition files before user-space measures
  them or establish continuous runtime integrity,
- a file changed after it was measured: measurement happens once, at boot, so a binary
  or configuration file replaced later in the same boot is not caught until the next boot
  measures it,
- physical attacks on the TPM (out of scope for a software TPM).

The host-held release EFI file, reference PCR file and enrolled AK public key must be
trusted and protected from replacement. The demo enrolls an AK from a trusted initial
boot; it does not implement EK-certificate validation or independently authenticate a
remote device's identity. A fresh nonce and valid signature prove possession of the
enrolled AK, subject to these enrollment and virtual-root assumptions.

See `BUILD.md` for the ARM boot modes and firmware-root scope.

## 7. Why the log is not trusted on its own

A log is just a file: whoever controls the guest can write any log. It is only evidence
because the signed `pcrDigest` in the quote must equal the digest of the replayed values.
That is why `verify` checks the signature and the nonce before it looks at the log, and why
it fails when the two disagree.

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
| 10 | Signet | configuration and policy: the manifest, the broker config, the boot script |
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
A line starting with `!` excludes one exact path. For every file the tool:

1. computes SHA-256 over the file's bytes,
2. extends that digest into the PCR with `TPM2_PCR_Extend` (SHA-256 bank),
3. appends `<pcr> <hex digest> <path>` to the event log.

The log line is written after the extend succeeds, so the log can never claim a measurement
the PCRs do not hold. Any unreadable file stops the run with a non-zero status: the PCRs
then cannot match the release reference and the gate stays shut, which is the fail-closed
direction.

The event log is `/dev/shmem/signet-eventlog`: RAM, cleared at every boot, so a log always
belongs to exactly one boot.

Signet uses `device:/dev/tpm0` so boot measurement and key release have independent TPM
access.

The legacy image keeps the previous release's manifest byte for byte, including its
PCR 10 paths.
Only the UEFI image builder appends `/system/etc/signet/pcrs` to PCR 10; adding
the policy-selection file therefore does not change the legacy measurement list.
PCR 9 changes when `signet-measure` or other measured Signet code changes.
PCR 8 also changes because `signet-tpm` is installed in `/proc/boot`, and PCR 10 changes
with the boot script's direct-device ordering and the broker's foreground configuration.
A reference enrolled from the previous release therefore cannot verify this release's
image; generate and provision the reference from the exact release being verified.

### TPM access and boot order

`devc-tpm` starts first. Measurement, provisioning, the gate and quoting use
`device:/dev/tpm0`. Provisioning and the gate track and flush their own sessions and
transient objects; measurement and quoting allocate neither. An uncatchable kill
between allocation and recording a handle can require manual recovery.
Boot measures the image, runs the gate, then starts `tabrm` for third-party
clients on `/dev/tpmrm0`; the gate does not require the broker.

The gate reserves `/dev/shmem/signet-key` for the controller handoff; run one
key-release workflow at a time, through controller exit. Provisioning serializes
its replacements and checks persistent objects against retained public enrollment
receipts before eviction. Other administrators must not reassign those slots
during a replacement.

## 3. Replay

PCR extend is not associative and order matters. The verifier reproduces it exactly:

```
pcr[p] = 00..00                       (32 zero bytes)
for each log line (p, d, path) in order:
    pcr[p] = SHA256(pcr[p] || d)
```

### Event log versions and per-file diagnostics

A log whose first line is `# signet-eventlog-v2` is replayed path-bound: each entry
`(p, d, path)` extends `SHA256("signet-file-v1" || 0x00 || path (UTF-8) || 0x00 || d)`
instead of `d`. Moving a file's content to another path in the same PCR therefore changes
the PCR, which a raw-digest replay cannot see. A log without that header is the v1 format
and replays exactly as above. The header must precede every measurement.

v2 is a verifier-side format with no producer yet: the guest image writes v1 logs only. The
verifier pins the format (`--log-format`, default 1 and 2 on request) and rejects a log whose
version differs, so a log cannot pick its own replay. v2 binds paths only when the verifier
is pinned to 2; a v1 pin ignores paths. Evidence bundles (`host/verify_evidence.py`) accept
v1 logs only.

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
Set `/system/etc/signet/pcrs` to the full selection measured by the image, such as
`sha256:8,9,10,11` or `sha256:4,8,9,10,11,12,13,14,15`. Provisioning, quoting and
the gate accept ordered unique PCRs 8-15, with optional PCR 4, and use that same
selection. A quote that omits any reference PCR fails verification.

## 4. Sealing

`signet-provision` creates an RSA-2048 attestation key under an EK, then seals 32 random
bytes to a PCR policy over SHA-256 PCRs 4,8,9,10 on UEFI, or 8,9,10 on the legacy
path, using the reference (`tpm2_createpolicy
--policy-pcr ... -f reference.pcrs`). The sealed object carries only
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
- a modified binary, library, driver, boot script or configuration file in the image,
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

# Measurement and attestation design

This note explains what Signet measures, how the event log is built and replayed, and what
the result does and does not prove.

## 1. PCR map

| PCR | Owner | Content |
|---|---|---|
| 0-7 | firmware | the platform's own values; Signet never extends them |
| 8 | Signet | the boot image: every regular file in `/proc/boot`, by name |
| 9 | Signet | the code that holds and uses the TPM: driver, TCTI, broker modules, the SDP TSS libraries, measurement, gate, controller |
| 10 | Signet | configuration and policy: the manifest, the broker config, the boot script |
| 16-23 | firmware/debug | untouched |
| 17-22 | DRTM | reset to all ones on this TPM; untouched |

The split is deliberate: PCR 8 answers "which system booted", PCR 9 "which software touches
the secret", PCR 10 "which policy said so". A change to any of them changes the value the
sealed key and the verifier are bound to.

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

## 3. Replay

PCR extend is not associative and order matters. The verifier reproduces it exactly:

```
pcr[p] = 00..00                       (32 zero bytes)
for each log line (p, d, path) in order:
    pcr[p] = SHA256(pcr[p] || d)
```

`host/signet-verify reference` does this and refuses to write a reference file unless the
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

## 4. Sealing

`signet-provision` creates an RSA-2048 attestation key under an EK, then seals 32 random
bytes to a PCR policy over SHA-256 PCRs 8, 9 and 10 of the reference (`tpm2_createpolicy
--policy-pcr ... -f reference.pcrs`). The sealed object carries only
`fixedtpm|fixedparent`, so it cannot be duplicated off the TPM.

`signet-gate` starts a policy session, satisfies it with `tpm2_policypcr` over the same
three PCRs, and calls `tpm2_unseal`. If the live PCRs are not the sealed ones the TPM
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

Consequence, stated plainly: a tampered kernel inside the IFS is not detected by PCR 8. The
fix is a root of trust below the kernel (a firmware CRTM or a signed IFS loader) that
measures the kernel before it runs; that is outside what user-space code on this platform
can do, and it is the same boundary that makes PCRs 0-7 the firmware's business.

## 6. Threat model

Detected:

- a modified binary, library, driver, boot script or configuration file in the image,
- a modified measurement manifest or broker configuration,
- a quote that answers a different nonce, carries a bad signature, or whose event log does
  not replay to the signed digest,
- a boot whose measurements differ from the release the key was sealed to (the key does not
  unseal, and the verifier rejects the quote).

Not covered:

- the kernel image, for the imagefs reason above,
- firmware below QNX startup (PCRs 0-7 are whatever the firmware leaves),
- a system that subverts itself before the first measurement, since the measuring code runs
  in user space and only its own hash is recorded,
- a file changed after it was measured: measurement happens once, at boot, so a binary
  or configuration file replaced later in the same boot is not caught until the next boot
  measures it,
- physical attacks on the TPM (out of scope for a software TPM).

## 7. Why the log is not trusted on its own

A log is just a file: whoever controls the guest can write any log. It is only evidence
because the signed `pcrDigest` in the quote must equal the digest of the replayed values.
That is why `verify` checks the signature and the nonce before it looks at the log, and why
it fails when the two disagree.

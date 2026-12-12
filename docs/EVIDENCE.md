# Offline evidence bundles

`host/verify_evidence.py` captures already exported local files, packages them, and
independently checks a bundle without QNX, a TPM, a VM, SSH or a listening port.
It uses the existing `host/signet-verify` from an explicitly pinned local Git
commit. It does not invoke `host/demo.sh`, `host/demo-vtpm.sh`, `host/vtpm-trial.sh`
or any build/boot helper. `host/capture-evidence.sh` is the producer: it runs those
demos on a VM, keeps each phase's files apart, and then runs this tool.

Five profiles are supported, one per bundle, all verified by the same tool. The
event logs `signet-measure` writes in this release carry the header line
`# signet-eventlog-v2` and bind each path into the extended value; see
[the event log versions](measurement.md#event-log-versions-and-per-file-diagnostics).
The expected log format is not read from the bundle. The tool derives it from the pinned
commit's `src/measure/signet-measure.c` (v2 when that source writes the v2 header, v1
otherwise), records it in the source identity, and requires every phase of every profile,
and both guests of the two-guest profile, to be exactly that format. For v2 it passes
`--log-format 2` to the pinned `signet-verify` for `reference` and `verify`; for v1 it passes
no flag, because the verifier of a commit from before the v2 format has none. The recorded
transcripts in `checks.json` therefore show the flag. A log cannot pick its own replay: a
v2 log whose header is removed and whose digests are rewritten to the path-bound values is
rejected as the wrong format, and v1 stays supported only for bundles captured from older
commits.

| Profile | PCRs | Phases | Produced from |
|---|---|---|---|
| `signet-baseline-pcr8-10-v1` | SHA-256 8/9/10 | `genuine`, `tampered`, `restored` | `host/capture-evidence.sh baseline` (`host/demo.sh all`) |
| `signet-firmware-root-v1` | SHA-256 4/8/9/10 | `genuine`, `firmware-tampered`, `firmware-restored` | `host/capture-evidence.sh firmware-root` (`host/demo.sh firmware-root`) |
| `signet-vtpm-stage2-v1` | SHA-256 8/9/10 | `genuine`, `tampered`, `restored` + `state_checks.json` | `host/capture-evidence.sh vtpm` (`host/demo-vtpm.sh`, stage 2) |
| `signet-vtpm-host-chain-v1` | SHA-256 8/9/10 | `genuine`, `tampered` + `bind-quote.msg`, `bind-quote.sig`, `bind-ak.pem`, `bind-reference.pcrs` | `host/verify-host-chain.sh` (from the live host-chain output of `host/demo-vtpm.sh`) |
| `signet-vtpm-two-guest-v1` | SHA-256 8/9/10 | `guest-a`, `guest-b` | `host/verify-two-guest.sh` (from `host/vtpm-two-guest.sh`) |

## Trust and prerequisites

Use Python 3.12 and a Git runtime that passes the offline capability qualification
below, plus either Python `cryptography` or OpenSSL for
the existing verifier's signature check. The synthetic tests require
`cryptography` and OpenSSL. Run from a trusted checkout; the evidence tool and
the source repository are trusted inputs, not executable content from a bundle.

Every command requires pins supplied independently of the bundle:

- `--profile`: the profile the caller expects. `verify` rejects a bundle whose
  manifest names another profile, so a weaker bundle cannot stand in for the
  expected one.
- `--commit`: the full lowercase Git commit of the public source the bundle was
  captured from.
- `--ak-sha256`: SHA-256 of the exact enrolled public `ak.pem` file.
- `--reference-sha256`: SHA-256 of the accepted release reference file
  (`reference-orig.pcrs` for baseline and firmware, the host-predicted
  `expected.pcrs` for vTPM).
- Baseline and firmware profiles: `--key-fingerprint`, the 16 hex digits that
  provisioning printed for the sealed key (`key.fingerprint`). Every armed
  controller line in the bundle must name it.
This is the complete pin list for published baseline and firmware bundles. In
private-EFI mode, offline firmware verification takes PCR 4 from the independently
pinned release reference. It still checks signatures, recorded nonces and replay.
It does not derive PCR 4 from the image. The live demo does that separately.

Neither the QNX-containing release EFI image nor its Authenticode SHA-256 enters
the publication. The capture saves the digest in the owner's mode-0600
`$SIGNET_VM/private-firmware-root/efi-authenticode.sha256`. Keep that file and the
image private. Rebuilding the digest for an owner-only comparison requires the
same QNX SDP release and the published build public key; third-party reproduction
has not been established for this commit.
The SSH public key is embedded in the EFI image, so a rebuild must use the same
key — the capture publishes it next to the pins as `build-ssh-ident.pub`. The build
must also match the capture's other conditions: an x86_64 UEFI image, built from a
`git archive` export of the pinned commit whose files all carry the timestamp
946684800, extracted and built under `umask 022`, with `SOURCE_DATE_EPOCH=946684800`,
`LC_ALL=C` and `TZ=UTC` exported before `make`. Rebuild the image without booting a
guest, which needs no private key, no SSH, no software TPM and no listening port.
`QNX_SDP` is the SDP installation and `COMMIT` is the pinned commit to export:

```bash
umask 022
mkdir signet-rebuild
git archive --format=tar --mtime=@946684800 "$COMMIT" | tar -x -C signet-rebuild
cd signet-rebuild
export SOURCE_DATE_EPOCH=946684800 LC_ALL=C TZ=UTC
. "$QNX_SDP/qnxsdp-env.sh" >/dev/null
make ARCH=x86_64 clean all
SIGNET_VM=$PWD/../signet-rebuild-vm
mkdir -p "$SIGNET_VM/local"
cp <path to the published build-ssh-ident.pub> "$SIGNET_VM/local/build-ssh-ident.pub"
SIGNET_SSH_IDENT=local/build-ssh-ident.pub SIGNET_VM="$SIGNET_VM" \
    SIGNET_ARCH=x86_64 SIGNET_BOOT_MODE=uefi bash image/build-image.sh
# CAPTURE_VM is the original capture's private VM root, not the rebuild VM.
bash -o pipefail -c 'python3 host/signet-verify efi-digest "$1" | cmp -s - "$2"' _ \
    "$SIGNET_VM/output/ifs.bin" "$CAPTURE_VM/private-firmware-root/efi-authenticode.sha256"
```

The published `build-ssh-ident.pub` must be used unchanged — its comment included —
under exactly that relative name, because both the file's content and the recorded
`local/build-ssh-ident.pub` path enter the image digest (two builds from different
VM and source directories give the same digest under this recipe). No private key and
no boot are needed. The comparison returns zero on a match without printing the digest.
The public bundle does not supply a digest for this comparison.

With `SIGNET_VM`, `SIGNET_PORT` and `SIGNET_WORK` set,
`host/repro-check.sh "$COMMIT"` builds the commit twice from two different paths
and reports whether the image is byte-identical, so a mismatch there means the
digest is not recomputable on that host. `repro-check.sh` runs the full
`host/demo.sh build`/`reference` path, which boots the guest, so it also needs
`SIGNET_SSH_KEY` (the private key) and `SIGNET_SSH_IDENT` exported. The verifier
can also check older digest-pinned or synthetic firmware bundles with
`--efi-authenticode-sha256`; a wrong digest fails the genuine phase. Do not supply
this option for current release captures: they verify against the pinned PCR 4.

The tool reads the commit, its tree ID, `host/signet-verify` and
`image/etc/signet/measure.list` directly from local Git objects, and checks the
derived identities against the manifest. Every read disables replace refs and
partial-clone lazy fetch. A missing object is an operational error; the tool
never fetches it or falls back to a network-enabled read. It executes
that verifier in isolated Python subprocesses with fixed arguments, and reuses
its event-log/quote parsers. It never executes a verifier supplied by the bundle
or the potentially edited working copy. Git objects must already exist locally;
the tool never fetches them. Do not select an untrusted source commit: its
verifier is executable code.

Before accessing the supplied source repository, each invocation qualifies Git
in private scratch (see the flag/backport probe described in the baseline
section below). Unsupported or inconclusive runtimes fail closed with
operational status 2; there is no unprotected retry.

Pin enrollment is a separate trust decision. Hashes in a manifest detect changes
relative to that manifest; they do not authenticate its author or contents. A
manifest can be rewritten. An AK file hash identifies the enrolled public key,
not TPM hardware, an EK certificate or a trusted firmware origin. In a published
firmware bundle the pinned reference supplies the expected PCR 4; its provenance
is trusted, not evidence that the offline verifier reconstructed the boot image. The key fingerprint pin
makes a rewritten controller line detectable relative to the recorded value; it
does not authenticate gate lines, which stay outside the signed quote. A source
pin identifies source objects and the verifier; it does not prove which source
built a guest image. That provenance rests on the capture
being made from a clean export of the pinned commit. The bundle embeds the
commit and tree IDs, so it verifies only against that exact public commit: if
the public commit changes, the bundles must be captured again.

Offline verification checks that quotes answer the recorded, distinct challenges.
It cannot establish when those challenges were generated or historical freshness.
For the baseline and firmware profiles, the ordered PCR9 path sequence must
match the pinned source measurement manifest before a changed digest is
identified as the controller measurement. In a v1 bundle the paths themselves are not in
the signed PCR digest. In a v2 bundle each path is hashed into its extended digest, so a
changed path changes the signed digest. This attribution still depends on the trusted source
inventory, accepted reference and correctly executed measurement procedure;
the bundle does not authenticate a filesystem path independently of that chain.

## Producing bundles

The demos are the producers; the artifacts are never produced by a
reimplemented run. The bundle binds the commit ID, so capture from the exact
commit that is public, after it has been pushed, and never rewrite that history
afterwards. One command produces, packs and verifies all three profiles from a
fresh export of that commit:

```bash
git -C <clone of the public repository> fetch --tags origin
umask 022
mkdir <export>
git -C <clone> archive --format=tar --mtime=@946684800 "$COMMIT" | tar -x -C <export>
export SIGNET_PORT=<unused port> SIGNET_VM=<absolute VM directory>
export SIGNET_EVIDENCE=<absolute publish directory, outside SIGNET_VM>
export SIGNET_SOURCE=<clone> SIGNET_SOURCE_COMMIT="$COMMIT"
export SIGNET_PUBLIC_REF=refs/tags/<release tag>   # or refs/remotes/origin/master
export QNX_SDP=<QNX SDP installation>
export SIGNET_SWTPM=<swtpm executable>
export SIGNET_SSH_KEY=<evidence-build private key>   # its .pub is embedded and published
export SIGNET_VTPM_PORT=<unused port>              # optional: only the TCP backend uses it
export SIGNET_ARM_TOOLS=<root holding usr/bin/qemu-system-aarch64>
bash <export>/host/capture-evidence.sh all     # or baseline, firmware-root, vtpm
```

Every variable is required, `SIGNET_SWTPM` and `SIGNET_SSH_KEY` for every profile;
`SIGNET_ARM_TOOLS` only when the vTPM profile runs. `SIGNET_VTPM_PORT` is optional (the
in-host vtpmd backend uses a Unix socket; only the TCP backend needs a port) and must be a
number when set. The only default is `SIGNET_LOCK`, `$HOME/qnx-vm.lock`. `SIGNET_SSH_KEY` is an absolute path
to a private key; its `.pub` is the `mkqnximage --ssh-ident` and the guest SSH key,
and the capture copies that `.pub` into the publish directory as
`build-ssh-ident.pub`. Generate it without a passphrase and with a neutral
comment, so the published `.pub` carries no user or host name:

```bash
ssh-keygen -t ed25519 -N '' -C signet-evidence-build -f <key path>
```

The private key is never printed or published; the script prints only its path.
Run as a normal user, not root (root's `tar` preserves archive modes and fails the
export check). The script prints the public pins, not the private EFI digest. It:

- refuses a commit that is not reachable from `SIGNET_PUBLIC_REF`, which must be
  a full `refs/remotes/` or `refs/tags/` name fetched from the public repository;
- refuses an export whose files differ from `SIGNET_SOURCE_COMMIT` byte for
  byte: every file's blob, hashed with filters off, and its permission mode must
  equal the commit's tree entry, so a line-ending-only or mode change is caught;
  there must be no extra file and no directory that a tracked file does not
  imply (an empty directory is rejected); and every file carries the timestamp
  946684800. A build or test run leaves files behind, so capture from a fresh
  export;
- builds under `umask 022` with `SOURCE_DATE_EPOCH=946684800`, `LC_ALL=C` and
  `TZ=UTC`, the conditions `host/repro-check.sh` uses, so the EFI digest can be
  recomputed;
- checks before each profile that at least 20 GiB is free on the filesystem
  holding `SIGNET_VM` and, when `/mnt/c` is present, on the Windows host drive;
- runs one guest at a time under `flock -n` on `SIGNET_LOCK`, retrying every
  30 s for up to 2 hours, creates a profile's directories only after the lock is
  taken (so a busy lock leaves nothing behind — a busy per-VM lock also refuses
  another capture or `clean` against the same `SIGNET_VM`); it runs the demo in its
  own session and, on a TERM, HUP or INT, kills that whole session, waits, then
  stops a `host/run-vm.sh` guest by its pidfiles on every exit path, also on
  failure; no process in the demo's session outlives the script, and a detached
  guest or TPM daemon is stopped by its pidfile or reported as a failure (non-zero
  exit);
- gives each profile a VM directory `$SIGNET_VM/<profile>` and a private
  directory `$SIGNET_VM/private-<profile>` for the demo's work files (including
  the release EFI image), its exports, the captures and the demo log. None of
  these may ever be published. Firmware capture also saves the Authenticode digest
  here and stages its bundle here until the publication checks pass;
- for baseline and firmware-root, runs `host/demo.sh` with `SIGNET_CAPTURE_DIR`
  set. The demo then boots the provisioned release once more, so the `genuine`
  phase comes from a boot where the gate unseals the key. After every phase it
  copies a fresh PCR read, that phase's quote, nonce and quote event log, the
  accepted reference, the AK, `key.fingerprint` and the serial log into
  `exports/<phase>/` before the next boot can replace them;
- for vTPM, runs `host/demo-vtpm.sh` at stage 2 with a full image build, so the
  inner images embed nonces the host generated for this capture and the four
  baked phase images (provision, genuine, tampered, restored) are produced;
- runs `capture` for each phase, then `pack` and `verify`, and writes the pins to
  `pins.txt`: the pin arguments on the first line, without `--source`, and the
  SHA-256 of `git -c tar.umask=0002 archive --format=tar <commit>` on the second.
  All five profiles write a complete pin file privately and rename it into place on
  the same filesystem. A write failure does not leave a partial `pins.txt`. This
  guarantees file replacement, not an atomic bundle-plus-pins update for every profile;
  publish only after the producer exits zero;
- requires the publish directory `$SIGNET_EVIDENCE/<profile>`, which must not
  exist beforehand, to end up holding exactly `bundle/` (with only the files its
  manifest lists), `pins.txt` and `build-ssh-ident.pub`, and to name none of the
  local paths it was given. Firmware capture also checks every candidate filename
  and file for its private digest (case-insensitive hex or raw bytes), refusing
  unreadable files or an invalid private digest record. After this check, a copy
  is made in a mode-0700 staging directory on the destination filesystem, scanned
  again and compared byte-for-byte before one Linux no-replace rename installs the
  complete firmware directory. A failed firmware check leaves no new final path;
  the candidate remains private. An interrupted process cannot expose a partial
  final directory. An uncatchable termination may leave a hidden staging directory;
  do not publish it. For baseline and vTPM a failed publication check renames the
  marked directory to `$SIGNET_EVIDENCE/<profile>.rejected`, which must not be
  published; a pre-existing rejected directory is never overwritten.

Publish only `bundle/`, `pins.txt` and `build-ssh-ident.pub`.

### Capture revisions of the committed bundles

The committed bundles come from two source commits; each `pins.txt` names its own.
`evidence/baseline/` and `evidence/firmware-root/` were captured again at
`1af88e3c6751a5c789c05719ccf28d08aef9b108`, because a comment edit in
`image/etc/signet/measure.list` after `70ff94e` changed the manifest's bytes, which
PCR 10 measures; their genuine PCR 10 is what an image built from that manifest
gives. `evidence/vtpm/`, `evidence/host-chain/` and `evidence/two-guest/` stay pinned
to `70ff94eddc6c026d791983a928f274bc253b3c7c`. Verify every bundle against the commit in its own
`pins.txt`.

### Recovery after a failed or interrupted run

A failed or interrupted run can leave a profile's publish, private and VM
directories behind, and the next run refuses to overwrite them. Clean up with the
script's own command, which removes only the paths it builds from `SIGNET_VM`,
`SIGNET_EVIDENCE` and the profile name — `$SIGNET_EVIDENCE/<profile>`,
`$SIGNET_EVIDENCE/<profile>.rejected`, `$SIGNET_VM/<profile>` and
`$SIGNET_VM/private-<profile>` — and only when each is a real directory carrying a
`.signet-owned` marker the script wrote at creation, holding the directory's own
path and both the same `SIGNET_VM` and `SIGNET_EVIDENCE`. A verified bundle keeps
no marker, so `clean` keeps and skips it (still removing the marked VM and private
directories); a directory the user made (including a pre-existing
`<profile>.rejected`) has no matching marker and is refused:

```bash
bash <export>/host/capture-evidence.sh clean                # every profile
bash <export>/host/capture-evidence.sh clean firmware-root  # keep the finished profiles
```

`clean` (needing only `SIGNET_VM` and `SIGNET_EVIDENCE`) checks every such path
first and removes nothing unless every check passes, and it holds the same per-VM
lock the capture holds, so it can never run during a capture; it does not create a
`SIGNET_VM` or `SIGNET_EVIDENCE` that does not already exist. It refuses a
symlinked `SIGNET_VM` or `SIGNET_EVIDENCE` in any form (including a trailing slash
or a symlinked parent component), a path that is not a real directory, a symlink
at a target path, and any directory whose `output/qemu.pid`, `tpm/swtpm.pid` or
`work/tpm.*/swtpm.pid` names a live process (it says so, so the guest can be
stopped first with `host/stop-vm.sh`). It also refuses `SIGNET_VM` or
`SIGNET_EVIDENCE` equal to `/` or to `$HOME`, or containing a newline. A symlink
inside a directory it created is unlinked, not followed, by the removal, and a
now-empty top-level root is dropped (the per-VM lock file keeps `SIGNET_VM` in
place). A single-profile rerun still needs a fresh export: an earlier build or demo
run leaves files behind, so the byte-exact export check refuses the dirty tree.
When recovering a partially finished `all` run, name the unfinished profiles so the
finished bundles are kept.

Without `SIGNET_CAPTURE_DIR`, `host/demo.sh` behaves exactly as before.

### Baseline exports

For **each** phase the demo copies this exact local input set into
`exports/<phase>/`, together with `serial.log` and `key.fingerprint`:

| File | Origin |
|---|---|
| `ak.pem` | Enrolled public AK; public half only |
| `reference-orig.pcrs` | Accepted genuine release PCRs, 96 raw bytes in order 8/9/10 |
| `pcrs.bin` | Current boot's `tpm2_pcrread -o /tmp/signet-pcrs.bin sha256:8,9,10`, binary-safe |
| `quote.msg`, `quote.sig` | Current boot's `signet-quote` output |
| `quote-eventlog` | That quote's eventlog (the codelab's `eventlog`, copied under this name) |
| `nonce.hex` | The exact host challenge passed to `signet-quote` |

Per-phase gate result and quote result:

| Phase | Gate result | Quote against release |
|---|---|---|
| `genuine` | Key unsealed; controller armed | Exit 0 |
| `tampered` | Key stays sealed; no armed line | Exit 1, PCR 9 release mismatch |
| `restored` | Key unsealed; same controller fingerprint | Exit 0 |

### Firmware-root exports

Same file set as baseline. PCR files are 128 raw bytes in
order 4/8/9/10. `pcrs.bin` and the quote must select SHA-256 PCRs 4/8/9/10.

| File | Origin |
|---|---|
| `ak.pem`, `reference-orig.pcrs` | As baseline, but the reference is 4/8/9/10 |
| `pcrs.bin` | `tpm2_pcrread -o /tmp/signet-pcrs.bin sha256:4,8,9,10` |
| `quote.msg`, `quote.sig`, `quote-eventlog`, `nonce.hex` | The firmware-boot quote |

The release application and its Authenticode digest stay in the private directory.
The published reference hash pins the expected PCR 4 along with PCRs 8/9/10.

| Phase | Gate result | Quote against release |
|---|---|---|
| `genuine` | Key unsealed; controller armed | Exit 0 |
| `firmware-tampered` | Key stays sealed; no armed line | Exit 1, firmware PCR 4 prediction mismatch; PCRs 8/9/10 unchanged |
| `firmware-restored` | Key unsealed; same controller fingerprint | Exit 0; all four PCRs match the release |

### vTPM exports

Three attest phases (`genuine`, `tampered`, `restored`) plus the top-level
`state_checks.json`; no gate log. The reference is the host-predicted
`expected.pcrs` produced by `image/build-vtpm-images.sh`, not a guest-enrolled
reference.

| File in `SIGNET_WORK` | Origin |
|---|---|
| `ak.pem` | Guest-emitted attestation public key |
| `expected.pcrs` | Host-predicted reference, 96 raw bytes in order 8/9/10 |
| `pcrs.bin` | Guest-emitted live PCR read, 8/9/10 |
| `eventlog` | Guest `signet-measure` log in source order (v2: header line, then one entry per measured file) |
| `quote.msg`, `quote.sig`, `nonce.hex` | The quote over the nonce built into the phase image |

The guest must measure exactly the manifest entries in
`image/build-vtpm-images.sh`, in source order, mapped to `/proc/boot/`. That
list is read from the pinned source commit at verify time (never the working
copy), and the tampered phase must change only the `/proc/boot/signet-measure`
digest at PCR 9.

What a vTPM bundle shows is internal consistency: each phase's quote verifies
under the attestation key the guest created in that run, answers the nonce
recorded with it, and (except the tampered phase) its PCRs equal the host's
prediction from the built image. Each run starts a fresh software TPM and creates
a new key, so the AK pin is the run's own output, not an independently enrolled
identity, and anyone can sign a matching bundle under a key of their own. The
nonces are generated by the host when the inner images are built;
`host/capture-evidence.sh` always rebuilds, so each capture has its own nonces,
while `host/demo-vtpm.sh --run-only` reuses the last build's. That the run
happened rests on the maintainers' recorded run. The five state-integrity checks
are recorded-local observations, not attestation, and the verifier reports them
as unauthenticated.

### Host-chain exports

The outer host measures its own backend files (`host/vtpm-host-measure.list`) into host
PCRs 8/9/10 and quotes them under a persistent host AK. Two host quotes are recorded: the
genuine host, and the same host after `/data/vdev-tpm-tis.so` is altered. Each host quote's
qualifying data is a digest that binds a fresh host nonce, the guest id, the guest AK qualified name
and the guest's genuine quote (`vtpmd --bind-quote`, `signet-vtpm-bind-v2`). The two host
quotes use two different nonces, so the tampered quote is not a replay of the genuine one.

The verifier checks, for this profile:

- each host quote against its own replayed log (signature, nonce, quote-to-log binding), the
  genuine one against the release reference (exit 0) and the tampered one against it
  (exit 1, PCR 8, and only the `/data/vdev-tpm-tis.so` entry changed);
- the guest quote carried with the bundle (`bind-quote.msg`, `bind-quote.sig`, `bind-ak.pem`,
  `bind-reference.pcrs`): `bind-ak.pem` must be the pinned `--guest-ak-sha256`, the signature
  must verify under it, and the quote's `qualifiedSigner` must equal the pinned
  `--guest-ak-name`. That is the AK's qualified name as the TPM reports it (`tpm2_readpublic -q`
  at provisioning), not the plain object name; the two differ because a qualified name also
  covers the parent chain. The quote is parsed in full: `TPM_ST_ATTEST_QUOTE`, exactly one SHA-256
  selection of PCRs 8, 9 and 10 as a canonical three-byte bitmap, a 32-byte nonce and no
  trailing bytes. A signed attestation of another kind (for example `TPM_ST_ATTEST_TIME`),
  of other PCRs, or with extra bytes is refused;
- the guest quote against the genuine guest state: `bind-reference.pcrs` is the guest's
  release reference (its PCRs 8, 9 and 10, 96 bytes), it must be the pinned
  `--guest-reference-sha256`, and the quote's `pcrDigest` must equal the SHA-256 of that file.
  A validly signed quote of a tampered guest, or of another guest, has another digest and is
  refused. `host/verify-host-chain.sh` pins the guest's `expected.pcrs` from the same run;
- each host quote's qualifying data against the digest recomputed from its own pinned nonce,
  `--guest-id`, `--guest-ak-name` and that guest quote.

`host/verify-host-chain.sh` takes the release reference from `host-reference.pcrs`, which
`host/demo-vtpm.sh` predicts on the build host (`host/vtpm-reference.py predict`) from the
built files before the host runs anything, not from this run's own log. The script then
requires the run's genuine host log to replay to exactly that prediction. The live script also
requires the sealed vTPM state to refuse to open on the tampered host with the exact
message `vtpmd: host key unseal failed rc=0x99d` (policy failure), and to open again once the
file is restored.

What this does not establish: the host AK and the guest AK are the run's own output (the
host creates its AK, the guest creates its AK at provisioning), so the pins are not
independently enrolled identities. The verifier compares the guest quote's `qualifiedSigner`
with the pinned name and checks the signature under the pinned key; it does not derive the
name from the key. The build host that computes the prediction, and the copy of its files to
the Hypervisor host, are trusted. The bundle is recorded-local evidence from one run.

Two further limits apply to what the vTPM bundles record. First, `vtpmd --host-pcr-policy`
unseals its state key through a salted, parameter-encrypted policy session. The test in
`vtpmd/test-daemon.py` checks that behaviour against `swtpm` (the key unseals, and after a
host PCR 8 extend the unseal is refused with `rc=0x99d`). It does not capture the host TPM
transport, so the encryption of that session on the wire is not tested. Second, the
`vdev-tpm-tis` device cannot signal a guest reset to `vtpmd`, so the trial restarts `vtpmd`
before each guest boot to give the guest a power-on TPM.

## Capture and pack local files

`host/capture-evidence.sh` runs these commands; they are listed here so anyone
can rerun or audit any step. For one baseline phase exported to
`$EXPORTS/genuine`:

```bash
PINS=(--source "$SIGNET_SOURCE" --commit "$SIGNET_SOURCE_COMMIT"
      --profile signet-baseline-pcr8-10-v1
      --ak-sha256 "$AK" --reference-sha256 "$REF" --key-fingerprint "$KEY")
mkdir -p "$OUT/captures"
python3 host/verify_evidence.py capture --phase genuine --work "$EXPORTS/genuine" \
    --serial "$EXPORTS/genuine/serial.log" --output "$OUT/captures/genuine" "${PINS[@]}"
# ... the same for tampered and restored ...
python3 host/verify_evidence.py pack --captures "$OUT/captures" --output "$OUT/bundle" \
    --evidence-class recorded-local "${PINS[@]}"
python3 host/verify_evidence.py verify "$OUT/bundle" "${PINS[@]}"
```

The firmware profile uses `--profile signet-firmware-root-v1`, the phases
`genuine`, `firmware-tampered` and `firmware-restored`, and the same remaining
pin arguments as baseline. Do not add an EFI digest to capture, pack or verify.
The vTPM profile uses
`--profile signet-vtpm-stage2-v1` with the three phases `genuine`, `tampered`
and `restored` captured from the demo's per-phase work directories (no
`--serial`, no `--key-fingerprint`), plus the top-level `state_checks.json`
recording the five state-integrity checks.

Each capture reads one phase's own export directory. Outputs must not already exist, including empty directories and dangling links.
The output parent must exist. After validation, content and metadata are copied
to a private staging directory on the destination filesystem. Only a successful
copy is published by a single native no-replace rename. Copy/metadata failures
remove that staging directory and leave the final output absent. A destination
created before the rename is preserved, including an empty directory; that
conflict returns 1. This is publication atomicity, not a power-loss durability
or recovery guarantee.

Windows may report access denied (WinError 5) when the destination is occupied.
That error is classified as conflict 1 only when the destination exists after
the failed no-overwrite rename; access denial without a destination remains
operational 2. This diagnostic existence check is not an atomic snapshot.

Windows uses its no-overwrite `os.rename`; Linux requires libc `renameat2` and
filesystem/kernel support for `RENAME_NOREPLACE`. Unsupported platforms or APIs
fail with operational status 2; there is no overwrite-capable fallback.

Keep the source repository, input files, all input ancestors, and output parent
stable and trusted while a command runs. Initial `lstat` checks reject static
links/reparse points but are separate from `open`; they do not prevent concurrent
replacement between those calls. Integrity-checked snapshot protection begins
only once each artifact's bytes have been read, checked against the manifest
and copied into the private verification directory.

For generated test data, `pack` must use `--evidence-class synthetic`. That label
is retained and printed by `verify` as `unsigned operator-declared class=synthetic`.
Synthetic bundles are tests, never recorded evidence. Do not relabel them as
recorded evidence. Gate/controller lines are unauthenticated observations
outside the signed quote; `recorded-local` observations remain unauthenticated.

## Directory format

The bundle is a directory, with no executable, archive extraction or guest image.
Each profile is one bundle with its own phase directories:

```text
manifest.json
genuine/   ak.pem release.pcrs eventlog pcrs.bin quote.msg quote.sig nonce.hex gate.log checks.json
tampered/  ...                                                    gate.log checks.json
restored/  ...                                                    gate.log checks.json
```

The firmware bundle uses `genuine/`, `firmware-tampered/`, `firmware-restored/`
with the same per-phase files (PCR files are 128 bytes). Current releases have
no EFI image, have `null` in the manifest's `efi_authenticode_sha256` field, and
record `--pcr4` (the reference's PCR 4) in the command transcripts. The vTPM bundle has `genuine/`, `tampered/` and `restored/` directories
without `gate.log`, plus a top-level `state_checks.json`. The host-chain bundle
has `genuine/` and `tampered/` directories plus the top-level `bind-quote.msg`,
`bind-quote.sig`, `bind-ak.pem` and `bind-reference.pcrs` (the guest's quote the host quotes
bind to, its signature, the guest AK and the guest's release reference). The two-guest bundle
has `guest-a/` and `guest-b/` directories.

`manifest.json` keys: `profile`, `evidence_class`, `source`, `ak_sha256`,
`reference_sha256`, `files`, `key_fingerprint` (baseline and firmware),
`efi_authenticode_sha256` (firmware, null for private-EFI captures), `bind_nonce`, `tampered_bind_nonce`,
`guest_id`, `guest_ak_name`, `guest_ak_sha256` and `guest_reference_sha256` (host-chain), and
`guest_b_ak_sha256` and `guest_b_reference_sha256` (two-guest). `source` carries
`commit`, `tree`, `verifier_sha256`, `log_format` (1 or 2, from the pinned commit's
`src/measure/signet-measure.c`), the ordered `pcr9_paths` for the baseline and firmware
profiles, `vtpm_inventory` for the vTPM and two-guest profiles, and `host_chain_inventory`
for the host-chain profile. `files` maps every relative artifact path to
`{ "sha256": ..., "size": ... }`.

Each `checks.json` records the profile, source, phase and the independent
`reference`/`verify` command transcripts (argv, return code, LF-normalized
stdout/stderr) using fixed relative filenames, so transcripts rerun identically
on another host.

## Profile checks

All profiles fail closed: only exactly 0 is a pass. Each phase's `pcrs.bin` and
`release.pcrs` must be exactly the profile's PCR byte count; quotes must select
exactly the profile's PCR set with a canonical three-byte bitmap and no trailing
bytes; nonces must be 32-byte lowercase hex; event logs must be canonical (for v2, the
exact header line first) and
the PCR 9 inventory (baseline/firmware) or the vTPM guest inventory must match
the pinned source.

- Baseline and firmware: the genuine and restored gate logs must record one
  start and one armed controller whose fingerprint equals `--key-fingerprint`;
  the tampered gate log must record only the policy refusal.
- Baseline: `reference` must exit 0 in every phase; the local quote must verify
  against the replay (0); the release check must be 0/1/0 with the tampered
  failure naming PCR 9; genuine and restored must be identical, and the tamper
  must change exactly the PCR 9 controller digest.
- Firmware: the quote's signed digest must equal the SHA-256 of the guest's live
  `pcrs.bin` (4/8/9/10 in TPM order); `reference --pcr4` must exit 0
  for genuine/restored and fail with `replay disagrees ... on PCR 4` for
  firmware-tampered; `verify --pcr4` against the release must be
  0/1/0 (genuine/firmware-tampered/firmware-restored) with the tampered failure naming the firmware PCR 4 prediction; the
  tampered `pcrs.bin` must keep PCRs 8/9/10 equal to the release. The bundle
  shows that the tampered boot's PCR 4 differs from the pinned release PCR 4 while
  PCRs 8/9/10 hold; it does not show which byte of the image changed.
- vTPM: every phase's quote must verify against its own replayed PCRs (signature,
  nonce and quote-to-log binding), and `verify --require-signet-pcrs` against the
  pinned host-predicted reference must be 0/1/0 with the tampered failure naming
  PCR 9; there is no gate phase. The five state checks record PASS in
  `state_checks.json`. The tampered phase is held to the same standard as the others: its
  quote must also verify (exit 0) against its own replayed, tampered PCRs, so a zero
  signature, a copied genuine quote, a wrong nonce or a log that does not replay is
  rejected, not accepted as "a failure".
- Host-chain: see the host-chain exports above.
- Two-guest: each guest passes the vTPM checks under its own AK, nonce and reference
  (`guest-a` under the main pins, `guest-b` under `--guest-b-ak-sha256` and
  `--guest-b-reference-sha256`); the two AKs, nonces and references must all differ, and both
  logs must be the format the pinned commit writes. The bundle does not show that the guests
  ran at the same time: the `concurrent` evidence is the live log of
  `host/vtpm-two-guest.sh`, which proves overlap only when both guests had announced their
  start before either reported ready. Every two-guest boot is held for 20 seconds
after it starts (an optional third field in the guest's baked input file), so the second
guest has started before the first finishes. The guests run without `--host-pcr-policy`, so their
  state is not sealed to the host PCRs.
- Event log format: the format comes from the pinned commit, never from the bundle (see the
  top of this document). The verifier reads every log with that format expected, passes
  `--log-format 2` to `reference` and `verify` when it is 2 and no flag when it is 1, treats
  the header as part of the canonical log form, and records the flag in the `checks.json`
  transcripts. A log of the other format, in any phase or for either guest, is refused; a v2
  log rewritten as the v1 log that replays to the same PCRs is refused for the same reason.

Exit statuses for all three commands and profiles:

| Status | Meaning |
|---|---|
| 0 | All required checks passed; `capture`/`pack` published its output |
| 1 | Invalid, modified, contradictory or unsupported evidence/pins |
| 2 | CLI usage error or operational error, such as unavailable Git objects, unreadable files, subprocess launch failure or timeout |

Both 1 and 2 reject the evidence. Consumers must require exactly 0.

## Host tests

```bash
python3 -m unittest discover -s tests
```

`tests/test_evidence.py` covers the baseline profile and the offline Git/
publication boundaries. `tests/test_evidence_profiles.py` covers the
firmware-root, vTPM, host-chain and two-guest profiles with synthetic signed quotes via the actual
pinned verifier; every profile check is shown to reject a tampered input. Tests
create temporary files under `build/` and an in-memory signing key; no fixture
is a recorded run. The synthetic firmware fixture uses a layout-valid PE32+
image so the verifier's PCR 4 prediction is genuinely exercised.

Run WSL tests from an owned Linux-native checkout with populated local Git
objects, never a copied Windows worktree `.git` pointer. These host checks do not
replace a capture from a clean export on a clean VM.

## Report JSON for the evidence inspector

`host/inspect.html` is a standalone page. It loads a `signet-report-v1` JSON file only
through its file picker or by drag and drop, reads it with `FileReader` and `JSON.parse`,
and runs no code from the file. It works from `file://` and shows only the sections that
the loaded JSON contains. The producer is `host/verify_evidence.py verify --json`,
which writes the `signet-report-v1` JSON for the verified bundle.

```json
{
  "schema": "signet-report-v1",
  "commit": "<source commit>",
  "evidence_level": "L1 | L2 | L3",
  "profiles": [
    {
      "profile": "<profile name>",
      "verdict": "PASS | FAIL",
      "evidence_class": "<free text>",
      "phases": [
        {
          "name": "<phase name>",
          "role": "<free text>",
          "verdict": "PASS | FAIL",
          "pcrs": [8, 9, 10],
          "gate": "OPEN | CLOSED | NA",
          "file_diffs": [
            {"status": "CHANGED | MISSING | UNEXPECTED", "pcr": 8, "path": "/bin/x",
             "expected": "<hex>", "got": "<hex>"}
          ]
        }
      ],
      "state_checks": [
        {"name": "<check>", "verdict": "PASS | FAIL", "detail": "<free text>"}
      ]
    }
  ]
}
```

`evidence_level` is fixed by the profile: `L1` for the baseline, firmware and vTPM stage 2
profiles, `L2` for the host-chain profile and `L3` for the two-guest profile. `verify`'s
`--evidence-level` is optional and must equal that value; any other value is refused.

Every field except `schema` is optional. `phases` fills the verdict table and, for phases
whose `pcrs` include 4, the PCR 4 table. `state_checks` fills the state-check table.
`file_diffs` come from the guest's own event log and are not attested. A section with no
data is not drawn.

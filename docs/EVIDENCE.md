# Offline evidence bundles

`host/verify_evidence.py` captures already exported local files, packages them, and
independently checks a bundle without QNX, a TPM, a VM, SSH or a listening port.
It uses the existing `host/signet-verify` from an explicitly pinned local Git
commit. It does not invoke `host/demo.sh`, `host/demo-vtpm.sh`, `host/vtpm-trial.sh`
or any build/boot helper. `host/capture-evidence.sh` is the producer: it runs those
demos on a VM, keeps each phase's files apart, and then runs this tool.

Three profiles are supported, one per bundle, all verified by the same tool. The
event logs `signet-measure` writes in this release carry the header line
`# signet-eventlog-v2` and bind each path into the extended value; see
[the event log versions](measurement.md#event-log-versions-and-per-file-diagnostics).
The tool accepts a v2 log (header first, then one canonical line per measurement) and a
v1 log (no header), reads the version from the log, and passes `--log-format 2` to the
pinned `signet-verify` for `reference` and `verify` when the log is v2. The recorded
transcripts in `checks.json` therefore show the flag, and a header that is removed or
added fails the replay against the PCRs. v1 stays supported for bundles captured from
older commits, whose pinned verifier has no `--log-format`.

| Profile | PCRs | Phases | Produced from |
|---|---|---|---|
| `signet-baseline-pcr8-10-v1` | SHA-256 8/9/10 | `genuine`, `tampered`, `restored` | `host/capture-evidence.sh baseline` (`host/demo.sh all`) |
| `signet-firmware-root-v1` | SHA-256 4/8/9/10 | `genuine`, `firmware-tampered`, `firmware-restored` | `host/capture-evidence.sh firmware-root` (`host/demo.sh firmware-root`) |
| `signet-vtpm-v1` | SHA-256 8/9/10 | `genuine` | `host/capture-evidence.sh vtpm` (`host/demo-vtpm.sh`, stage 1) |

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
- Firmware profile only: `--efi-authenticode-sha256`, the Authenticode SHA-256 of
  the release EFI application. That is the digest firmware extends into PCR 4,
  after its fixed calling-action and separator events.

The release EFI image contains QNX material, so it is never published, never
enters a bundle and is not needed to verify one. Only its Authenticode digest is
pinned. `host/capture-evidence.sh` computes it from the image the capture booted:

```bash
python3 host/signet-verify efi-digest release.efi
```

The digest is recomputable by anyone who has the same QNX SDP release and the
published build key; it has not yet been independently reproduced for this commit.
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
python3 host/signet-verify efi-digest "$SIGNET_VM/output/ifs.bin"
```

The published `build-ssh-ident.pub` must be used unchanged — its comment included —
under exactly that relative name, because both the file's content and the recorded
`local/build-ssh-ident.pub` path enter the image digest (two builds from different
VM and source directories give the same digest under this recipe). No private key and
no boot are needed. The resulting digest must equal the pinned
`--efi-authenticode-sha256`.

With `SIGNET_VM`, `SIGNET_PORT` and `SIGNET_WORK` set,
`host/repro-check.sh "$COMMIT"` builds the commit twice from two different paths
and reports whether the image is byte-identical, so a mismatch there means the
digest is not recomputable on that host. `repro-check.sh` runs the full
`host/demo.sh build`/`reference` path, which boots the guest, so it also needs
`SIGNET_SSH_KEY` (the private key) and `SIGNET_SSH_IDENT` exported. The verifier
itself only ever uses the digest. A wrong digest fails closed: the genuine phase's
PCR 4 replay and quote then disagree with the signed PCRs. A missing one is a usage
error, exit 2.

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
not TPM hardware, an EK certificate or a trusted firmware origin. The firmware
`--efi-authenticode-sha256` identifies the release application that predicts
PCR 4; it does not prove which image the guest booted. The key fingerprint pin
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
export SIGNET_VTPM_PORT=<unused port>
export SIGNET_ARM_TOOLS=<root holding usr/bin/qemu-system-aarch64>
bash <export>/host/capture-evidence.sh all     # or baseline, firmware-root, vtpm
```

Every variable is required, `SIGNET_SWTPM` and `SIGNET_SSH_KEY` for every profile;
`SIGNET_VTPM_PORT` and `SIGNET_ARM_TOOLS` only when the vTPM profile runs. The only
default is `SIGNET_LOCK`, `$HOME/qnx-vm.lock`. `SIGNET_SSH_KEY` is an absolute path
to a private key; its `.pub` is the `mkqnximage --ssh-ident` and the guest SSH key,
and the capture copies that `.pub` into the publish directory as
`build-ssh-ident.pub`. Generate it without a passphrase and with a neutral
comment, so the published `.pub` carries no user or host name:

```bash
ssh-keygen -t ed25519 -N '' -C signet-evidence-build -f <key path>
```

The private key is never printed or published; the script prints only its path.
Run as a normal user, not root (root's `tar` preserves archive modes and fails the
export check). The script prints every value it uses. It:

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
  these may ever be published;
- for baseline and firmware-root, runs `host/demo.sh` with `SIGNET_CAPTURE_DIR`
  set. The demo then boots the provisioned release once more, so the `genuine`
  phase comes from a boot where the gate unseals the key. After every phase it
  copies a fresh PCR read, that phase's quote, nonce and quote event log, the
  accepted reference, the AK, `key.fingerprint` and the serial log into
  `exports/<phase>/` before the next boot can replace them;
- for vTPM, runs `host/demo-vtpm.sh` at stage 1 with a full image build, so the
  inner image embeds a nonce the host generated for this capture;
- runs `capture` for each phase, then `pack` and `verify`, and writes the pins to
  `pins.txt`: the pin arguments on the first line, without `--source`, and the
  SHA-256 of `git -c tar.umask=0002 archive --format=tar <commit>` on the second;
- requires the publish directory `$SIGNET_EVIDENCE/<profile>`, which must not
  exist beforehand, to end up holding exactly `bundle/` (with only the files its
  manifest lists), `pins.txt` and `build-ssh-ident.pub`, and to name none of the
  local paths it was given. Otherwise it exits 1 and renames the directory to
  `$SIGNET_EVIDENCE/<profile>.rejected`, which must not be published; a pre-existing
  `<profile>.rejected` is refused rather than overwritten.

Publish only `bundle/`, `pins.txt` and `build-ssh-ident.pub`.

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

The release EFI application stays in the demo's work directory; only its
Authenticode digest is pinned.

| Phase | Gate result | Quote against release |
|---|---|---|
| `genuine` | Key unsealed; controller armed | Exit 0 |
| `firmware-tampered` | Key stays sealed; no armed line | Exit 1, firmware PCR 4 prediction mismatch; PCRs 8/9/10 unchanged |
| `firmware-restored` | Key unsealed; same controller fingerprint | Exit 0; all four PCRs match the release |

### vTPM exports

A single `genuine` phase; no gate log. The reference is the host-predicted
`expected.pcrs` produced by `image/build-vtpm-images.sh`, not a guest-enrolled
reference.

| File in `SIGNET_WORK` | Origin |
|---|---|
| `ak.pem` | Guest-emitted attestation public key |
| `expected.pcrs` | Host-predicted reference, 96 raw bytes in order 8/9/10 |
| `pcrs.bin` | Guest-emitted live PCR read, 8/9/10 |
| `eventlog` | Guest `signet-measure` log (v2: header line, then the four source-defined entries) |
| `quote.msg`, `quote.sig`, `nonce.hex` | The quote over the nonce built into the inner image |

The guest must measure exactly `devc-tpm` (PCR 8), `libtss2-tcti-device.so.0`
and `signet-measure` (PCR 9), and `vtpm-guest.sh` (PCR 10), in that order. That
list is a constant in the tool, kept equal to the manifest in
`image/build-vtpm-images.sh` by a test; it is not read from the pinned commit.
`pack` records the `--require-signet-pcrs` verification.

What a vTPM bundle shows is internal consistency: the quote verifies under the
attestation key the guest created in that run, answers the nonce recorded with
it, and its PCRs equal the host's prediction from the built image. Each run starts a
fresh software TPM and creates a new key, so the AK pin is the run's own output,
not an independently enrolled identity, and anyone can sign a matching bundle
under a key of their own. The nonce is generated by the host when the inner image
is built; `host/capture-evidence.sh` always rebuilds, so each capture has its own
nonce, while `host/demo-vtpm.sh --run-only` reuses the last build's. That the run
happened rests on the maintainers' recorded run.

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
`genuine`, `firmware-tampered` and `firmware-restored`, and adds
`--efi-authenticode-sha256 "$EFI"`. The vTPM profile uses
`--profile signet-vtpm-v1`, the single phase `genuine` captured from the demo's
work directory with no `--serial`, and no `--key-fingerprint`.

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
with the same per-phase files (PCR files are 128 bytes) plus no image: the
release EFI application is recorded only as `efi_authenticode_sha256` in the
manifest. The vTPM bundle has a single `genuine/` directory without `gate.log`.

`manifest.json` keys: `profile`, `evidence_class`, `source`, `ak_sha256`,
`reference_sha256`, `files`, `key_fingerprint` (baseline and firmware) and
`efi_authenticode_sha256` (firmware). `source` carries
`commit`, `tree`, `verifier_sha256`, and the ordered `pcr9_paths` for the
baseline and firmware profiles. `files` maps every relative artifact path to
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
  `pcrs.bin` (4/8/9/10 in TPM order); `reference --efi-authenticode` must exit 0
  for genuine/restored and fail with `replay disagrees ... on PCR 4` for
  firmware-tampered; `verify --efi-authenticode` against the release must be
  0/0/1 with the tampered failure naming the firmware PCR 4 prediction; the
  tampered `pcrs.bin` must keep PCRs 8/9/10 equal to the release. The bundle
  shows that the tampered boot's PCR 4 differs from the release prediction while
  PCRs 8/9/10 hold; it does not show which byte of the image changed.
- vTPM: `reference` must exit 0 and equal the pinned host-predicted reference;
  `verify --require-signet-pcrs` must exit 0; there is no gate phase.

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
firmware-root and vTPM profiles with synthetic signed quotes via the actual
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
the loaded JSON contains. The producer, `signet-verify --json`, is being built separately
and is not part of this branch, so no tool here writes this file yet.

```json
{
  "schema": "signet-report-v1",
  "commit": "<source commit>",
  "evidence_level": "<free text>",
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
          "gate": "OPEN | CLOSED",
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

Every field except `schema` is optional. `phases` fills the verdict table and, for phases
whose `pcrs` include 4, the PCR 4 table. `state_checks` fills the state-check table.
`file_diffs` come from the guest's own event log and are not attested. A section with no
data is not drawn.

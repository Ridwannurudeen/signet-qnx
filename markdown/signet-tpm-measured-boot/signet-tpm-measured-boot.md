id: signet-tpm-measured-boot
title: TPM measured boot on QNX with Signet
summary: Use a TPM driver and TCTI to measure a QNX boot, verify a quote, and gate a sealed key against the measurement.
categories: Security, Getting Started
tags: intermediate
platforms: QEMU
published:
featured: false
status: draft
feedback_link: https://github.com/qnx/codelabs/issues

# TPM measured boot on QNX with Signet

> **Version note.** This tutorial follows the Signet source tree it ships in. The image seals to
> PCRs 8,9,10,11 (4,8,9,10,11 on UEFI) and the event log carries each file's path, so the
> commands below set both up. The standalone lab in [docs/codelab.md](../../docs/codelab.md)
> covers the same ground in a shorter form.

## Overview

Build a QNX 8.0 image with a TPM 2.0 resource manager and a device TCTI. The image
measures selected boot files, software and configuration. On the host, replay the event
log and verify a TPM quote against a reference. Then change a measured program and see
the quote rejected and its key remain sealed.

The lab uses QEMU and a software TPM. It does not need a physical TPM. The walkthrough
assumes a trusted initial image and attestation key; its security limits are described in
the final step.

The default BIOS path of this lab was walked end to end in QEMU on an earlier commit of
this tree. The commands changed since then (path-bound log format, PCR 11, security
policy) are checked against this checkout's scripts by
`tests/test_codelab_host_preparation.py` but have not been walked again in full.
The optional firmware section has not been walked in this format. Use the checkout this file
ships in; do not use an older one for these steps.

You will follow this path:

```text
TPM interface -> /dev/tpm0 -> device TCTI -> measurement, gate and quote
                                                  |
                                           PCRs and event log
                                                  |
                   sealed-key gate <- PCRs -> quote -> host verifier

After the gate: tabrm -> device TCTI -> /dev/tpm0 (shared clients)
```

## Set up the lab

Use the Signet checkout this file ships in. Run the following
commands in a Bash shell on a Linux host from the checkout root, and keep
that shell open. Commands sent by `lab_guest` run on the QNX guest.

You need:

- QNX SDP 8.0 installed at `~/qnx800`. Obtain and accept the applicable QNX licence
  before installing it.
- An x86_64 Linux host (the build helper targets Ubuntu 24.04), `qemu-system-x86_64`
  with TPM support, and an SSH keypair at `~/.ssh/id_ed25519` and
  `~/.ssh/id_ed25519.pub`. The private key must have no passphrase, or be loaded in an
  agent; the commands below never prompt. The image builder installs the public key for
  guest access. The runner uses KVM when `/dev/kvm` is writable, otherwise TCG.
- `bash`, `make`, `gcc`, `g++`, `git`, `python3` 3.9 or newer, `pkg-config`, `ssh`,
  `ssh-keyscan`, GNU coreutils (including `timeout`), `apt-get`, `dpkg-deb` and `sgdisk`
  (for the image wrapper's GPT paths), plus the usual shell tools used by the build
  scripts, including `awk`, `sed`, `grep`, `find` and `perl`.
  The configured package sources must provide the packages listed in
  `host/build-swtpm.sh`. That helper downloads and unpacks dependencies into a private
  directory; retain its build directories. The verifier also needs either Python's
  `cryptography` package or the `openssl` command.
- Linux procfs and Python's `os.pidfd_open` / `signal.pidfd_send_signal` for the
  PID-owned recovery below. The lab checks this support before boot; recovery must
  run as the user that owns this VM. Keep exclusive use of this VM throughout shutdown
  and recovery; no other launcher may reuse this allocation.
- The licensed SDP's `qcc`, target TSS libraries and `tpm2-tools`, `mkqnximage` and
  its filesystem builders. Firmware mode additionally needs the files and tools in
  **Optional: configured firmware measurement** below. Do not copy SDP binaries into
  the source repository.

Allocate a free local SSH port to this lab and export it as `SIGNET_PORT` before
continuing. On a shared machine, use the owner's allocation, not another guest's port.
Choose a new image directory: the block uses `$HOME/vm-signet-codelab` unless you
export `SIGNET_VM` as another canonical absolute path first.

```bash
set -euo pipefail
umask 077
: "${SIGNET_PORT:?export an unused local port allocated to this lab}"
export SIGNET_VM="${SIGNET_VM:-$HOME/vm-signet-codelab}"
if [ -e "$SIGNET_VM" ] || [ -L "$SIGNET_VM" ]; then
  echo 'Stop: choose a new SIGNET_VM directory before continuing.' >&2
  exit 1
fi
```

The check stops the shell if the directory exists. Choose a different, unused directory
and start again. Keep error checking enabled so a command that returns an error stops
the lab. A launch return alone does not establish SSH readiness. Provisioning creates
persistent TPM objects and enrollment state, so use a fresh VM and TPM state for this
lab. Keep `/data/signet` and `$SIGNET_VM/tpm` together across reboots. A clean image
rebuild replaces `/data`; do not combine it with an old TPM state.

```bash
export QNX_SDP="$HOME/qnx800"
. "$QNX_SDP/qnxsdp-env.sh"
LAB=$(mktemp -d "$HOME/signet-codelab.XXXXXX")
export SIGNET_TOOLS="$LAB/tools"
export SIGNET_SWTPM="$SIGNET_TOOLS/prefix/bin/swtpm"
export SIGNET_ARCH=x86_64 SIGNET_BOOT_MODE=bios SIGNET_TPM_IF=tis
REPO=$(pwd -P)
ALLOCATION="$LAB/bios"

lab_guest() {
  (
    [ -t 0 ] && exec </dev/null
    cd "$ALLOCATION" || exit
    local seconds=$1 checking=yes
    if [ "${3:-}" = enroll ]; then
      if [ -e known_hosts.enrollment-attempted ]; then
        echo 'Stop: initial host-key enrollment was already attempted.' >&2
        exit 255
      fi
      : > known_hosts.enrollment-attempted
      checking=accept-new
    fi
    timeout --kill-after=5s "$((seconds + 15))s" \
      ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 \
      -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=./known_hosts \
      -o "StrictHostKeyChecking=$checking" -p "$SIGNET_PORT" root@127.0.0.1 \
      "timeout -k 5 $seconds $2" || exit $?
    if [ "$checking" = accept-new ]; then test -s known_hosts; fi
  )
}

lab_wait_ssh() {
  local attempt
  for attempt in $(seq 1 24); do
    if [ -n "$(ssh-keyscan -T 5 -p "$SIGNET_PORT" 127.0.0.1 2>/dev/null | grep -v '^#')" ]; then
      return 0
    fi
    sleep 5
  done
  echo 'Stop: the guest sshd did not answer after 24 attempts; diagnose the serial log.' >&2
  return 1
}
```

`LAB` holds the software TPM build, reference and quote files. Keep it for the rest of
the lab; the installed software TPM uses libraries from its build directory.

`lab_guest` sends the literal remote command shown as its second argument. Ordinary
commands and transfers get a 60-second guest limit and a 75-second host limit;
provisioning gets 300 and 315 seconds. Both timeout layers allow five more seconds
before killing a non-exiting command. The guest image must provide `timeout -k`.
These are configured watchdog limits, not measured performance or a real-time guarantee.
Each allocation has its own private `known_hosts`, retained across its reboots. SSH
ignores user configuration and global host-key stores and checks that private store
strictly by default. The single explicit `enroll` call accepts a new key only for the
controlled loopback VM and allocated port, then requires a nonempty store. It does not
replace a changed key or retry enrollment. Trust this initial connection through your
trusted local setup; it is not independent device enrollment. Missing, truncated or
changed established trust is a failure: keep the record and recover, never clear it
to make a connection pass. A fresh UEFI allocation gets a different private store even
when it reuses the port.

## Record shutdown and recovery before boot

The watchdogs above bound helper calls; they do not cover a command the shell exits on
before it reaches them. A readiness, transfer or acquisition failure can exit the
strict-mode shell while QEMU remains alive. The repository's own stop helper
(`host/stop-vm.sh`, which delegates to `host/stop-vm.py`) stops only processes it
identifies as belonging to this allocation, after a bounded best-effort `sync`; this lab
uses `lab_stop` and the recorded `recover.py` so every exit is also receipted.
Until both owned QEMU and swtpm processes have been confirmed exited,
do not release this VM or start another allocation.
On a shared host, hold the exclusive-use reservation in a supervising shell outside
this strict-mode shell, so an error exit cannot release it while a guest survives.

Prepare this private recovery script before boot. It uses only Linux process metadata,
never SSH. It pins both initial PID files and pidfds and verifies executable, launcher
arguments and allocation identity before sending any signal, then confirms both exits.
It escalates TERM to KILL only for those same pidfds. Missing/invalid PID files,
identity mismatch, permission failure or an unconfirmed exit fails closed: keep the
allocation and the artifacts for diagnosis; never guess a PID or remove its file to
bypass recovery.

```bash
python3 -c 'import os, signal; fd = os.pidfd_open(os.getpid()); os.close(fd); assert callable(signal.pidfd_send_signal)'
cat > "$LAB/recover.py" <<'RECOVERY'
import json
import os
from pathlib import Path
import select
import signal
import stat
import sys

record = json.loads(Path(sys.argv[1]).read_text())
vm = Path(record["vm"])
owned = []
descriptors = []

def identity(info):
    return info.st_dev, info.st_ino

def owned_pid(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
            info.st_mode & 0o022):
        raise SystemExit("PID file must be an operator-owned regular file that group and others cannot write")
    os.lseek(fd, 0, os.SEEK_SET)
    raw = os.read(fd, 65)
    text = raw.strip(b" \t\r\n")
    if len(raw) > 64 or not text.isdigit() or int(text) <= 1:
        raise SystemExit("invalid bounded ASCII PID file")
    return info, raw, int(text)

def binding(item, allow_missing=False):
    try:
        fd = os.open(item["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if allow_missing:
            return False
        raise
    try:
        info, raw, pid = owned_pid(fd)
        if identity(info) != identity(item["info"]) or raw != item["raw"]:
            raise SystemExit(f"PID file changed: {item['path']}; retain all survivors")
    finally:
        os.close(fd)
    return True

def exited(poll, wait_ms=0):
    events = poll.poll(wait_ms)
    if any(flags & (select.POLLERR | select.POLLNVAL) for _, flags in events):
        raise SystemExit("pidfd poll error; retain the allocation and PID files")
    return any(flags & select.POLLIN for _, flags in events)

try:
    disk_fd = os.open(record["disk"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    descriptors.append(disk_fd)
    disk_info = os.fstat(disk_fd)
    if not stat.S_ISREG(disk_info.st_mode):
        raise SystemExit("allocated disk must be a regular file")
    for role, filename in (("QEMU", vm / "output/qemu.pid"),
                           ("swtpm", vm / "tpm/swtpm.pid")):
        file_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        descriptors.append(file_fd)
        info, raw, pid = owned_pid(file_fd)
        owned.append(dict(role=role, path=filename, info=info, raw=raw, pid=pid))
    for item in owned:
        fd = os.pidfd_open(item["pid"])
        descriptors.append(fd)
        item["fd"] = fd
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        item["poll"] = poll
    for item in owned:
        role, pid, poll = item["role"], item["pid"], item["poll"]
        if exited(poll):
            raise SystemExit(f"{role}: exited before ownership validation; retain the allocation and files")
        proc = Path(f"/proc/{pid}")
        args = os.fsdecode((proc / "cmdline").read_bytes()).rstrip("\0").split("\0")
        pairs = list(zip(args, args[1:]))
        if role == "QEMU":
            matches = (identity((proc / "exe").stat()) == identity(Path(record["qemu"]).stat()) and
                       args.count("-pidfile") == 1 and
                       ("-pidfile", "output/qemu.pid") in pairs and
                       ("-drive", "file=output/disk-qemu.vmdk,if=none,id=drv0") in pairs)
            disk_matches = False
            for target in (proc / "fd").iterdir():
                try:
                    target_info = target.stat()
                except FileNotFoundError:
                    continue
                if identity(target_info) == identity(disk_info):
                    disk_matches = True
            matches = matches and disk_matches
        else:
            matches = (identity((proc / "exe").stat()) == identity(Path(record["swtpm"]).stat()) and
                       args[0] == record["swtpm"] and
                       args.count("--tpmstate") == 1 and args.count("--pid") == 1 and
                       ("--tpmstate", f"dir={vm}/tpm") in pairs and
                       ("--pid", f"file={item['path']}") in pairs and
                       (proc / "cwd").resolve(strict=True) == vm)
        if exited(poll) or not matches:
            raise SystemExit(f"{role}: PID {pid} does not match this allocation")
    for item in owned:
        binding(item)
    for item in owned:
        role, fd, poll = item["role"], item["fd"], item["poll"]
        for sig, wait_ms in ((signal.SIGTERM, 10000), (signal.SIGKILL, 5000)):
            if exited(poll):
                break
            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                print(f"{role}: exited while stopping")
            if exited(poll, wait_ms):
                break
        if not exited(poll):
            raise SystemExit(f"{role}: exit unconfirmed; retain the allocation and PID files")
    survivors = [item for item in owned if binding(item, allow_missing=True)]
    for item in survivors:
        item["path"].unlink()
    print("confirmed exited: owned QEMU and swtpm; PID files retired")
finally:
    for fd in reversed(descriptors):
        os.close(fd)
RECOVERY

lab_record() {
  mkdir -m 700 "$ALLOCATION" || return
  (set -o noclobber; : > "$ALLOCATION/known_hosts") || return
  chmod 600 "$ALLOCATION/known_hosts" || return
  python3 - "$SIGNET_VM" "$SIGNET_PORT" "$SIGNET_SWTPM" "$LAB" "$REPO" "$ALLOCATION" \
    > "$ALLOCATION/allocation.json" <<'ALLOCATION_RECORD'
import json
import shutil
import sys
from pathlib import Path
vm, port, swtpm, artifacts, repo, allocation = sys.argv[1:]
if not Path(vm).is_absolute() or str(Path(vm).resolve()) != vm:
    raise SystemExit("SIGNET_VM must be a canonical absolute path")
qemu = shutil.which("qemu-system-x86_64")
if qemu is None:
    raise SystemExit("installed qemu-system-x86_64 is required before recording")
json.dump(dict(vm=vm, port=port, swtpm=str(Path(swtpm).resolve()),
               qemu=str(Path(qemu).resolve(strict=True)), disk=vm + "/output/disk-qemu.vmdk",
               known_hosts=allocation + "/known_hosts",
               artifacts=artifacts, repo=repo,
               qemu_pidfile=vm + "/output/qemu.pid", swtpm_pidfile=vm + "/tpm/swtpm.pid",
               serial=vm + "/output/serial.log", recovery=artifacts + "/recover.py"),
          sys.stdout, indent=2)
ALLOCATION_RECORD
  cat "$ALLOCATION/allocation.json" || return
  printf '\nLAB=%q\nALLOCATION=%q\n' "$LAB" "$ALLOCATION"
  printf '\nFresh-shell recovery: timeout --kill-after=5s 40s python3 %q %q\n' \
    "$LAB/recover.py" "$ALLOCATION/allocation.json"
}

lab_stop() {
  local log sync_status=0 recovery_status=0
  SHUTDOWN_REPORTING_STATUS=0
  lab_guest 60 sync || sync_status=$?
  timeout --kill-after=5s 40s python3 "$LAB/recover.py" \
    "$ALLOCATION/allocation.json" || recovery_status=$?
  SHUTDOWN_STATUS=$sync_status
  if [ "$SHUTDOWN_STATUS" -eq 0 ]; then SHUTDOWN_STATUS=$recovery_status; fi
  if [ "$recovery_status" -ne 0 ]; then
    printf 'Exit unconfirmed: retain allocation %s; use the recorded recovery command before releasing it.\n' \
      "$ALLOCATION" >&2 || SHUTDOWN_REPORTING_STATUS=1
  fi
  if log=$(mktemp "$ALLOCATION/shutdown.XXXXXX"); then
    printf 'sync=%s\nrecovery=%s\nRecovery output was shown on the attended terminal.\n' \
      "$sync_status" "$recovery_status" > "$log" || SHUTDOWN_REPORTING_STATUS=1
    printf '%s\n' "$sync_status" > "$log.sync-status" || SHUTDOWN_REPORTING_STATUS=1
    printf '%s\n' "$recovery_status" > "$log.recovery-status" || SHUTDOWN_REPORTING_STATUS=1
  else
    SHUTDOWN_REPORTING_STATUS=1
  fi
  if [ "$SHUTDOWN_REPORTING_STATUS" -ne 0 ]; then
    printf 'Warning: shutdown evidence unavailable or incomplete under %s; terminal statuses: sync=%s recovery=%s.\n' \
      "$ALLOCATION" "$sync_status" "$recovery_status" >&2 || SHUTDOWN_REPORTING_STATUS=1
  fi
  if [ "$SHUTDOWN_STATUS" -ne 0 ]; then return "$SHUTDOWN_STATUS"; fi
  return "$SHUTDOWN_REPORTING_STATUS"
}

lab_record
trap 'rc=$?; trap - EXIT; set +e; if [ "$rc" -ne 0 ]; then printf "%s\n" "$rc" > "$ALLOCATION/failure.$$.status" || printf "Warning: failure receipt unavailable under %s.\n" "$ALLOCATION" >&2; printf "Failure %s; retain %s. Keep the allocation until owned exit is confirmed; if unconfirmed, use its recorded recovery command.\n" "$rc" "$ALLOCATION" >&2; fi; exit "$rc"' EXIT
```

Save the printed allocation record and recovery command outside this shell before
continuing. It names the exact VM, port, repository, private artifacts, serial log,
PID files and recovery script; use canonical absolute paths. Each new allocation needs
a separate record and trust store. The record also names the installed x86 QEMU
executable and allocated disk; the intended private swtpm path need not exist until
the build below. The failure trap preserves the original exit status and a private
receipt; it does not claim that a failed command stopped the guest.

Recovery requires stable parent directories that only you can write, and exclusive
control of the allocation throughout validation and retirement. It pins operator-owned
regular PID files that group and others cannot write, their exact bytes and
device/inode identities before opening both pidfds. A PID is not secret, so a readable PID file is accepted;
the software TPM creates its PID file readable by everyone, subject to the umask.
Initial missing files, ESRCH or a process exiting before identity validation refuse
recovery; they cannot establish an owned exit. QEMU's daemon cwd may be `/`: ownership
requires its actual executable inode, exact launcher pidfile/disk arguments and an open
FD matching the allocated disk's device/inode. swtpm requires its actual executable,
allocation cwd and exact state/pid arguments. Inaccessible required metadata refuses.
After both validated handles confirm exit, daemon self-removal of either PID file is
allowed. Every surviving leaf must still be the original regular file with identical
raw bytes. Both leaves are checked before either survivor is unlinked; replacements,
including same-text files and dangling symlinks, retain all survivors. These checks
are not an atomic stat/unlink transaction against an outside concurrent writer.

For normal shutdown use `lab_stop`, not a bare `host/stop-vm.sh`. It bounds sync with
`lab_guest`, attempts owned recovery exactly once even when sync fails, and records
each step's status. The repository stop helper also stops only identified,
allocation-bound processes; `lab_stop` differs by using this allocation's private
`known_hosts` and by receipting statuses. Keep its
inherited stdout/stderr attached to an attended terminal: do not redirect `lab_stop`
or the fresh-shell recovery command onto the artifact filesystem. Recovery execution
does not depend on creating, writing or reading a log. After critical work, guarded
writes attempt a shutdown summary and independent sync/recovery receipts; the summary
does not capture the terminal transcript. Unavailable evidence produces a warning and
a reporting failure. The function leaves operational `SHUTDOWN_STATUS` and separate
`SHUTDOWN_REPORTING_STATUS` in memory for the optional block. Sync failure takes
precedence over recovery failure, then reporting failure; reporting alone returns 1.
Recovery polls each process for up to ten seconds after TERM and
five after KILL; its outer 40-second watchdog is an additional bound, not exit proof.
Only its explicit confirmation establishes that both processes exited. Any nonzero
sync status remains a failure even after successful cleanup; retain artifacts and do
not continue the measurement trial after an interrupted sync.

The next block is failure-only and is not part of the normal walkthrough order: skip
it on a clean run. Only when a strict-mode readiness, transfer, verifier or shutdown
failure has exited the shell, keep the allocation, open a fresh Bash shell as the same
host user, paste the printed `LAB=` and `ALLOCATION=` assignments, and run the recorded
recovery command with this guarded status receipt:

```text
set -euo pipefail
RECOVERY_STATUS=0
REPORTING_STATUS=0
timeout --kill-after=5s 40s python3 "$LAB/recover.py" \
  "$ALLOCATION/allocation.json" || RECOVERY_STATUS=$?
if [ "$RECOVERY_STATUS" -ne 0 ]; then
  printf 'Exit unconfirmed: retain allocation %s; use the recorded recovery command after diagnosis.\n' \
    "$ALLOCATION" >&2 || REPORTING_STATUS=1
fi
if RECOVERY_LOG=$(mktemp "$ALLOCATION/recovery.XXXXXX"); then
  printf 'recovery=%s\nRecovery output was shown on the attended terminal.\n' \
    "$RECOVERY_STATUS" > "$RECOVERY_LOG" || REPORTING_STATUS=1
  printf '%s\n' "$RECOVERY_STATUS" > "$RECOVERY_LOG.status" || REPORTING_STATUS=1
else
  REPORTING_STATUS=1
fi
if [ "$REPORTING_STATUS" -ne 0 ]; then
  printf 'Warning: recovery evidence unavailable or incomplete under %s; terminal recovery status=%s.\n' \
    "$ALLOCATION" "$RECOVERY_STATUS" >&2 || REPORTING_STATUS=1
fi
if [ "$RECOVERY_STATUS" -ne 0 ]; then exit "$RECOVERY_STATUS"; fi
if [ "$REPORTING_STATUS" -ne 0 ]; then exit "$REPORTING_STATUS"; fi
```

This needs no SDK setup or shell functions and preserves the earlier failure receipt.
It deliberately omits sync when readiness or acquisition has already failed. If shutdown
already logged successful recovery, retain that confirmation and both original statuses;
do not rerun recovery against retired PID files. Never infer exit from a timeout alone.
If recovery cannot confirm both exits, the allocation remains held for diagnosis.

## Build and boot the image

Build the pinned software TPM into a private directory, then build and boot Signet.
The builds run in a subshell with umask 022, so image and software-TPM files get the
same modes as the repository's own builds. The lab shell keeps its private umask, so
every boot's runtime files and this lab's own artifacts stay private to you:

```bash
(
  umask 022
  bash host/build-swtpm.sh
  make ARCH="$SIGNET_ARCH"
  SIGNET_SECPOL=no bash image/build-image.sh
)
bash host/run-vm.sh > "$ALLOCATION/boot-initial.log" 2>&1
```

The image builder uses the SDP's TCG libraries and tools together with Signet's driver,
TCTI, measurement program, gate and controller. `host/run-vm.sh` connects QEMU's TIS
TPM interface to the software TPM. It keeps TPM state in `$SIGNET_VM/tpm` across the
reboots in this lab. Wait for the guest to finish booting before using SSH.

On x86_64 `build-image.sh` applies the Signet security policy by default
(`SIGNET_SECPOL=secure`), which denies root the `/dev/tpm0` device. The commands below
read the TPM as root through `device:/dev/tpm0`, so this lab builds without the policy
(`SIGNET_SECPOL=no`). [docs/measurement.md](../../docs/measurement.md) describes the
policy and the `tabrm:/dev/tpmrm0` path that root uses with it.

The startup sequence is in `image/snippets/post_start.custom`: start the driver,
measure the manifest directly through `device:/dev/tpm0`, run the gate, then start
`tabrm` for shared clients. The gate does not depend on the broker. Successful measurement
creates the root-owned, mode-600 `/dev/shmem/signet-measure.complete` marker; the gate
refuses if that marker is absent or invalid. Before provisioning, the gate reports
that it has no sealed key and does not start the controller.

After boot completes, wait boundedly for the guest's sshd banner, then enroll its host
key once. `lab_wait_ssh` stops the lab with an error, before the one-time enrollment is
spent, if no banner arrives within 24 attempts of at most five seconds each plus a
five-second pause. If the wait or the enrollment fails, stop and diagnose the serial log
and access setup before continuing:

```bash
lab_wait_ssh
lab_guest 60 true enroll
```

## Talk to the TPM

Check the device and broker paths, then send TPM commands directly through the driver:

```bash
lab_guest 60 'ls -l /dev/tpm0 /dev/tpmrm0'
lab_guest 60 tpmprobe
```

`tpmprobe` sends startup, random and PCR-read commands without the TSS. A startup response
may report that firmware has already started the TPM. The probe should exit successfully.

The driver in `src/devc-tpm/main.c` exposes `/dev/tpm0` as a QNX resource manager. A
client writes a command and reads its response. The driver supports partial reads and
rejects another write on the same open until the response is consumed. Its TIS and CRB
implementations are in `src/devc-tpm/tis.c` and `src/devc-tpm/crb.c`.

## Use the device TCTI

Signet's `src/tcti/tcti-device.c` connects the TSS to `/dev/tpm0`. The broker configuration
in `image/etc/tabrm.cfg` loads that device TCTI; the image also installs the broker's
client library under the name used by the TCTI loader.

Ask for random bytes once directly and once through the broker:

```bash
lab_guest 60 \
  "sh -c 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_getrandom 16 -o /tmp/signet-direct-random'"
lab_guest 60 \
  "sh -c 'TPM2TOOLS_TCTI=tabrm signet-tpm tpm2_getrandom 16 -o /tmp/signet-broker-random'"
```

Both commands should complete successfully. `signet-tpm` is a bounded tool runner,
installed in `/proc/boot`; it is not the `tabrm` resource manager. It defaults to
`device:/dev/tpm0` and supervises each tool with a 30-second watchdog. A watchdog
expiry returns 124; ordinary tool errors retain their exit status. The gate shares a
60-second deadline across its TPM calls and cleanup. Expiry is an operational failure,
not proof that a PCR policy rejected the boot. An uncatchable kill between handle
allocation and recording can require manual recovery; bounded calls do not guarantee
automatic recovery from every device or broker failure.

The remaining steps use the device directly. Run one gate workflow at a time through
controller exit; the gate hands the key to the controller over a pipe. It writes the key to a
`/dev/shmem/signet-unseal.*` file first and deletes it as soon as it has opened it, before the controller starts.

## Inspect and replay the measurement

The manifest in `image/etc/signet/measure.list` assigns selected boot files to PCR 8,
Signet and TCG software to PCR 9, and configuration to PCR 10. For each file,
`signet-measure` hashes the bytes, extends the hash into the selected PCR, and records
the event after the extend succeeds. The extended digest also binds the file's path, and
the order of extends matters:

```text
PCR_new = SHA256(PCR_old || SHA256("signet-file-v1" 0x00 path 0x00 SHA256(file)))
```

The manifest lists every `tpm2_*` tool and TSS library the image installs, so a replaced
tool changes PCR 9. The first line of the event log, `# signet-eventlog-v2`, declares this format.

View this boot's event log, then copy it and the guest's PCR values to the host:

```bash
lab_guest 60 'head /dev/shmem/signet-eventlog'
lab_guest 60 \
  "sh -c 'TPM2TOOLS_TCTI=device:/dev/tpm0 signet-tpm tpm2_pcrread -o /tmp/signet-pcrs.bin sha256:8,9,10'"
lab_guest 60 'cat /dev/shmem/signet-eventlog' > "$LAB/eventlog"
lab_guest 60 'cat /tmp/signet-pcrs.bin' > "$LAB/pcrs.bin"
python3 host/signet-verify reference --log-format 2 --eventlog "$LAB/eventlog" \
  --pcrs "$LAB/pcrs.bin" -o "$LAB/reference.pcrs"
```

The reference command should report `verdict: PASS`. `--log-format 2` pins the replay to the
path-bound format `signet-measure` writes; the verifier rejects a log whose header declares another
version. It replays the event log and writes
the reference only if the replay agrees with the PCR values returned by the guest. The
event log is in memory and belongs to the current boot; collect a new log with every
new quote. Do not run `signet-measure` a second time on this boot: that would extend
the PCRs again and change the reference.

This reference is useful as a release reference only if the initial image and the
reference-creation process are trusted. A replay match alone does not establish that trust.

This path uses exactly one SHA-256 bank selecting PCRs 8,9,10. The reference is raw
32-byte digests in that order. The verifier requires the quote to select exactly the
reference's PCRs; omitted PCRs, extra PCRs or extra banks fail verification. The wider
supported user-space range is ordered, unique PCRs 8-15, with PCR 4 allowed only in
firmware mode. At least one PCR from 8-15 is required; PCR 4 alone is unsupported.
Sparse references require the same `--pcrs-selection` on `reference`
and `verify`, matching the event log and optional firmware input. Without an explicit
selection or `--efi`, raw references mean contiguous PCRs starting at 8. Keep
the image's `/system/etc/signet/pcrs` and the provisioning selection equal, and the quote,
reference and verifier selections equal to each other without PCR 11; this walkthrough does not
change the manifest or policy selection.

## Seal a key and start the controller

Send the reference to the guest and provision the TPM:

```bash
cat "$LAB/reference.pcrs" > "$LAB/seal-reference.pcrs"
head -c 32 /dev/zero >> "$LAB/seal-reference.pcrs"
lab_guest 60 "sh -c 'cat > /tmp/signet-reference.pcrs'" < "$LAB/seal-reference.pcrs"
lab_guest 300 \
  'signet-provision /tmp/signet-reference.pcrs /tmp/signet-prov sha256:8,9,10,11'
lab_guest 60 'cat /tmp/signet-prov/ak.pem' > "$LAB/ak.pem"
lab_guest 60 'signet-gate signet-controller' > "$LAB/initial-gate" 2>&1
cat "$LAB/initial-gate"
grep -q 'signet-gate: key unsealed; starting signet-controller' "$LAB/initial-gate"
grep -q 'signet-controller: armed' "$LAB/initial-gate"
```

PCR 11 is the boot window. The sealing reference is the 96 bytes for PCRs 8, 9 and 10 followed by
32 zero bytes for PCR 11, which is its value until `signet-gate` releases the key;
`signet-provision` refuses a reference without PCR 11 or with a non-zero value there. The quote
below leaves PCR 11 out, so `reference.pcrs` stays 96 bytes.

`image/bin/signet-provision` creates an attestation key and a secret sealed to a policy
over the reference PCRs. `signet-gate` satisfies that policy with the live PCRs and
asks the TPM to unseal. On a matching boot, it starts `signet-controller`, which prints
a fingerprint of the key and exits. The gate removes the handoff key file afterward.
Replacement provisioning checks persistent-object ownership against public enrollment
receipts, creates an inactive AK/sealed-key pair and switches generations before
retiring the old pair. Retain the matching `/data/signet` enrollment. Do not re-provision
during the tamper or restoration steps.

The lab copies the attestation key's public half from the guest. For a real verifier,
that key and the release reference must be enrolled through a trusted channel; this
walkthrough does not establish the TPM's identity or verify an endorsement certificate.

## Quote and verify the boot

Generate a fresh challenge, request a quote and bring the signed data and event log
back to the host:

```bash
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/nonce.hex"
lab_guest 60 "sh -c 'cat > /tmp/signet-nonce.hex'" < "$LAB/nonce.hex"
lab_guest 60 'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote sha256:8,9,10'
lab_guest 60 'cat /tmp/signet-quote/quote.msg' > "$LAB/quote.msg"
lab_guest 60 'cat /tmp/signet-quote/quote.sig' > "$LAB/quote.sig"
lab_guest 60 'cat /tmp/signet-quote/eventlog' > "$LAB/quote-eventlog"
python3 host/signet-verify verify --log-format 2 --ak "$LAB/ak.pem" --nonce-file "$LAB/nonce.hex" \
  --quote "$LAB/quote.msg" --sig "$LAB/quote.sig" --eventlog "$LAB/quote-eventlog" \
  --expected "$LAB/reference.pcrs"
```

The verifier should report `verdict: PASS`. It verifies the signature and nonce,
replays the log to the signed PCR digest, and compares the quoted PCRs with the release
reference. A log alone is not proof: the quote binds the replay to the signed digest.

The verifier returns 0 for PASS, 1 for a verification rejection, and 2 for usage,
missing-file or malformed-input errors. A failed transfer or quote acquisition is
not a verifier rejection. Keep acquisition commands outside any expected-failure
`if` block so `set -e` stops on their errors. A timeout (124 or a forced kill such as
137) must also stop the lab. Only the verifier's own exit status and diagnostic can
establish the expected tamper rejection below.

## Change a measured program

Keep the original reference and attestation key. Change the measured controller in the
lab image, flush the change and reboot:

```bash
lab_guest 60 "sh -c 'set -e
cp /system/bin/signet-controller /data/signet-controller.orig
cp /system/bin/signet-controller /system/bin/signet-controller.new
printf x >> /system/bin/signet-controller.new
mv -f /system/bin/signet-controller.new /system/bin/signet-controller
sync'"
lab_stop
bash host/run-vm.sh > "$ALLOCATION/boot-tampered.log" 2>&1
lab_wait_ssh
lab_guest 60 true
```

The copy and rename avoid modifying an executing file in place. After the guest has
finished booting, inspect the gate's message:

```bash
tr -d '\r' < "$SIGNET_VM/output/serial.log" > "$LAB/tampered-serial"
grep -Fx 'signet-gate: key stays sealed: measurements do not match the sealed policy; not starting signet-controller' "$LAB/tampered-serial"
if grep -q 'signet-controller: armed' "$LAB/tampered-serial"; then
  echo 'Stop: the controller armed on the changed boot.' >&2
  exit 1
fi
```

The gate should report `key stays sealed` and refuse to start the controller. Now
acquire a fresh quote from this boot and verify it against the original reference. The
verification must be rejected, so it is wrapped in a check that captures the status
instead of closing the lab shell on an expected failure:

```bash
rm -f "$LAB/quote.msg" "$LAB/quote.sig" "$LAB/quote-eventlog"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/nonce.hex"
lab_guest 60 "sh -c 'cat > /tmp/signet-nonce.hex'" < "$LAB/nonce.hex"
lab_guest 60 'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote sha256:8,9,10'
lab_guest 60 'cat /tmp/signet-quote/quote.msg' > "$LAB/quote.msg"
lab_guest 60 'cat /tmp/signet-quote/quote.sig' > "$LAB/quote.sig"
lab_guest 60 'cat /tmp/signet-quote/eventlog' > "$LAB/quote-eventlog"
if python3 host/signet-verify verify --log-format 2 --ak "$LAB/ak.pem" --nonce-file "$LAB/nonce.hex" \
  --quote "$LAB/quote.msg" --sig "$LAB/quote.sig" --eventlog "$LAB/quote-eventlog" \
  --expected "$LAB/reference.pcrs" > "$LAB/tampered-verdict" 2>&1; then
  echo 'Stop: the changed program unexpectedly verified.' >&2
  exit 1
else
  SIGNET_VERIFY_STATUS=$?
fi
cat "$LAB/tampered-verdict"
printf '%s\n' "$SIGNET_VERIFY_STATUS" > "$LAB/tampered-verdict.status"
if [ "$SIGNET_VERIFY_STATUS" -ne 1 ]; then exit "$SIGNET_VERIFY_STATUS"; fi
grep -q 'verdict: FAIL, PCR 9 differs from the release reference' "$LAB/tampered-verdict"
```

The verifier must return exactly 1 and report that PCR 9 differs from the release
reference. Do not provision again: that would replace the sealed object and bind a new
key to the changed measurement. A `TPM call failed`, missing-key or incomplete-measurement
gate message does not count as PCR-policy refusal. The exact policy-refusal line and
absence of controller output above are both required.

## Restore the program

Restore the saved controller and reboot with the same TPM state:

```bash
lab_guest 60 "sh -c 'set -e
cp /data/signet-controller.orig /system/bin/signet-controller.new
mv -f /system/bin/signet-controller.new /system/bin/signet-controller
sync'"
lab_stop
bash host/run-vm.sh > "$ALLOCATION/boot-restored.log" 2>&1
lab_wait_ssh
lab_guest 60 true
```

After boot, confirm the gate opened and the controller armed, then re-quote and verify
against the original reference:

```bash
grep -q 'signet-gate: key unsealed; starting signet-controller' "$SIGNET_VM/output/serial.log"
grep -q 'signet-controller: armed' "$SIGNET_VM/output/serial.log"
```

```bash
rm -f "$LAB/quote.msg" "$LAB/quote.sig" "$LAB/quote-eventlog"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/nonce.hex"
lab_guest 60 "sh -c 'cat > /tmp/signet-nonce.hex'" < "$LAB/nonce.hex"
lab_guest 60 'signet-quote /tmp/signet-nonce.hex /tmp/signet-quote sha256:8,9,10'
lab_guest 60 'cat /tmp/signet-quote/quote.msg' > "$LAB/quote.msg"
lab_guest 60 'cat /tmp/signet-quote/quote.sig' > "$LAB/quote.sig"
lab_guest 60 'cat /tmp/signet-quote/eventlog' > "$LAB/quote-eventlog"
python3 host/signet-verify verify --log-format 2 --ak "$LAB/ak.pem" --nonce-file "$LAB/nonce.hex" \
  --quote "$LAB/quote.msg" --sig "$LAB/quote.sig" --eventlog "$LAB/quote-eventlog" \
  --expected "$LAB/reference.pcrs"
```

The gate should report `key unsealed; starting signet-controller`, and the verifier
should print `verdict: PASS` against the original reference. When finished, stop this
lab's guest:

```bash
lab_stop
```

## Optional: configured firmware measurement

Skip this section for the default BIOS path. `firmware-root` is the demo command's
name for an optional QEMU UEFI workflow. It is a virtual firmware measurement root,
not a hardware root or Secure Boot authentication. This optional section has not been
walked in this format.

For x86_64, the runner requires `/usr/share/OVMF/OVMF_CODE_4M.fd` and
`/usr/share/OVMF/OVMF_VARS_4M.fd`. The builder needs `sgdisk` for GPT identifiers and
the licensed SDP image tools, including `dumpifs` and `mkfatfsimg` for the kernel-byte
trial. Its local `definitions.~99.signet` snippet places the EFI application at
32 MiB to avoid the configured firmware reservation; it does not modify the SDP.
The runner copies fresh firmware variables for each boot and pins the disk boot option.
Use a new absolute VM directory, a new artifact directory and the same allocated port
only after `lab_stop` has confirmed both previous processes exited. Unlike the manual
helper, `host/demo.sh` explicitly uses `StrictHostKeyChecking=no` and
`UserKnownHostsFile=/dev/null`. Its automatic AK acquisition assumes you control the
local VM and allocated local port; it does not authenticate a remote host or independently
enroll a device identity.

The demo calls the repository stop helper internally between boots; on this master that
helper (`host/stop-vm.sh` delegating to `host/stop-vm.py`) stops only identified,
allocation-bound processes after a bounded best-effort `sync`. The outer demo watchdog
below limits the run to 1800 seconds plus a five-second kill grace; it is a configured
lab limit, not a performance claim. Daemonized QEMU/swtpm can survive that timeout, so
the subsequent owned shutdown/recovery and exit confirmation are mandatory. The demo
builds its own image, so it runs in a subshell with umask 022 like the build above; the
captured transcript keeps the lab shell's private umask. Preserve both pipeline
statuses and the captured transcript, including on failure:

```bash
export SIGNET_VM="$HOME/vm-signet-codelab-uefi"
export SIGNET_WORK="$LAB/firmware"
if [ -e "$SIGNET_VM" ] || [ -L "$SIGNET_VM" ] || [ -e "$SIGNET_WORK" ]; then
  echo 'Stop: choose new firmware VM and artifact directories.' >&2
  exit 1
fi
test -r /usr/share/OVMF/OVMF_CODE_4M.fd
test -r /usr/share/OVMF/OVMF_VARS_4M.fd
export SIGNET_ARCH=x86_64 SIGNET_BOOT_MODE=uefi SIGNET_TPM_IF=tis
ALLOCATION="$LAB/uefi"
lab_record
set +e
(umask 022; timeout --kill-after=5s 1800s bash host/demo.sh firmware-root) 2>&1 | tee "$ALLOCATION/demo.log"
DEMO_STATUS=("${PIPESTATUS[@]}")
set -e
ENROLLMENT_STATUS=skipped
if [ "${DEMO_STATUS[0]}" -eq 0 ] && [ "${DEMO_STATUS[1]}" -eq 0 ]; then
  ENROLLMENT_STATUS=0
  lab_guest 60 true enroll || ENROLLMENT_STATUS=$?
fi
if lab_stop; then
  REPORTING_STATUS=0
else
  REPORTING_STATUS=$SHUTDOWN_REPORTING_STATUS
fi
printf '%s\n' "${DEMO_STATUS[@]}" > "$ALLOCATION/demo.status" || REPORTING_STATUS=1
printf '%s\n' "$ENROLLMENT_STATUS" > "$ALLOCATION/enrollment.status" || REPORTING_STATUS=1
printf '%s\n' "$SHUTDOWN_STATUS" > "$ALLOCATION/shutdown.status" || REPORTING_STATUS=1
printf '%s\n' "$REPORTING_STATUS" > "$ALLOCATION/reporting.status" || REPORTING_STATUS=1
if [ "$REPORTING_STATUS" -ne 0 ]; then
  printf 'Warning: optional demo evidence unavailable or incomplete under %s; terminal statuses: demo=%s tee=%s enrollment=%s shutdown=%s.\n' \
    "$ALLOCATION" "${DEMO_STATUS[0]}" "${DEMO_STATUS[1]}" "$ENROLLMENT_STATUS" "$SHUTDOWN_STATUS" >&2 || REPORTING_STATUS=1
fi
if [ "${DEMO_STATUS[0]}" -ne 0 ]; then exit "${DEMO_STATUS[0]}"; fi
if [ "${DEMO_STATUS[1]}" -ne 0 ]; then exit "${DEMO_STATUS[1]}"; fi
if [ "$ENROLLMENT_STATUS" != skipped ] && [ "$ENROLLMENT_STATUS" -ne 0 ]; then exit "$ENROLLMENT_STATUS"; fi
if [ "$SHUTDOWN_STATUS" -ne 0 ]; then exit "$SHUTDOWN_STATUS"; fi
if [ "$REPORTING_STATUS" -ne 0 ]; then exit "$REPORTING_STATUS"; fi
python3 - "$ALLOCATION/demo.log" <<'TRANSCRIPT'
from pathlib import Path
import sys

expected = {
    "== the quote from the tampered boot is rejected against the release reference":
        "verdict: FAIL, PCR 9 differs from the release reference",
    "== firmware tamper: flip one procnto-smp-instr byte without rebuilding the image":
        "verdict: FAIL, the firmware PCR 4 prediction does not match the quoted PCR digest",
}
phase = None
found = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("== "):
        phase = line
    elif line.startswith("verdict: FAIL,"):
        if line != expected.get(phase):
            raise SystemExit("unexpected verifier rejection or diagnostic in the wrong phase")
        found.add(phase)
if found != set(expected):
    raise SystemExit("missing phase-specific PCR 9 or firmware PCR 4 diagnostic")
TRANSCRIPT
```

This command builds a separate image, provisions its reference, runs the controller-byte
tamper/restore sequence, then flips and restores one kernel ELF-padding byte in the
stopped VM's EFI image. It requires PCR 4 to change while PCRs 8-10 stay equal to the
original reference, checks verifier rejection and controller refusal, and checks
restoration. These are expected checks, not recorded results of this draft.
After a successful demo and transcript capture, the explicit bounded initial enrollment
learns this UEFI allocation's key before strict `lab_stop` sync. Shutdown/recovery runs
even if the pipeline or enrollment fails. The exit status preserves demo, then `tee`,
then enrollment, then shutdown failure precedence, with separate status artifacts;
reporting failure is last and remains nonzero even if every operational step succeeds.
Statuses stay in memory until the single shutdown/recovery attempt completes; every
subsequent evidence write is guarded. Enrollment is recorded as `skipped` when no call
was made and as a numeric status only after an attempt. Sync and recovery statuses
remain independent in the shutdown summary's companion files where writable. Warnings
identify unavailable evidence; reporting success never establishes owned-process exit.
The demo bounds ordinary guest commands at 60 seconds and provisioning at 300 seconds,
with host limits of 75 and 315 seconds and five-second kill grace periods. Acquisition
failure is converted to 2 before its expected-rejection check; that check requires 1.
Status 1 alone also admits wrong nonce or signature failures. The captured transcript
must additionally contain the exact PCR 9 release-reference diagnostic inside the
controller-negative phase and the exact firmware PCR 4 prediction diagnostic inside
the kernel-negative phase. A matching diagnostic elsewhere, a missing diagnostic or
another rejection cause fails this tutorial's check. No result is claimed until these
checks and owned-process exit confirmation pass on the final integrated source.

Firmware mode quotes exactly SHA-256 PCRs 4,8,9,10 and seals to 4,8,9,10,11. Its host-held
`$SIGNET_WORK/release.efi` is an independent, read-only copy retained before tampering.
Keep it unchanged. For manual reference creation, read all four PCRs and supply both
`--pcrs` and `--efi release.efi` to `host/signet-verify reference`; supply that same
trusted EFI file with `--efi` to `verify`. The default firmware reference contains
digests in order 4,8,9,10. Without `--efi`, four raw digests mean PCRs 8,9,10,11 instead.
Do not pass a firmware reference as a legacy one or substitute an image fetched from
the challenged guest.

The verifier predicts PCR 4 independently: from zero, extend the SHA-256 digests of
`Calling EFI Application from Boot Option` (without a NUL), four zero bytes, and the
release application's Authenticode hash. It supports the configured successful
single-application boot sequence and strict unsigned contiguous PE32+ layouts for
x86_64 and aarch64. It rejects certificate tables, section gaps/overlaps and trailing
data. It does not replay a guest-provided firmware event log. Extra boot attempts,
another firmware sequence or an unsupported image layout are outside this profile.
This is the live, local check. The [offline release bundle](../../docs/EVIDENCE.md) instead
checks PCR 4 against the pinned release reference; it contains neither the EFI image nor its
Authenticode digest.

ARM UEFI is a separate configured path, not an automatic extension of the x86_64
commands above. It needs the licensed QNX QEMU `virt` BSP with `startup-qemu-virt`,
the rootless QEMU/AAVMF tree selected by `SIGNET_ARM_TOOLS`, its
`AAVMF_CODE.secboot.fd` and `AAVMF_VARS.fd`, and `SIGNET_TPM_BASE` set to the translated
physical hexadecimal TPM MMIO address from that platform's device tree. Do not guess
that address. The runner uses TIS on `virt-4.2` under TCG with ACPI disabled for UEFI;
the unsigned EFI wrapper embeds the raw IFS and requires EL1 and the configured memory
layout. Fresh variables enroll no Secure Boot keys. ARM raw boot remains the default
and makes no firmware PCR 4 claim. See the source checkout's
[build notes](../../docs/BUILD.md) for those separate settings; they are not part of
this walkthrough.

## Optional: TPM for a Hypervisor guest

Skip this section for the default BIOS path. The repository carries a TPM virtual device
for QNX Hypervisor guests as well: the `vdev-tpm-tis` virtual device and the `vtpmd` daemon
that holds the guest's TPM with libtpms. The separate codelab
[Write a QNX Hypervisor virtual device](../../markdown/write-qnx-hypervisor-virtual-device/write-qnx-hypervisor-virtual-device.md),
and the earlier walkthrough
[Give a QNX Hypervisor 8.0 guest a virtual TPM](../../markdown/signet-hypervisor-vtpm-vdev/signet-hypervisor-vtpm-vdev.md),
build and run it, and the source checkout's [hypervisor notes](../../docs/VTPM.md) describe it.
They need the SDP's Hypervisor and
virtual-device add-ons, an ARM QEMU with TCG virtualization support and a dedicated
stopped VM allocation, and they are separate from this walkthrough.

The only claim this optional path supports is that a QNX Hypervisor guest runs Signet's
driver through our `qvm` TPM device, backed by a software TPM. The linked aarch64 labs use
Stage 2, with libtpms in `vtpmd` inside the QNX host. Stage 1 uses an external software TPM.
This tutorial asserts nothing beyond that for the hypervisor path. Per the source
checkout's [hypervisor notes](../../docs/VTPM.md), runtime on x86_64 Hypervisor hosts and
physical TPM transport are unverified.

## Understand the trust boundary

- The software TPM and QEMU do not provide a physical hardware root of trust.
- The software TPM runs on the host and stores its state there. A host that controls
  them is outside this lab's protection.
- The default BIOS path excludes the kernel entry from PCR 8 and
  leaves pre-measurement code outside the release reference. Optional UEFI PCR 4 covers
  the kernel and complete IFS as EFI application bytes before QNX executes, but does
  not attest firmware integrity or authenticate the image with Secure Boot.
- Measurement occurs at boot. A file changed after it was measured is not detected until
  it is measured on a later boot.
- A privileged guest adversary is outside this lab's protection: provisioning writes
  the secret temporarily to a guest file, and the gate writes the unsealed key to
  a temporary file in `/dev/shmem`, deletes it and passes it to the controller over a pipe.
  Plaintext therefore leaves the TPM. Removing the file does not protect it from a privileged
  guest or host.
- A compromised running kernel can falsify user-space file measurements. Even firmware
  measurement of the IFS does not authenticate mutable system-partition files before
  measurement or establish continuous runtime integrity.
- The reference and attestation key must be obtained and enrolled from a trusted source;
  a successful replay or signature alone does not establish their provenance.
- The quote must select exactly the reference's SHA-256 PCR set. That check does not
  authenticate the source of the reference, enrolled AK or optional release EFI file.

The source checkout's [build notes](../../docs/BUILD.md) cover setup and troubleshooting;
the [measurement design](../../docs/measurement.md) describes the manifest and replay.
These links are relative to the Signet repository. Their destinations must be reconciled
when this directory is prepared for a separate codelab repository; no external format
acceptance or publication is claimed.

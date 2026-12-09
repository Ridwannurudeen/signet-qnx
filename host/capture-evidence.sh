#!/bin/bash
# Produces, packs and verifies the offline evidence bundles from a clean export.
#
#   bash host/capture-evidence.sh baseline|firmware-root|vtpm|all|clean [profile ...]
#
# Each profile runs its demo with one guest at a time under the shared VM lock, keeps
# every phase's files apart, then runs host/verify_evidence.py capture, pack and verify.
# The pins it prints are this run's own outputs; record them with the bundles.
# `clean` removes only the fixed per-profile directories it created, each recognised by
# an ownership marker it wrote at creation, optionally limited to named profiles.
#
# Required, with no defaults:
#   SIGNET_PORT           SSH port for the guest
#   SIGNET_VM             directory for VM state and private files; each profile uses
#                         <profile>/ for its guest and private-<profile>/ for files
#                         that must never be published
#   SIGNET_EVIDENCE       publish directory; each profile writes a new <profile>/
#                         holding bundle/, pins.txt and build-ssh-ident.pub
#   SIGNET_SOURCE         local clone of the public repository
#   SIGNET_SOURCE_COMMIT  full commit this export was made from
#   SIGNET_PUBLIC_REF     refs/remotes/... or refs/tags/... fetched from the public
#                         repository; the commit must be reachable from it
#   QNX_SDP               QNX SDP installation the demos source
#   SIGNET_SWTPM          swtpm executable (optional; defaults to the pinned $HOME/signet-tools/prefix/bin/swtpm)
#   SIGNET_SSH_KEY        evidence-build private key; its .pub is the guest build
#                         ident and SSH key, and is published as build-ssh-ident.pub
# vTPM profile, also required: SIGNET_ARM_TOOLS. SIGNET_VTPM_PORT is optional (TCP
# backend only) and must be a number when set.
# `clean` requires only SIGNET_VM and SIGNET_EVIDENCE.
# Optional: SIGNET_LOCK (default $HOME/qnx-vm.lock).
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd -P)
LOCK=${SIGNET_LOCK:-$HOME/qnx-vm.lock}

DEMO_PID=
ACTIVE_VM=
PROBE_VM=
SSH_IDENT=
DELIVERY_STAGE=

# The ownership marker a directory receives when created. It holds the directory's
# own path plus the canonical SIGNET_VM and SIGNET_EVIDENCE, so a marker copied by
# hand into a path this script did not create never matches.
write_marker() {
    printf '%s\n%s\n%s\n' "$1" "$SIGNET_VM" "$SIGNET_EVIDENCE" > "$1/.signet-owned"
}

# Marks the directory $1 as one this script created.
mark_owned_dir() {
    mkdir -- "$1"
    write_marker "$1"
}

# True when $1 is a real directory carrying this run's ownership marker, including
# its own path so a marker copied to another directory refuses.
owner_matches() {
    [ -d "$1" ] && [ -f "$1/.signet-owned" ] && [ ! -L "$1/.signet-owned" ] &&
        [ "$(cat "$1/.signet-owned")" = "$(printf '%s\n%s\n%s' "$1" "$SIGNET_VM" "$SIGNET_EVIDENCE")" ]
}

# Prints the pidfile (if any) under $1 whose process is still alive; empty otherwise.
live_pidfile_under() {
    local dir=$1 pidfile pid
    shopt -s nullglob
    for pidfile in "$dir"/output/qemu.pid "$dir"/tpm/swtpm.pid "$dir"/work/tpm.*/swtpm.pid; do
        [ -e "$pidfile" ] || continue
        pid=$(tr -dc '0-9' < "$pidfile" 2>/dev/null)
        [ -n "$pid" ] || continue
        if kill -0 "$pid" 2>/dev/null; then
            printf '%s' "$pidfile"
            shopt -u nullglob
            return 0
        fi
    done
    shopt -u nullglob
    return 0
}

# Removes the fixed per-profile directories (publish, rejected, VM and private) for
# the named profiles, defaulting to all three. A directory is removed only when it is
# a real, non-symlink directory carrying this run's ownership marker. A verified
# bundle (an unmarked publish directory) is kept and skipped rather than refused, so
# `clean` still removes the marked VM and private directories after a successful run.
# Any other unmarked directory, a symlink at a target, a non-directory, or a live
# pidfile makes `clean` refuse and remove nothing. Nested symlinks are unlinked, not
# followed, by `rm -rf`.
clean_directories() {
    local -a profiles=()
    if [ "$#" -eq 0 ]; then profiles=(baseline firmware-root vtpm); else profiles=("$@"); fi
    local -a targets=() skip=()
    local profile path live bad=0 s
    for profile in "${profiles[@]}"; do
        targets+=("$SIGNET_EVIDENCE/$profile" "$SIGNET_EVIDENCE/$profile.rejected" \
                  "$SIGNET_VM/$profile" "$SIGNET_VM/private-$profile")
    done
    for path in "${targets[@]}"; do
        if [ -L "$path" ]; then
            echo "capture-evidence: refusing to clean a symlink: $path" >&2
            bad=1
            break
        fi
        if [ -e "$path" ] && [ ! -d "$path" ]; then
            echo "capture-evidence: refusing to clean a non-directory: $path" >&2
            bad=1
            break
        fi
        [ -d "$path" ] || continue
        if owner_matches "$path"; then
            live=$(live_pidfile_under "$path")
            if [ -n "$live" ]; then
                echo "capture-evidence: a guest is still running ($live); stop it first, then re-run clean" >&2
                bad=1
                break
            fi
        else
            # Unmarked: a verified bundle is kept and skipped; any other unmarked
            # target (VM, private, .rejected) is a refusal.
            case "$path" in
            "$SIGNET_EVIDENCE"/*.rejected|"$SIGNET_VM"/*)
                echo "capture-evidence: refusing to clean a directory this script did not create: $path" >&2
                bad=1
                break ;;
            "$SIGNET_EVIDENCE"/*)
                skip+=("$path") ;;
            esac
        fi
    done
    if [ "$bad" = 1 ]; then
        echo "capture-evidence: clean removed nothing" >&2
        return 1
    fi
    for path in "${targets[@]}"; do
        for s in "${skip[@]}"; do [ "$s" = "$path" ] && continue 2; done
        if [ -d "$path" ] && [ ! -L "$path" ] && owner_matches "$path"; then
            rm -rf -- "$path"
            echo "capture-evidence: removed $path"
        fi
    done
    # Drop a now-empty top-level root; the per-VM lock file keeps $SIGNET_VM in place,
    # which rmdir ignores.
    rmdir "$SIGNET_EVIDENCE" "$SIGNET_VM" 2>/dev/null || true
}

# Byte-exact export check: every exported file's blob (filters off), permission mode
# and the set of directories must match the commit's tree. NUL-safe, so names holding
# spaces or newlines are handled, and a symlink is compared as its link text.
export_check() {
    python3 - "$REPO" "$SIGNET_SOURCE_COMMIT" "$SOURCE_GITDIR" <<'PY' || return 1
import hashlib
import os
import stat
import subprocess
import sys

repo, commit, gitdir = sys.argv[1], sys.argv[2], sys.argv[3]
out = subprocess.run(
    ["git", "--no-replace-objects", "--git-dir=" + gitdir,
     "ls-tree", "-r", "-z", commit],
    capture_output=True, check=True,
).stdout

tree = {}
# Default -z output is "<mode> <type> <object>\t<path>\0"; the TAB separator and the
# NUL termination keep paths raw, so spaces, tabs and newlines round-trip unchanged.
for record in out.split(b"\0"):
    if not record:
        continue
    header, raw_path = record.split(b"\t", 1)
    mode, _kind, sha = header.decode("ascii").split(" ", 2)
    tree[raw_path.decode("utf-8", "surrogateescape")] = (mode, sha)

expected_dirs = set()
for path in tree:
    parts = path.split("/")
    for i in range(1, len(parts)):
        expected_dirs.add("/".join(parts[:i]))


def blob_sha1(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


export = {}
found_dirs = set()
for root, subdirs, files in os.walk(repo):
    rel = os.path.relpath(root, repo)
    if rel != ".":
        found_dirs.add(rel.replace(os.sep, "/"))
    # os.walk lists a symlinked directory in subdirs but does not descend into it, so
    # an extra symlink-to-directory must be compared here or it would slip through.
    for name in subdirs:
        full = os.path.join(root, name)
        if os.path.islink(full):
            relp = os.path.relpath(full, repo).replace(os.sep, "/")
            export[relp] = ("120000", blob_sha1(os.readlink(full).encode()))
    for name in files:
        full = os.path.join(root, name)
        relp = os.path.relpath(full, repo).replace(os.sep, "/")
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            export[relp] = ("120000", blob_sha1(os.readlink(full).encode()))
        elif stat.S_ISREG(st.st_mode):
            perm = st.st_mode & 0o777
            if perm not in (0o644, 0o755):
                print("capture-evidence: unexpected mode %o for %s" % (perm, relp), file=sys.stderr)
                sys.exit(1)
            with open(full, "rb") as handle:
                data = handle.read()
            export[relp] = ("100644" if perm == 0o644 else "100755", blob_sha1(data))
        else:
            print("capture-evidence: unexpected file type for " + relp, file=sys.stderr)
            sys.exit(1)

problems = []
for path in sorted(set(tree) | set(export)):
    if path not in tree:
        problems.append("extra file " + path)
    elif path not in export:
        problems.append("missing file " + path)
    else:
        t_mode, t_sha = tree[path]
        e_mode, e_sha = export[path]
        if t_mode != e_mode or t_sha != e_sha:
            problems.append("differs " + path)

extra_dirs = sorted(found_dirs - expected_dirs)
if extra_dirs:
    problems.append("extra directories: " + ", ".join(extra_dirs))

if problems:
    for problem in problems[:10]:
        print("capture-evidence: export " + problem, file=sys.stderr)
    sys.exit(1)
print("capture-evidence: export matches the pinned commit")
PY
}

# Ends every process in the demo's own session, giving demo-vtpm.sh's trap time to
# stop its guest through its supervisors, then force-kills whatever remains. The demo
# runs as its own session leader (setsid, no job control), so `pgrep`/`pkill -s`
# also reach a GNU `timeout`'s separate process group.
kill_demo_session() {
    if [ -n "$DEMO_PID" ] && pgrep -s "$DEMO_PID" > /dev/null; then
        pkill -TERM -s "$DEMO_PID" 2>/dev/null || true
        local _
        for _ in $(seq 1 300); do pgrep -s "$DEMO_PID" > /dev/null || break; command sleep 0.1; done
        pkill -KILL -s "$DEMO_PID" 2>/dev/null || true
    fi
}

cleanup() {
    local status=$? live
    if [ -n "$DELIVERY_STAGE" ]; then
        # Only the private mktemp workspace created by this invocation.
        case "$DELIVERY_STAGE" in
            "$SIGNET_EVIDENCE"/.firmware-root.stage.*) rm -rf -- "$DELIVERY_STAGE" ;;
        esac
    fi
    kill_demo_session
    if [ -n "$ACTIVE_VM" ]; then
        SIGNET_VM=$ACTIVE_VM bash "$REPO/host/stop-vm.sh" || status=1
    fi
    if [ -n "$PROBE_VM" ]; then
        live=$(live_pidfile_under "$PROBE_VM")
        [ -n "$live" ] || live=$(live_pidfile_under "$PRIVATE")
        if [ -n "$live" ]; then
            echo "capture-evidence: FAILURE: a vTPM daemon is still running ($live)" >&2
            status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

lock() {
    exec 8>"$LOCK"
    for _ in $(seq 1 240); do
        if flock -n 8; then return 0; fi
        echo "capture-evidence: $LOCK is busy; retrying in 30 s" >&2
        sleep 30
    done
    echo "capture-evidence: $LOCK stayed busy for 2 hours" >&2
    return 1
}

unlock() {
    flock -u 8
    exec 8>&-
}

sha() { sha256sum < "$1" | cut -d' ' -f1; }

# Refuses to run unless both the filesystem holding $SIGNET_VM and (when /mnt/c is
# mounted) the Windows host drive have at least 20 GiB free.
check_space() {
    if ! df -Pk -- "$SIGNET_VM" | awk 'NR > 1 && $4 < 20971520 { low = 1 } END { exit low }'; then
        echo "capture-evidence: at least 20 GiB free is required in the filesystem holding $SIGNET_VM" >&2
        return 1
    fi
    if [ -d /mnt/c ] && ! df -Pk -- /mnt/c | awk 'NR > 1 && $4 < 20971520 { low = 1 } END { exit low }'; then
        echo "capture-evidence: at least 20 GiB free is required on the Windows host drive /mnt/c" >&2
        return 1
    fi
}

# Runs one demo under the lock. The profile's directories are created, and marked as
# owned, only after the lock is taken, so a busy lock leaves nothing behind. The demo
# runs as its own session leader in the background and is awaited, so a TERM, HUP or
# INT to this script's PID alone runs the trap at once, kills the whole demo session,
# then stops the guest by pidfile; no process in the demo's session outlives the
# script, and a detached daemon is stopped by pidfile or reported as a failure
# (non-zero exit).
run_demo() {
    local mode=$1 vm=$2 rc=0 live
    shift 2
    lock
    if [ "$profile" = firmware-root ]; then
        # The final path must stay absent until the complete checked tree is installed.
        if [ -e "$OUT" ] || [ -L "$OUT" ]; then
            echo "capture-evidence: publication destination already exists" >&2
            return 1
        fi
    else
        mark_owned_dir "$OUT"
    fi
    mark_owned_dir "$VM"
    (umask 077; mark_owned_dir "$PRIVATE")
    mkdir "$PRIVATE/captures"
    # Stage the evidence build key at a fixed relative path inside the VM. The demo
    # runs mkqnximage from $VM, so passing the relative SIGNET_SSH_IDENT records
    # `local/build-ssh-ident.pub` for every builder rather than an absolute path
    # (which would enter the image digest and stop reconstruction).
    mkdir -p "$vm/local"
    cp -- "$SSH_IDENT" "$vm/local/build-ssh-ident.pub"
    if [ "$mode" = stop ]; then ACTIVE_VM=$vm; else PROBE_VM=$vm; fi
    # No job control, so the demo is not a process-group leader: `setsid` does not
    # fork and `$!` stays waitable, and the demo becomes its own session leader.
    setsid "$@" < /dev/null > "$PRIVATE/demo.log" 2>&1 &
    DEMO_PID=$!
    wait "$DEMO_PID" || rc=$?
    # Kill and reap the demo's session whatever rc is, the failure path included, so
    # no child it left in the background can outlive the script or hold a lock.
    kill_demo_session
    DEMO_PID=
    if [ "$rc" -ne 0 ]; then
        # Leave ACTIVE_VM/PROBE_VM set: cleanup stops the guest (stop) or reports a
        # live one (supervised) so a failed demo can never leave a guest behind.
        return "$rc"
    fi
    if [ "$mode" = stop ]; then
        SIGNET_VM=$vm bash "$REPO/host/stop-vm.sh"
        ACTIVE_VM=
    else
        # demo-vtpm.sh supervises its own guest; a daemon alive after a clean exit is
        # a failure. Check the VM (qemu) and the private dir (swtpm) and report either.
        live=$(live_pidfile_under "$vm")
        [ -n "$live" ] || live=$(live_pidfile_under "$PRIVATE")
        if [ -n "$live" ]; then
            echo "capture-evidence: FAILURE: a vTPM daemon is still running after its demo ($live)" >&2
            PROBE_VM=
            return 1
        fi
        PROBE_VM=
    fi
    unlock
}

evidence() {
    python3 "$REPO/host/verify_evidence.py" "$@"
}

# One OpenSSH public-key line, never private-key material; checked at start-up and
# again at publish.
validate_pub() {
    python3 "$REPO/host/validate-pubkey.py" "$1"
}

# The publish directory must hold exactly bundle/ with only the files its manifest
# lists, pins.txt and build-ssh-ident.pub; nothing in it may name a local path.
check_publishable() {
    local OUT=$1
    if [ "$profile" = firmware-root ]; then
        python3 "$REPO/host/check-private-efi.py" "$OUT" "$PRIVATE/efi-authenticode.sha256" || return 1
    fi
    validate_pub "$OUT/build-ssh-ident.pub" || return 1
    python3 - "$OUT" "$profile" <<'EOF' || return 1
import json
import os
import stat
import sys

out = sys.argv[1]
bundle = os.path.join(out, "bundle")
# Baseline/vTPM write directly to a marked OUT; firmware candidates have no marker.
names = set(os.listdir(out))
if sys.argv[2] != "firmware-root":
    names.discard(".signet-owned")
if names != {"build-ssh-ident.pub", "bundle", "pins.txt"}:
    sys.exit("publish directory holds more than bundle/, pins.txt and build-ssh-ident.pub")
with open(os.path.join(bundle, "manifest.json"), "rb") as manifest:
    expected = set(json.load(manifest)["files"]) | {"manifest.json"}
found = set()
folders = set()
for path in [os.path.join(out, "build-ssh-ident.pub"), os.path.join(out, "pins.txt"), bundle]:
    if not (stat.S_ISREG(os.lstat(path).st_mode) or stat.S_ISDIR(os.lstat(path).st_mode)):
        sys.exit(f"not a regular file or directory: {path}")
for root, directories, files in os.walk(bundle):
    for name in directories + files:
        mode = os.lstat(os.path.join(root, name)).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            sys.exit(f"not a regular file or directory: {os.path.join(root, name)}")
    relative = os.path.relpath(root, bundle).replace(os.sep, "/")
    folders.update(f"{relative}/{name}".removeprefix("./") for name in directories)
    found.update(f"{relative}/{name}".removeprefix("./") for name in files)
if found != expected:
    sys.exit("bundle files differ from its manifest: " + ", ".join(sorted(found ^ expected)))
if folders != {os.path.dirname(name) for name in expected} - {""}:
    sys.exit("bundle holds a directory its manifest does not imply")
EOF
    local path
    for path in "$HOME" "$REPO" "$SIGNET_VM" "$SIGNET_EVIDENCE" "$SIGNET_SOURCE" "$QNX_SDP" \
                "$SIGNET_SSH_KEY" "$SSH_IDENT"; do
        if grep -rqaF --exclude=.signet-owned -- "$path" "$OUT"; then
            echo "publish directory names a local path: $path" >&2
            return 1
        fi
    done
}

case ${1:-} in
baseline|firmware-root|vtpm) PROFILES=("$1") ;;
all) PROFILES=(baseline firmware-root vtpm) ;;
clean) CLEAN=1; CLEAN_PROFILES=("${@:2}") ;;
*) echo "usage: $0 baseline|firmware-root|vtpm|all|clean [profile ...]" >&2; exit 2 ;;
esac

: "${SIGNET_VM:?set a VM state directory}"
: "${SIGNET_EVIDENCE:?set an evidence publish directory}"
[[ $SIGNET_VM = /* && $SIGNET_EVIDENCE = /* ]] || { echo "SIGNET_VM and SIGNET_EVIDENCE must be absolute" >&2; exit 2; }
case "$SIGNET_VM$SIGNET_EVIDENCE" in *$'\n'*) echo "SIGNET_VM and SIGNET_EVIDENCE must not contain a newline" >&2; exit 2 ;; esac
# Refuse a symlinked root in any form (realpath -m follows links; -ms does not, so a
# trailing slash or a symlinked parent component also differs and is refused).
if [ "$(realpath -m -- "$SIGNET_VM")" != "$(realpath -ms -- "$SIGNET_VM")" ] ||
   [ "$(realpath -m -- "$SIGNET_EVIDENCE")" != "$(realpath -ms -- "$SIGNET_EVIDENCE")" ]; then
    echo "SIGNET_VM and SIGNET_EVIDENCE must not be symlinks" >&2
    exit 2
fi
SIGNET_VM=$(realpath -m "$SIGNET_VM")
SIGNET_EVIDENCE=$(realpath -m "$SIGNET_EVIDENCE")
home_canon=$(realpath -m "$HOME")
[[ $SIGNET_VM != / && $SIGNET_EVIDENCE != / ]] || { echo "SIGNET_VM and SIGNET_EVIDENCE must not be the filesystem root" >&2; exit 2; }
[[ $SIGNET_VM != "$home_canon" && $SIGNET_EVIDENCE != "$home_canon" ]] || { echo "SIGNET_VM and SIGNET_EVIDENCE must not be \$HOME" >&2; exit 2; }
case $SIGNET_EVIDENCE/ in "$SIGNET_VM"/*) echo "SIGNET_EVIDENCE must be outside SIGNET_VM" >&2; exit 2 ;; esac
case $SIGNET_VM/ in "$SIGNET_EVIDENCE"/*) echo "SIGNET_VM must be outside SIGNET_EVIDENCE" >&2; exit 2 ;; esac

if [ "${CLEAN:-}" = 1 ]; then
    for p in "${CLEAN_PROFILES[@]}"; do
        case $p in baseline|firmware-root|vtpm) ;; *) echo "usage: $0 clean [baseline|firmware-root|vtpm ...]" >&2; exit 2 ;; esac
    done
    # `clean` takes the same per-VM lock the capture holds, but only when the VM root
    # already exists; it must not create the roots it is meant to empty.
    if [ -d "$SIGNET_VM" ]; then
        exec 7>>"$SIGNET_VM/.signet-capture.lock"
        flock -n 7 || { echo "capture-evidence: $SIGNET_VM is in use by another capture or clean" >&2; exit 1; }
    fi
    clean_directories "${CLEAN_PROFILES[@]}"
    exit $?
fi

: "${SIGNET_PORT:?set the guest SSH port}"
: "${SIGNET_SOURCE:?set a local clone of the public repository}"
: "${SIGNET_SOURCE_COMMIT:?set the full source commit of this export}"
: "${SIGNET_PUBLIC_REF:?set the public ref that holds the source commit}"
: "${QNX_SDP:?set the QNX SDP installation}"
if [ -z "${SIGNET_SWTPM:-}" ]; then
    if [ -x "$HOME/signet-tools/prefix/bin/swtpm" ]; then
        SIGNET_SWTPM=$HOME/signet-tools/prefix/bin/swtpm
    else
        echo "capture-evidence: SIGNET_SWTPM is unset and the pinned swtpm is absent ($HOME/signet-tools/prefix/bin/swtpm)" >&2
        exit 2
    fi
fi
: "${SIGNET_SSH_KEY:?set the evidence-build private key path}"
[[ $SIGNET_SSH_KEY = /* ]] || { echo "SIGNET_SSH_KEY must be an absolute path" >&2; exit 2; }
SSH_IDENT=$SIGNET_SSH_KEY.pub
[[ -e $SSH_IDENT ]] || { echo "capture-evidence: evidence-build public key $SSH_IDENT not found" >&2; exit 2; }
validate_pub "$SSH_IDENT" || { echo "capture-evidence: $SSH_IDENT is not a valid OpenSSH public key" >&2; exit 2; }
[[ $SIGNET_PORT =~ ^[0-9]+$ ]] || { echo "SIGNET_PORT must be a number" >&2; exit 2; }
[[ $SIGNET_SOURCE_COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "SIGNET_SOURCE_COMMIT must be a full commit" >&2; exit 2; }
[[ $SIGNET_PUBLIC_REF = refs/remotes/?* || $SIGNET_PUBLIC_REF = refs/tags/?* ]] ||
    { echo "SIGNET_PUBLIC_REF must be a full refs/remotes/ or refs/tags/ name" >&2; exit 2; }
if [[ " ${PROFILES[*]} " = *" vtpm "* ]]; then
    : "${SIGNET_ARM_TOOLS:?set the aarch64 tools root}"
    # The in-host vtpmd backend uses a Unix socket; SIGNET_VTPM_PORT only matters for
    # the TCP backend, so it is optional and checked only when given.
    [[ -z ${SIGNET_VTPM_PORT:-} || $SIGNET_VTPM_PORT =~ ^[0-9]+$ ]] ||
        { echo "SIGNET_VTPM_PORT must be a number" >&2; exit 2; }
fi
export SIGNET_PORT QNX_SDP SIGNET_SWTPM SIGNET_SSH_KEY

# The demos build from this export. These are the conditions host/repro-check.sh builds
# under, so the owner can recompute the EFI digest privately from a rebuild.
umask 022
export SOURCE_DATE_EPOCH=946684800 LC_ALL=C TZ=UTC

# The bundles pin the commit, so the export must hold exactly the commit's files. The
# blob-and-mode comparison (filters off) catches content, line-ending, mode and symlink
# changes, and rejects any directory a tracked file does not imply.
SOURCE_GITDIR=$(git -C "$SIGNET_SOURCE" rev-parse --absolute-git-dir)
source_git=(git --no-replace-objects --git-dir="$SOURCE_GITDIR")
if ! public=$("${source_git[@]}" rev-parse --verify --quiet --end-of-options "$SIGNET_PUBLIC_REF^{commit}") ||
   ! "${source_git[@]}" merge-base --is-ancestor "$SIGNET_SOURCE_COMMIT" "$public"; then
    echo "capture-evidence: $SIGNET_SOURCE_COMMIT is not reachable from $SIGNET_PUBLIC_REF" >&2
    exit 1
fi
if ! export_check; then
    echo "capture-evidence: this export differs from $SIGNET_SOURCE_COMMIT; capture from a fresh export" >&2
    exit 1
fi
if [ -n "$(find "$REPO" ! -type d \( -newermt "@$SOURCE_DATE_EPOCH" -o ! -newermt "@$((SOURCE_DATE_EPOCH - 1))" \) -print -quit)" ]; then
    echo "capture-evidence: export with git archive --mtime=@$SOURCE_DATE_EPOCH" >&2
    exit 1
fi
ARCHIVE_SHA256=$("${source_git[@]}" -c tar.umask=0002 archive --format=tar "$SIGNET_SOURCE_COMMIT" | sha256sum | cut -d' ' -f1)
echo "capture-evidence: commit $SIGNET_SOURCE_COMMIT, reachable from $SIGNET_PUBLIC_REF"
echo "capture-evidence: build conditions umask 022, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH, QNX_SDP=$QNX_SDP"
echo "capture-evidence: swtpm $SIGNET_SWTPM, source $SIGNET_SOURCE, lock $LOCK"
echo "capture-evidence: evidence build key $SIGNET_SSH_KEY (ident local/build-ssh-ident.pub)"

# One capture per SIGNET_VM: a per-VM lock held for the whole run, separate from the
# shared SIGNET_LOCK, so `clean` can never run during a capture.
mkdir -p "$SIGNET_VM" "$SIGNET_EVIDENCE"
exec 7>>"$SIGNET_VM/.signet-capture.lock"
flock -n 7 || { echo "capture-evidence: $SIGNET_VM is in use by another capture or clean" >&2; exit 1; }

for profile in "${PROFILES[@]}"; do
    OUT=$SIGNET_EVIDENCE/$profile
    VM=$SIGNET_VM/$profile
    PRIVATE=$SIGNET_VM/private-$profile
    mkdir -p "$SIGNET_EVIDENCE" "$SIGNET_VM"
    check_space || exit 1
    echo "capture-evidence: $profile on port $SIGNET_PORT, VM $VM, publish $OUT"
    echo "capture-evidence: $profile private files, never to be published: $PRIVATE"
    case $profile in
    baseline|firmware-root)
        if [ "$profile" = baseline ]; then
            name=signet-baseline-pcr8-10-v1 mode=all boot=bios
            phases=(genuine tampered restored)
        else
            name=signet-firmware-root-v1 mode=firmware-root boot=uefi
            phases=(genuine firmware-tampered firmware-restored)
        fi
        run_demo stop "$VM" env SIGNET_VM="$VM" SIGNET_WORK="$PRIVATE/work" SIGNET_CAPTURE_DIR="$PRIVATE/exports" \
            SIGNET_ARCH=x86_64 SIGNET_BOOT_MODE="$boot" SIGNET_TPM_IF=tis \
            SIGNET_SSH_IDENT="local/build-ssh-ident.pub" SIGNET_SSH_KEY="$SIGNET_SSH_KEY" \
            bash "$REPO/host/demo.sh" "$mode"
        exports=$PRIVATE/exports
        pins=(--commit "$SIGNET_SOURCE_COMMIT" --profile "$name"
              --ak-sha256 "$(sha "$exports/genuine/ak.pem")"
              --reference-sha256 "$(sha "$exports/genuine/reference-orig.pcrs")"
              --key-fingerprint "$(tr -d '\r\n' < "$exports/genuine/key.fingerprint")")
        if [ "$profile" = firmware-root ]; then
            # Do not pass this private value as an argument or write it to transcripts.
            (umask 077; python3 "$REPO/host/signet-verify" efi-digest "$PRIVATE/work/release.efi" \
                > "$PRIVATE/efi-authenticode.sha256")
        fi
        for phase in "${phases[@]}"; do
            evidence capture --phase "$phase" --work "$exports/$phase" \
                --serial "$exports/$phase/serial.log" --output "$PRIVATE/captures/$phase" \
                --source "$SIGNET_SOURCE" "${pins[@]}"
        done
        ;;
    vtpm)
        name=signet-vtpm-stage2-v1
        echo "capture-evidence: vtpm backend ${SIGNET_VTPM_PORT:+port $SIGNET_VTPM_PORT, }tools $SIGNET_ARM_TOOLS"
        # Stage 2: in-host vtpmd. Four baked phase images (provision + genuine +
        # tampered + restored) with fresh nonces; the demo emits per-phase artifacts
        # and the five state-integrity checks.
        run_demo supervised "$VM" env SIGNET_VM="$VM" SIGNET_WORK="$PRIVATE/work" SIGNET_STAGE2=1 \
            SIGNET_SSH_IDENT="local/build-ssh-ident.pub" SIGNET_SSH_KEY="$SIGNET_SSH_KEY" \
            bash "$REPO/host/demo-vtpm.sh"
        pins=(--commit "$SIGNET_SOURCE_COMMIT" --profile "$name"
              --ak-sha256 "$(sha "$PRIVATE/work/ak.pem")"
              --reference-sha256 "$(sha "$PRIVATE/work/expected.pcrs")")
        for phase in genuine tampered restored; do
            work=$PRIVATE/capture-work/$phase
            mkdir -p "$work"
            cp -- "$PRIVATE/work/ak.pem" "$work/ak.pem"
            cp -- "$PRIVATE/work/expected.pcrs" "$work/expected.pcrs"
            cp -- "$PRIVATE/work/nonce-$phase.hex" "$work/nonce.hex"
            for artifact in eventlog pcrs.bin quote.msg quote.sig; do
                cp -- "$PRIVATE/work/phase-$phase/$artifact" "$work/$artifact"
            done
            evidence capture --phase "$phase" --work "$work" --output "$PRIVATE/captures/$phase" \
                --source "$SIGNET_SOURCE" "${pins[@]}"
        done
        python3 "$REPO/host/vtpm-state-checks.py" \
            "$PRIVATE/work/guest-trial.log" "$PRIVATE/captures/state_checks.json"
        ;;
    esac
    candidate=$OUT
    if [ "$profile" = firmware-root ]; then
        # A failed pack, verification or privacy scan must leave even rejected
        # artifacts outside the publish tree. Only checked files may leave PRIVATE.
        candidate=$PRIVATE/publication
        mkdir "$candidate"
    fi
    evidence pack --captures "$PRIVATE/captures" --output "$candidate/bundle" \
        --evidence-class recorded-local --source "$SIGNET_SOURCE" "${pins[@]}"
    evidence verify "$candidate/bundle" --source "$SIGNET_SOURCE" "${pins[@]}"
    {
        printf '%s ' "${pins[@]}"
        echo
        echo "# git -c tar.umask=0002 archive --format=tar $SIGNET_SOURCE_COMMIT | sha256sum: $ARCHIVE_SHA256"
    } > "$candidate/pins.txt"
    cp -- "$VM/local/build-ssh-ident.pub" "$candidate/build-ssh-ident.pub"
    if ! check_publishable "$candidate"; then
        echo "capture-evidence: $OUT is NOT publishable" >&2
        [ "$profile" != firmware-root ] || exit 1   # nothing reached the publish tree
        if [ -e "$OUT.rejected" ] || [ -L "$OUT.rejected" ]; then
            echo "capture-evidence: $OUT.rejected already exists; refusing to overwrite it" >&2
            exit 1
        fi
        mv -T -- "$OUT" "$OUT.rejected"
        # Rewrite the marker to name the rejected path (it inherited the publish
        # path's marker), so `clean` can still remove it.
        write_marker "$OUT.rejected"
        exit 1
    fi
    if [ "$candidate" != "$OUT" ]; then
        # The roots can be different filesystems. Copy inside a 0700 directory on
        # the destination filesystem, never into OUT. Check the actual copy; its
        # final name becomes visible in a single no-replace rename, or not at all.
        DELIVERY_STAGE=$(mktemp -d -- "$SIGNET_EVIDENCE/.firmware-root.stage.XXXXXXXX")
        delivery=$DELIVERY_STAGE/payload
        cp -R -- "$candidate" "$delivery"
        check_publishable "$delivery" || { echo "capture-evidence: delivery is NOT publishable" >&2; exit 1; }
        diff -qr --no-dereference -- "$candidate" "$delivery" > /dev/null || {
            echo "capture-evidence: staged delivery differs from checked evidence" >&2; exit 1;
        }
        python3 "$REPO/host/check-private-efi.py" --install "$delivery" "$OUT"
        rmdir "$DELIVERY_STAGE"
        DELIVERY_STAGE=
    else
        # An unpublishable output (or a refused .rejected) keeps its marker.
        rm -f -- "$OUT/.signet-owned"
    fi
    echo "capture-evidence: $profile bundle verified; publish only $OUT, with these pins:"
    cat "$OUT/pins.txt"
done

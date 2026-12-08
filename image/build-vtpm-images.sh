#!/bin/bash
set -euo pipefail
: "${SIGNET_VM:?set an allocated VM directory}"
: "${SIGNET_PORT:?set its SSH port}"
: "${SIGNET_WORK:?set an evidence directory}"
REPO=$(cd "$(dirname "$0")/.." && pwd)
source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
export LC_ALL=C TZ=UTC
if [ -e "$SIGNET_VM/output/qemu.pid" ]; then
    echo 'stop the allocated VM before building' >&2
    exit 1
fi
mkdir -p "$SIGNET_VM" "$SIGNET_WORK"
cd "$REPO"
make -B ARCH=aarch64le OUT=build/vtpm-release
make -C vdev/vdev-tpm-tis ARCH=aarch64le
for directory in "$SIGNET_VM" "$SIGNET_VM/guest-image"; do
    mkdir -p "$directory"
    cd "$directory"
    df -h .
    df -Pk . | awk 'NR > 1 && $4 < 1048576 { low = 1 } END { exit low }'
    if [ "$directory" = "$SIGNET_VM" ]; then
        mkqnximage --force --clean --noprompt --type=qemu --arch=aarch64le --qvm=yes \
            --hostname=signet-hyp --ssh-ident="${SIGNET_SSH_IDENT:-$HOME/.ssh/id_ed25519.pub}" \
            --cpu=2 --ram=2G --sys-size=128 --data-size=256
    else
        mkqnximage --force --clean --noprompt --type=qvm --arch=aarch64le \
            --cpu=1 --ram=256M --sys-size=80 --data-size=100
    fi
done
python3 - "$REPO" "$SIGNET_WORK" <<'PY'
from pathlib import Path
import os, re, secrets, sys
repo, work = map(Path, sys.argv[1:])
text = Path('output/build/ifs.build').read_text()
script = '''[+script] startup-script = {
    slogger2
    random
    waitfor /dev/urandom 5
    devc-serpl011 -e -F 0x1C090000,37
    waitfor /dev/ser1 5
    reopen /dev/ser1
    display_msg "SIGNET INNER USERSPACE BOOTED"
    pipe
    /proc/boot/ksh /proc/boot/vtpm-guest.sh
}
'''
text, count = re.subn(r'\[\+script\] startup-script = \{\n.*?\n\}', lambda _: script, text, count=1, flags=re.S)
if count != 1:
    raise SystemExit('cannot identify the guest startup script')
release = repo / 'build/vtpm-release'
payload = {
    'devc-tpm': release / 'devc-tpm',
    'tpmprobe': release / 'tpmprobe',
    'libtss2-tcti-device.so.0': release / 'libtss2-tcti-device.so.0',
    'signet-measure': release / 'signet-measure',
    'vtpm-guest.sh': repo / 'image/vtpm-guest.sh',
}
manifest = [(8, 'devc-tpm'), (9, 'libtss2-tcti-device.so.0'), (9, 'signet-measure'), (10, 'vtpm-guest.sh')]
(work / 'vtpm-measure.list').write_text(''.join(f'{pcr} /proc/boot/{name}\n' for pcr, name in manifest))
payload['vtpm-measure.list'] = work / 'vtpm-measure.list'
tail = ('\n[-optional autoso=add]\n[search=${MKIFS_PATH}:${QNX_TARGET}/aarch64le]\n'
        'devc-serpl011=sbin/devc-serpl011\nrandom=usr/sbin/random\npipe=sbin/pipe\n')
for name in ('tpm2_pcrread', 'tpm2_createek', 'tpm2_createak', 'tpm2_evictcontrol', 'tpm2_flushcontext', 'tpm2_readpublic', 'tpm2_quote'):
    tail += f'[perms=0555] {name}=usr/bin/{name}\n'
tail += '[type=link] base64=toybox\n[type=link] printf=toybox\n[type=link] tr=toybox\n[type=link] sleep=toybox\n'


def build_text(entries):
    out = text + tail
    for name, source in entries.items():
        out += f'[perms=0555] {name}={source}\n'
    return out


def write_image(phase, action_line, signet_measure, guest_script=None):
    entry = work / f'vtpm-input-{phase}'
    entry.write_text(action_line + '\n')
    entries = dict(payload)
    entries['signet-measure'] = signet_measure
    if guest_script is not None:
        entries['vtpm-guest.sh'] = guest_script
    entries['vtpm-input'] = entry
    (work / f'inner-{phase}.build').write_text(build_text(entries))


nonces = {phase: secrets.token_hex(32) for phase in ('genuine', 'tampered', 'restored')}
for phase, nonce in nonces.items():
    (work / f'nonce-{phase}.hex').write_text(nonce + '\n')

# The tampered image upper-cases one word of a message string inside signet-measure:
# it still runs, but its PCR 9 measurement changes, so the verifier must reject it.
# (mkifs rewrites ELF executables, so bytes appended past the sections are dropped.)
# Any message the binary prints with the 'signet-measure: <word>' prefix serves, as
# long as that exact text occurs once, so the build does not depend on one message.
tampered = work / 'tampered-signet-measure'
original = (release / 'signet-measure').read_bytes()
prefix = b'signet-measure: '
marker = next((found.group(0) for found in re.finditer(prefix + rb'[a-z]{4,}', original)
               if original.count(found.group(0)) == 1), None)
if marker is None:
    raise SystemExit('no unique signet-measure message string to alter')
tampered.write_bytes(original.replace(marker, prefix + marker[len(prefix):].upper()))
genuine = release / 'signet-measure'

write_image('provision', 'provision', genuine)
write_image('genuine', f'attest {nonces["genuine"]}', genuine)
write_image('tampered', f'attest {nonces["tampered"]}', tampered)
write_image('restored', f'attest {nonces["restored"]}', genuine)
if os.environ.get('SIGNET_TWO_GUEST') == '1':
    # Two concurrent guests. guest-a runs the release guest script; guest-b's
    # copy carries its guest id, so the two guests measure distinct PCR 10 references.
    guest_b = work / 'vtpm-guest-b.sh'
    guest_b.write_bytes((repo / 'image/vtpm-guest.sh').read_bytes() + b'# signet guest: guest-b\n')
    for guest in ('l3a', 'l3b'):
        (work / f'nonce-{guest}.hex').write_text(secrets.token_hex(32) + '\n')
    # Every two-guest boot holds 20 s after it starts, so the second guest has started before
    # the first one finishes (a guest's work alone can be shorter than the second boot lag).
    write_image('l3a-provision', 'provision - 20', genuine)
    write_image('l3a-genuine', f'attest {(work / "nonce-l3a.hex").read_text().strip()} 20', genuine)
    write_image('l3b-provision', 'provision - 20', genuine, guest_b)
    write_image('l3b-genuine', f'attest {(work / "nonce-l3b.hex").read_text().strip()} 20', genuine, guest_b)
else:
    (work / 'vtpm-guest-b.sh').unlink(missing_ok=True)
PY
phases="provision genuine tampered restored"
if [ "${SIGNET_TWO_GUEST:-0}" = 1 ]; then phases="$phases l3a-provision l3a-genuine l3b-provision l3b-genuine"; fi
for phase in $phases; do
    mkifs -nn "$SIGNET_WORK/inner-$phase.build" "$SIGNET_WORK/inner-$phase.ifs"
done
embedded=$(mktemp -d "$SIGNET_WORK/embedded.XXXXXX")
# dumpifs -b leaves write-protected files, so rm -r would prompt on a terminal.
# Remove only the scratch directory created above, without prompting.
remove_embedded() {
    case "${embedded:-}" in
        "$SIGNET_WORK"/embedded.?*) ;;
        *) echo 'refusing to remove an unexpected scratch path' >&2; return 1 ;;
    esac
    [ -d "$embedded" ] || return 0
    chmod -R u+w -- "$embedded"
    rm -rf -- "$embedded"
}
trap remove_embedded EXIT
dumpifs -b -d "$embedded" -f devc-tpm -f libtss2-tcti-device.so.0 -f signet-measure "$SIGNET_WORK/inner-genuine.ifs"
mkdir "$embedded/tampered"
dumpifs -b -d "$embedded/tampered" -f signet-measure "$SIGNET_WORK/inner-tampered.ifs"
if cmp -s "$embedded/signet-measure" "$embedded/tampered/signet-measure"; then
    echo 'tampered image packs the same signet-measure bytes as the genuine image' >&2
    exit 1
fi
python3 - "$REPO" "$SIGNET_WORK" "$embedded" <<'PY'
from pathlib import Path
import hashlib, sys
repo, work, embedded = map(Path, sys.argv[1:])
manifest = [
    (8, '/proc/boot/devc-tpm', embedded / 'devc-tpm'),
    (9, '/proc/boot/libtss2-tcti-device.so.0', embedded / 'libtss2-tcti-device.so.0'),
    (9, '/proc/boot/signet-measure', embedded / 'signet-measure'),
    (10, '/proc/boot/vtpm-guest.sh', repo / 'image/vtpm-guest.sh'),
]
# The packed signet-measure must write event log v2 (path-bound); a binary without that
# format's text would make every prediction below wrong, so the build stops.
packed = (embedded / 'signet-measure').read_bytes()
version = 2 if (b'# signet-eventlog-v2' in packed or b'signet-file-v1' in packed) else 1
if version != 2:
    sys.exit('build-vtpm-images: signet-measure does not write event log v2')
(work / 'expected.log-format').write_text(f'{version}\n')


def predict(entries):
    pcrs = {pcr: bytes(32) for pcr in (8, 9, 10)}
    for pcr, name, path in entries:
        value = hashlib.sha256(path.read_bytes()).digest()
        if version == 2:
            value = hashlib.sha256(b'signet-file-v1\0' + name.encode() + b'\0' + value).digest()
        pcrs[pcr] = hashlib.sha256(pcrs[pcr] + value).digest()
    return b''.join(pcrs.values())


(work / 'expected.pcrs').write_bytes(predict(manifest))
guest_b = work / 'vtpm-guest-b.sh'
if guest_b.exists():
    manifest[-1] = (10, '/proc/boot/vtpm-guest.sh', guest_b)
    (work / 'expected-l3b.pcrs').write_bytes(predict(manifest))
PY
remove_embedded
trap - EXIT

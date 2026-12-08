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
python3 - "$SIGNET_WORK" <<'PY'
from pathlib import Path
import secrets, sys
Path(sys.argv[1], 'nonce.hex').write_text(secrets.token_hex(32) + '\n')
PY
for directory in "$SIGNET_VM" "$SIGNET_VM/guest-image"; do
    mkdir -p "$directory"
    cd "$directory"
    df -h .
    df -Pk . | awk 'NR > 1 && $4 < 1048576 { low = 1 } END { exit low }'
    if [ "$directory" = "$SIGNET_VM" ]; then
        mkqnximage --force --clean --noprompt --type=qemu --arch=aarch64le --qvm=yes \
            --hostname=signet-hyp --ssh-ident="${SIGNET_SSH_IDENT:-$HOME/.ssh/id_ed25519.pub}" \
            --cpu=2 --ram=2G --sys-size=100 --data-size=100
    else
        mkqnximage --force --clean --noprompt --type=qvm --arch=aarch64le \
            --cpu=1 --ram=256M --sys-size=80 --data-size=100
    fi
done
python3 - "$REPO" "$SIGNET_WORK" <<'PY'
from pathlib import Path
import hashlib, re, sys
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
payload['vtpm-nonce.hex'] = work / 'nonce.hex'
text += '\n[-optional autoso=add]\n[search=${MKIFS_PATH}:${QNX_TARGET}/aarch64le]\ndevc-serpl011=sbin/devc-serpl011\nrandom=usr/sbin/random\npipe=sbin/pipe\n'
for name, source in payload.items():
    text += f'[perms=0555] {name}={source}\n'
for name in ('tpm2_pcrread', 'tpm2_createek', 'tpm2_createak', 'tpm2_evictcontrol', 'tpm2_flushcontext', 'tpm2_readpublic', 'tpm2_quote'):
    text += f'[perms=0555] {name}=usr/bin/{name}\n'
text += '[type=link] base64=toybox\n[type=link] printf=toybox\n[type=link] tr=toybox\n'
(work / 'inner.build').write_text(text)
PY
mkifs -nn "$SIGNET_WORK/inner.build" "$SIGNET_WORK/inner.ifs"
embedded=$(mktemp -d "$SIGNET_WORK/embedded.XXXXXX")
trap 'rm -r "$embedded"' EXIT
dumpifs -b -d "$embedded" -f devc-tpm -f libtss2-tcti-device.so.0 -f signet-measure "$SIGNET_WORK/inner.ifs"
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
pcrs = {pcr: bytes(32) for pcr in (8, 9, 10)}
for pcr, guest_path, path in manifest:
    digest = hashlib.sha256(path.read_bytes()).digest()
    # Event log v2: signet-measure extends SHA256("signet-file-v1\0" || path || "\0" || digest).
    extended = hashlib.sha256(b'signet-file-v1\x00' + guest_path.encode() + b'\x00' + digest).digest()
    pcrs[pcr] = hashlib.sha256(pcrs[pcr] + extended).digest()
(work / 'expected.pcrs').write_bytes(b''.join(pcrs.values()))
PY
rm -r "$embedded"
trap - EXIT

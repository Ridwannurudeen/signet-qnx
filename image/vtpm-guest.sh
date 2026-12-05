#!/bin/sh
set -e
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "SIGNET VTPM FAILED $rc"; fi' 0
umask 077
export TPM2TOOLS_TCTI=device:/dev/tpm0
OUT=/dev/shmem
cd "$OUT"
devc-tpm -a 0x21000000 -i tis
tpmprobe
signet-measure -T "$TPM2TOOLS_TCTI" -l "$OUT/eventlog" /proc/boot/vtpm-measure.list
tpm2_pcrread -o pcrs.bin sha256:8,9,10
tpm2_createek -c ek.ctx -G rsa -u ek.pub >/dev/null
tpm2_evictcontrol -C o -c ek.ctx 0x81010000 >/dev/null
tpm2_flushcontext -t >/dev/null
tpm2_createak -C 0x81010000 -c ak.ctx -G rsa -g sha256 -s rsassa -u ak.pub -n ak.name >/dev/null
tpm2_evictcontrol -C o -c ak.ctx 0x81010002 >/dev/null
tpm2_flushcontext -t >/dev/null
tpm2_readpublic -c 0x81010002 -f pem -o ak.pem >/dev/null
tpm2_quote -c 0x81010002 -l sha256:8,9,10 -q "$(cat /proc/boot/vtpm-nonce.hex)" -g sha256 -m quote.msg -s quote.sig >/dev/null
for name in ak.pem quote.msg quote.sig eventlog pcrs.bin; do
    printf 'SIGNET_ARTIFACT %s ' "$name"
    base64 < "$name" | tr -d '\n'
    printf '\n'
done
echo 'SIGNET VTPM QUOTE READY'

#!/bin/sh
# Signet vTPM guest: two actions driven by a small read-only data file baked into
# the boot image (/proc/boot/vtpm-input).
#   provision [-] [hold]
#                     create the persistent EK (0x81010000) and AK (0x81010002)
#                     once in vtpmd's sealed state, then export the AK public key.
#   attest <nonce> [hold]
#                     measure and quote under the already-provisioned persistent AK,
#                     using <nonce> (32 bytes, lowercase hex) as the quote nonce. The
#                     optional hold (whole seconds) delays the start of the work.
set -e
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "SIGNET VTPM FAILED $rc"; fi' 0
echo "SIGNET VTPM GUEST STARTED"
umask 077
export TPM2TOOLS_TCTI=device:/dev/tpm0
OUT=/dev/shmem
cd "$OUT"
IFS=' ' read -r action nonce hold < /proc/boot/vtpm-input
# An optional third field holds the guest for that many seconds before it touches the TPM.
# The two-guest run sets it so both guests have started before either one finishes.
case "$hold" in
    *[!0-9]*) echo "SIGNET VTPM FAILED: hold must be whole seconds" >&2; exit 1 ;;
esac
if [ -n "$hold" ]; then
    [ "$hold" -le 120 ] || { echo "SIGNET VTPM FAILED: hold is at most 120 seconds" >&2; exit 1; }
    sleep "$hold"
fi
case "$action" in
provision) ;;
attest)
    if [ "${#nonce}" -ne 64 ]; then
        echo "SIGNET VTPM FAILED: nonce must be 32 bytes" >&2
        exit 1
    fi
    case "$nonce" in
        *[!0-9a-f]*) echo "SIGNET VTPM FAILED: nonce must be lowercase hex" >&2; exit 1 ;;
    esac
    ;;
*)
    echo "SIGNET VTPM FAILED: unknown action '$action'" >&2
    exit 1
    ;;
esac

# Provision only starts the TPM: an empty manifest leaves PCRs untouched for the
# attest boot, which shares the stage-0 backend. No extra probe is executed.
devc-tpm -a 0x21000000 -i tis
manifest=/dev/null
if [ "$action" = attest ]; then manifest=/proc/boot/vtpm-measure.list; fi
signet-measure -S -T "$TPM2TOOLS_TCTI" -l "$OUT/eventlog" "$manifest"
case "$action" in
provision)
    tpm2_createek -c ek.ctx -G rsa -u ek.pub >/dev/null
    tpm2_evictcontrol -C o -c ek.ctx 0x81010000 >/dev/null
    tpm2_flushcontext -t >/dev/null
    tpm2_createak -C 0x81010000 -c ak.ctx -G rsa -g sha256 -s rsassa -u ak.pub -n ak.name >/dev/null
    tpm2_evictcontrol -C o -c ak.ctx 0x81010002 >/dev/null
    tpm2_flushcontext -t >/dev/null
    tpm2_readpublic -c 0x81010002 -f pem -o ak.pem -q ak.qname >/dev/null
    printf 'SIGNET_ARTIFACT ak.pem '
    base64 < ak.pem | tr -d '\n'
    printf '\nSIGNET_ARTIFACT ak.name '
    base64 < ak.name | tr -d '\n'
    printf '\nSIGNET_ARTIFACT ak.qname '
    base64 < ak.qname | tr -d '\n'
    printf '\nSIGNET VTPM PROVISION READY\n'
    ;;
attest)
    tpm2_pcrread -o pcrs.bin sha256:8,9,10
    tpm2_quote -c 0x81010002 -l sha256:8,9,10 -q "$nonce" -g sha256 -m quote.msg -s quote.sig >/dev/null
    for name in quote.msg quote.sig eventlog pcrs.bin; do
        printf 'SIGNET_ARTIFACT %s ' "$name"
        base64 < "$name" | tr -d '\n'
        printf '\n'
    done
    echo 'SIGNET VTPM QUOTE READY'
    ;;
esac

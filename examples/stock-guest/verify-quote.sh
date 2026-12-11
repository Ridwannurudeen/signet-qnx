#!/bin/bash
# Host side: decode the stock guest's STOCK_ARTIFACT lines and check its quote with the
# stock tpm2_checkquote against the AK it printed and the nonce the host chose.
# usage: verify-quote.sh <guest console log> <output dir> <nonce: 64 lowercase hex>
# STOCK_CHECKQUOTE names the tpm2_checkquote to run; the default is the one on PATH.
set -euo pipefail
[ $# = 3 ] || { echo "usage: $0 console.log outdir nonce" >&2; exit 2; }
LOG=$1 OUT=$2 NONCE=$3
[[ $NONCE =~ ^[0-9a-f]{64}$ ]] || { echo "nonce must be 64 lowercase hex" >&2; exit 2; }
CHECKQUOTE=${STOCK_CHECKQUOTE:-tpm2_checkquote}
mkdir -p "$OUT"
python3 - "$LOG" "$OUT" <<'PY'
import base64, re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(errors='replace')
names = ['ak.pem', 'ak.name', 'quote.msg', 'quote.sig', 'quote.pcrs', 'nonce.hex']
rows = re.findall(r'^STOCK_ARTIFACT ([a-z.]+) ([A-Za-z0-9+/=]+)\r?$', text, flags=re.M)
if sorted(n for n, _ in rows) != sorted(names):
    raise SystemExit(f'missing or duplicate artifacts: {[n for n, _ in rows]}')
for name, data in rows:
    raw = base64.b64decode(data, validate=True)
    if not raw or len(raw) > 65536:
        raise SystemExit(f'bad size for {name}')
    (Path(sys.argv[2]) / name).write_bytes(raw)
PY
[ "$(cat "$OUT/nonce.hex")" = "$NONCE" ] || { echo "guest quoted nonce $(cat "$OUT/nonce.hex"), host expected $NONCE" >&2; exit 1; }
grep -m1 -E 'tpm_tis .*TPM \(vendor-id' "$LOG" || { echo "no kernel tpm_tis line in the console" >&2; exit 1; }
"$CHECKQUOTE" --version
"$CHECKQUOTE" -u "$OUT/ak.pem" -m "$OUT/quote.msg" -s "$OUT/quote.sig" -f "$OUT/quote.pcrs" -g sha256 -q "$NONCE"
echo "STOCK QUOTE VERIFIED (tpm2_checkquote, AK printed by the guest, host nonce $NONCE)"

#!/usr/bin/env bash
# Run CryptoVerif on the PQC-core model. Thejas Rao, NITK.
#   ./formal/run_cryptoverif.sh [out-dir]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../results/cryptoverif}
mkdir -p "$OUT"
command -v cryptoverif >/dev/null || { echo "cryptoverif not on PATH (try: eval \$(opam env))"; exit 1; }
cryptoverif -help 2>&1 | head -1 > "$OUT/cryptoverif-version.txt"
s=$(date +%s.%N)
timeout 3600 cryptoverif "$HERE/pqt_core.ocv" > "$OUT/pqt_core.log" 2>&1
rc=$?
e=$(python3 -c "print(round($(date +%s.%N)-$s,2))")
echo "exit=$rc time=${e}s"
if grep -qE "^RESULT|All queries proved" "$OUT/pqt_core.log"; then
  grep -E "^RESULT|All queries proved|Proved|Could not prove|^Adv" "$OUT/pqt_core.log" | tail -20
else
  echo "[!] no RESULT; first lines of CryptoVerif output:"; head -25 "$OUT/pqt_core.log"
fi

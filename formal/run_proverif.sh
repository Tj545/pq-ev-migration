#!/usr/bin/env bash
# Expand pqt_v1.pvt into nine variants (entry 040 adds three) and run ProVerif on each, plus the
# original ProVerif.pv as the baseline. Thejas Rao, NITK.
#   ./formal/run_proverif.sh [out-dir]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../results/proverif}
mkdir -p "$OUT/models"
command -v proverif >/dev/null || { echo "proverif not on PATH (try: eval \$(opam env))"; exit 1; }
proverif -help 2>&1 | head -1 > "$OUT/proverif-version.txt"
variants=${VARIANTS:-"FULL NO_OFFER_BINDING NO_PINNING NO_CLIENT_FLOOR NO_CLIENT_FLOOR+NO_QUANTUM NO_POLICY_CHECK IMPLICIT_REJECTION EARLY_CONFIRM IMPLICIT_REJECTION+EARLY_CONFIRM"}
printf "variant\tQ0_reach\tQ1_agreement\tQ2_downgrade\tQ3_secrecy_fs\tQ4_client_floor\tQ5_policy_rollback\tQ6a_presign_hyb\tQ6b_presign_1024\tQ2L_true_link\tseconds\n" > "$OUT/summary.tsv"
for v in $variants; do
  defs=""
  for d in ${v//+/ }; do [ "$d" != FULL ] && defs="$defs -D$d"; done
  m="$OUT/models/pqt_v1_${v//+/_}.pv"
  cpp -P -undef -traditional-cpp $defs "$HERE/pqt_v1.pvt" > "$m"
  s=$(date +%s.%N)
  timeout 1800 proverif "$m" > "$OUT/${v//+/_}.log" 2>&1
  e=$(python3 -c "import sys;print(round($(date +%s.%N)-$s,2))")
  r=$(grep '^RESULT' "$OUT/${v//+/_}.log" | grep -v '^RESULT (even' | sed -E 's/.* is (true|false|cannot be proved)\.?$/\1/' | tr '\n' '\t')
  if [ -z "$r" ]; then
    echo "[!] $v: ProVerif produced no RESULT lines. First lines of its output:"
    head -15 "$OUT/${v//+/_}.log" | sed 's/^/      /'
    r="ERROR(see ${v//+/_}.log)"$'\t'
  fi
  printf "%s\t%s%s\n" "$v" "$r" "$e" >> "$OUT/summary.tsv"
  echo "[*] $v done in ${e}s"
done
if [ -f "$HERE/../code/ProVerif.pv" ]; then
  timeout 600 proverif "$HERE/../code/ProVerif.pv" > "$OUT/original_ProVerif.log" 2>&1
  echo "original ProVerif.pv: $(grep -c '^RESULT.* is true' "$OUT/original_ProVerif.log") true, $(grep -c '^RESULT.* is false' "$OUT/original_ProVerif.log") false (RESULT lines)" >> "$OUT/summary.tsv"
fi
echo; column -t -s $'\t' "$OUT/summary.tsv" 2>/dev/null || cat "$OUT/summary.tsv"

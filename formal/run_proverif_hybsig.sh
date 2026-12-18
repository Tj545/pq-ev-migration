#!/usr/bin/env bash
# N9 (entry 022): composite-signature hedge. 3 signature choices x 4 adversaries.
#   ./formal/run_proverif_hybsig.sh [out-dir]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/../results/proverif-hybsig}
mkdir -p "$OUT/models"
command -v proverif >/dev/null || { echo "proverif not on PATH (try: eval \$(opam env))"; exit 1; }
printf "signature\tadversary\tauthentication\tsecrecy\tseconds\n" > "$OUT/summary.tsv"
for sig in SIG_MLDSA SIG_ED SIG_HYB; do
  for adv in NONE QUANTUM LATTICE QUANTUM+LATTICE; do
    defs="-D$sig"; [ "$adv" != NONE ] && for d in ${adv//+/ }; do defs="$defs -D$d"; done
    tag="${sig}_${adv//+/_}"; m="$OUT/models/$tag.pv"
    cpp -P -undef -traditional-cpp $defs "$HERE/pqt_hybsig.pvt" > "$m"
    s=$(date +%s.%N)
    timeout 1800 proverif "$m" > "$OUT/$tag.log" 2>&1
    e=$(python3 -c "print(round($(date +%s.%N)-$s,2))")
    r=$(grep '^RESULT' "$OUT/$tag.log" | grep -v '^RESULT (even' | sed -E 's/.* is (true|false|cannot be proved)\.?$/\1/' | tr '\n' '\t')
    if [ -z "$r" ]; then echo "[!] $tag: no RESULT lines:"; head -15 "$OUT/$tag.log" | sed 's/^/      /'; r="ERROR"$'\t'"ERROR"$'\t'; fi
    printf "%s\t%s\t%s%s\n" "${sig#SIG_}" "$adv" "$r" "$e" >> "$OUT/summary.tsv"
  done
done
column -t -s $'\t' "$OUT/summary.tsv" 2>/dev/null || cat "$OUT/summary.tsv"
echo "expected: MLDSA fails only with LATTICE; ED fails only with QUANTUM; HYB fails only with QUANTUM+LATTICE"

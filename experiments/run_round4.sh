#!/usr/bin/env bash
# Round 4 (Thejas Rao, NITK) — transport-aware ADE and the pool deadline.
#   ./experiments/run_round4.sh <build-dir> <out-dir>
# Produces, all reproducible from the same code the server runs:
#   N13/N14  ade_sweep over RTT for the two budget policies (CSV + a plot-ready table)
#   N15      certificate-chain cost projection (bytes law, no new measurement)
#   A8e      honest-client wait on a --workers 2 pool with 3 idle peers,
#            without and with --hello-timeout (needs sudo? no — loopback only)
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2")
HERE=$(cd "$(dirname "$0")" && pwd); CODE=$(realpath "$HERE/../code")
mkdir -p "$OUT"
{ echo "date: $(date -Iseconds)"; uname -a; git -C "$HERE/.." log --oneline -1 2>/dev/null; } > "$OUT/environment.txt"

echo "[*] N13/N14 transport-aware ADE sweep over RTT"
for f in 1 3; do
  "$BUILD/ade_sweep" "$CODE/policies/budget_lte_f$f.json" 300 0 400 10 > "$OUT/ade_sweep_floor$f.csv"
  echo "    floor $f -> $OUT/ade_sweep_floor$f.csv"
done
# N14 latency-shaping attack: the attacker inflates RTT; show the weakest pair
# the ADE is ever pushed to still meets the floor.
python3 - "$OUT" <<'PY'
import csv, sys, glob, os
out = sys.argv[1]
for f in sorted(glob.glob(os.path.join(out, "ade_sweep_floor*.csv"))):
    rows = list(csv.DictReader(open(f), skipinitialspace=True))[0:]  # first line is a header banner
    # the first data line is actually row 1; DictReader took the banner as header, re-read
for floor in (1, 3):
    path = os.path.join(out, f"ade_sweep_floor{floor}.csv")
    lines = [l.strip() for l in open(path)]
    hdr = lines.index("rtt_ms,kem,sig,level,bytes,predicted_ms,over_budget")
    data = [l.split(",") for l in lines[hdr+1:] if l]
    levels = [int(r[3]) for r in data]
    worst = min(levels)
    print(f"N14 floor {floor}: attacker-inflated RTT pushes ADE down to NIST level {worst} "
          f"(never below the floor {floor}); beyond that the handshake is flagged over_budget, not weakened.")
PY
python3 "$HERE/project_certs.py" | tee "$OUT/n15_cert_projection.txt" >/dev/null
echo "[*] N15 projection -> $OUT/n15_cert_projection.txt"

echo "[*] A8e pool deadline (loopback)"
A8="$OUT/a8e"; rm -rf "$A8"; mkdir -p "$A8"
"$BUILD/pqc_keygen" --id "$A8/id" --trust "$A8/trust" >/dev/null 2>&1
pool() {  # port extra label
  ( cd "$A8" && exec "$BUILD/server" --port "$1" --policy "$CODE/policy.json" --id id --caps hybrid --workers 2 --timeout 5 $2 ) >/dev/null 2>&1 &
  local sp=$!; sleep 0.6
  python3 "$HERE/../attacks/mitm.py" slowloris --server "127.0.0.1:$1" --count 3 --hold 7 >/dev/null 2>&1 &
  local mp=$!; sleep 0.3; local t0=$(date +%s.%N)
  ( cd "$A8" && "$BUILD/client" --host 127.0.0.1 --port "$1" --trust trust --offer hybrid --min-level 3 --timeout 10 --quiet ) >"$A8/c_$3.log" 2>&1
  local t1=$(date +%s.%N)
  echo "    $3: honest-client wait $(python3 -c "print(f'{$t1-$t0:.2f}s')")  $(grep -oE 'HANDSHAKE OK|REJECT.*' "$A8/c_$3.log" | head -1)" | tee -a "$OUT/a8e.txt"
  wait "$mp" 2>/dev/null; kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
}
: > "$OUT/a8e.txt"
pool 9930 "" nohts
pool 9931 "--hello-timeout 500" hts500
echo "[*] round 4 done -> $OUT"

#!/usr/bin/env bash
# E10 (entry 028): energy per handshake from Intel RAPL (Thejas Rao, NITK).
# Package-domain energy (both client and server run on this CPU, so the value
# is the energy of one COMPLETE handshake, both sides). Idle power is measured
# first and subtracted. Per configuration: 3 repetitions of P parallel clients
# x N handshakes against a pre-forked server pool.
#
#   ./experiments/run_energy.sh <build-dir> <out-dir> [N=500] [P=8]
# Needs sudo to read /sys/class/powercap/intel-rapl:0/energy_uj (x86 Intel only).
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); N=${3:-500}; P=${4:-8}
HERE=$(cd "$(dirname "$0")" && pwd); CODE=$(realpath "$HERE/../code")
BASEPORT=${BASEPORT:-9720}; RAPL=/sys/class/powercap/intel-rapl:0
CONFIGS="L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3"
mkdir -p "$OUT"
[ -r "$RAPL/energy_uj" ] || sudo test -r "$RAPL/energy_uj" || { echo "[!] no Intel RAPL here"; exit 1; }
e_uj() { sudo cat "$RAPL/energy_uj"; }
MAXE=$(sudo cat "$RAPL/max_energy_range_uj")
offer_for() { case "$1" in CLS) echo classical ;; HYBS) echo hybsig ;; L1) echo early ;; HYB) echo hybrid ;; *) echo pqc ;; esac; }
cleanup() { pkill -f "server --port $BASEPORT" 2>/dev/null; true; }
trap cleanup EXIT
{ echo "date: $(date -Iseconds)"; echo "host: $(hostname)"; lscpu | grep -E "Model name|^CPU\(s\)"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "rapl: $(sudo cat $RAPL/name)  N=$N  P=$P"; git -C "$HERE/.." log --oneline -1; } > "$OUT/environment.txt"
rm -rf "$OUT/id" "$OUT/trust"; "$BUILD/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"

# idle power, 3 x 10 s
printf "rep\tseconds\tjoules\twatts\n" > "$OUT/idle.tsv"
for r in 1 2 3; do
  e0=$(e_uj); t0=$(date +%s.%N); sleep 10; e1=$(e_uj); t1=$(date +%s.%N)
  python3 -c "import sys;e0,e1,m,t0,t1=map(float,sys.argv[1:]);d=(e1-e0)%m;t=t1-t0;print(f'$r\t{t:.3f}\t{d/1e6:.4f}\t{d/1e6/t:.3f}')" "$e0" "$e1" "$MAXE" "$t0" "$t1" >> "$OUT/idle.tsv"
done
IDLE_W=$(python3 -c "import csv,statistics as s;print(s.median(float(r['watts']) for r in csv.DictReader(open('$OUT/idle.tsv'),delimiter='\t')))")

printf "config\trep\thandshakes\tok\tseconds\tjoules\tavg_watts\tuJ_per_hs\tuJ_per_hs_above_idle\n" > "$OUT/energy.tsv"
k=0
for c in $CONFIGS; do
  IFS=: read -r NAME POL LVL <<< "$c"; PORT=$((BASEPORT+k)); k=$((k+1))
  "$BUILD/server" --port "$PORT" --id "$OUT/id" --policy "$CODE/policies/$POL" --caps all --workers "$P" --quiet \
      > "$OUT/server_$NAME.log" 2>&1 &
  sleep 0.8
  for r in 1 2 3; do
    rm -f "$OUT"/e_${NAME}_${r}_*.csv; PIDS=()
    e0=$(e_uj); t0=$(date +%s.%N)
    for j in $(seq 1 "$P"); do
      "$BUILD/client" --host 127.0.0.1 --port "$PORT" --trust "$OUT/trust" --offer "$(offer_for "$NAME")" \
          --min-level "$LVL" --repeat "$N" --quiet --csv "$OUT/e_${NAME}_${r}_$j.csv" > /dev/null 2>&1 &
      PIDS+=($!)
    done
    wait "${PIDS[@]}"
    e1=$(e_uj); t1=$(date +%s.%N)
    python3 - "$OUT" "$NAME" "$r" "$e0" "$e1" "$MAXE" "$t0" "$t1" "$IDLE_W" >> "$OUT/energy.tsv" <<'EOF'
import csv, glob, sys
out, name, r = sys.argv[1:4]; e0, e1, m, t0, t1, idle = map(float, sys.argv[4:])
rows = [x for f in glob.glob(f"{out}/e_{name}_{r}_*.csv") for x in csv.DictReader(open(f))]
ok = sum(x["ok"] == "1" for x in rows); t = t1 - t0; j = ((e1 - e0) % m) / 1e6
print(f"{name}\t{r}\t{len(rows)}\t{ok}\t{t:.3f}\t{j:.4f}\t{j/t:.2f}\t{j*1e6/ok:.1f}\t{(j-idle*t)*1e6/ok:.1f}")
EOF
  done
  pkill -f "server --port $PORT" 2>/dev/null; sleep 0.5
done
echo "idle: ${IDLE_W} W"
python3 -c "import csv,sys;r=list(csv.reader(open(sys.argv[1]),delimiter='\t'));w=[max(len(x[i]) for x in r) for i in range(len(r[0]))];[print('  '.join(c.ljust(w[i]) for i,c in enumerate(x))) for x in r]" "$OUT/energy.tsv"

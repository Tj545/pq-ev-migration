#!/usr/bin/env bash
# E5: server handshake capacity (Thejas Rao, NITK).
# P parallel clients, each doing N sequential handshakes (no data transfer),
# against one forking server per configuration. Reports handshakes/second
# and client-side latency percentiles under load.
#
#   ./experiments/run_capacity.sh <build-dir> <out-dir> [N=200] ["1 4 16 64"]
#   SERVER_HOST=<ip> ...  -> servers from start_servers.sh on another host;
#                            copy that host's trust/ to <out-dir>/trust first.
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); N=${3:-200}; PARS=${4:-"1 4 16 64"}
HERE=$(cd "$(dirname "$0")" && pwd); CODE=$(realpath "$HERE/../code")
BASEPORT=${BASEPORT:-9500}; SERVER_HOST=${SERVER_HOST:-}
CONFIGS="L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3"
mkdir -p "$OUT"
cleanup() { [ -z "$SERVER_HOST" ] && pkill -f "server --port $BASEPORT" 2>/dev/null; true; }
trap cleanup EXIT
{ echo "date: $(date -Iseconds)"; echo "host: $(hostname)"; uname -a
  lscpu 2>/dev/null | grep -E "Model name|Architecture|^CPU\(s\)"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "server_host: ${SERVER_HOST:-local}  N: $N  parallel: $PARS"
  git -C "$HERE/.." log --oneline -1 2>/dev/null; } > "$OUT/environment.txt"
if [ -z "$SERVER_HOST" ]; then
  rm -rf "$OUT/id" "$OUT/trust"; "$BUILD/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"; HOST=127.0.0.1
else
  [ -d "$OUT/trust" ] || { echo "copy the server's trust/ to $OUT/trust"; exit 1; }; HOST=$SERVER_HOST
fi
offer_for() { case "$1" in CLS) echo classical ;; HYBS) echo hybsig ;; HYB) echo hybrid ;; L1) echo early ;; *) echo pqc ;; esac; }
printf "config\tparallel\thandshakes\tok\twall_s\ths_per_s\tp50_ms\tp95_ms\tp99_ms\n" > "$OUT/capacity.tsv"
k=0
for c in $CONFIGS; do
  IFS=: read -r NAME POLICY LVL <<< "$c"; PORT=$((BASEPORT+k)); k=$((k+1))
  if [ -z "$SERVER_HOST" ]; then
    "$BUILD/server" --port $PORT --id "$OUT/id" --policy "$CODE/policies/$POLICY" --caps all --max-conn 256 ${SERVER_EXTRA:-} --quiet \
        > "$OUT/server_$NAME.log" 2>&1 &
    sleep 0.5
  fi
  for P in $PARS; do
    rm -f "$OUT"/cap_${NAME}_P${P}_*.csv
    T0=$(date +%s.%N); PIDS=()
    for j in $(seq 1 "$P"); do
      "$BUILD/client" --host "$HOST" --port $PORT --trust "$OUT/trust" --offer "$(offer_for $NAME)" \
          --min-level $LVL --repeat "$N" --csv "$OUT/cap_${NAME}_P${P}_$j.csv" --quiet > /dev/null 2>&1 &
      PIDS+=($!)
    done
    wait "${PIDS[@]}"
    T1=$(date +%s.%N)
    python3 - "$OUT" "$NAME" "$P" "$T0" "$T1" >> "$OUT/capacity.tsv" <<'EOF'
import csv, glob, sys
out, name, p, t0, t1 = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
rows = [r for f in glob.glob(f"{out}/cap_{name}_P{p}_*.csv") for r in csv.DictReader(open(f))]
lat = sorted(float(r["hs_ms"]) for r in rows if r["ok"] == "1")
q = lambda x: lat[min(len(lat) - 1, int(round(x * (len(lat) - 1))))] if lat else float("nan")
wall = t1 - t0
print(f"{name}\t{p}\t{len(rows)}\t{len(lat)}\t{wall:.2f}\t{len(lat)/wall:.1f}\t{q(.5):.3f}\t{q(.95):.3f}\t{q(.99):.3f}")
EOF
  done
  [ -z "$SERVER_HOST" ] && pkill -f "server --port $PORT" 2>/dev/null
done
column -t "$OUT/capacity.tsv" 2>/dev/null || cat "$OUT/capacity.tsv"

#!/usr/bin/env bash
# E9 (entry 028): constrained charger / vehicle CPU (Thejas Rao, NITK).
# One side of the handshake runs inside a systemd scope limited to a share of
# ONE core (CPUQuota, 10 ms enforcement period, pinned to one CPU); the other
# side is unconstrained. role=server models a weak charger controller (SECC:
# KEM keygen + decaps + signing); role=client a weak vehicle controller (EVCC:
# encaps + verify).
#
#   ./experiments/run_cpulimit.sh <build-dir> <out-dir> [repeats=100] ["100 50 25 10"]
# Needs sudo (systemd-run --scope). Output: <out-dir>/cpu.tsv + CSVs.
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); N=${3:-100}; QUOTAS=${4:-"100 50 25 10"}
HERE=$(cd "$(dirname "$0")" && pwd); CODE=$(realpath "$HERE/../code")
BASEPORT=${BASEPORT:-9700}; PIN=${PIN:-3}
CONFIGS="L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3"
mkdir -p "$OUT"
offer_for() { case "$1" in CLS) echo classical ;; HYBS) echo hybsig ;; L1) echo early ;; HYB) echo hybrid ;; *) echo pqc ;; esac; }
limited() {   # quota cmd... -> runs cmd in a CPU-limited scope as the current user
  sudo systemd-run --scope -q -p CPUQuota="$1%" -p CPUQuotaPeriodSec=10ms -p AllowedCPUs="$PIN" \
       --uid="$(id -u)" --gid="$(id -g)" "${@:2}"
}
cleanup() { pkill -f "server --port $BASEPORT" 2>/dev/null; true; }
trap cleanup EXIT
{ echo "date: $(date -Iseconds)"; echo "host: $(hostname)"; uname -a; lscpu | grep -E "Model name|^CPU\(s\)"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "pinned cpu: $PIN  quotas: $QUOTAS  repeats: $N"; systemd-run --version | head -1
  git -C "$HERE/.." log --oneline -1; } > "$OUT/environment.txt"
{ sudo -n true 2>/dev/null || sudo -v; } || { echo "needs sudo"; exit 1; }
limited 50 true || { echo "[!] systemd-run --scope with CPUQuota failed on this machine"; exit 1; }
rm -rf "$OUT/id" "$OUT/trust"; "$BUILD/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"
printf "role\tquota_pct\tconfig\tok\tmedian_ms\tp95_ms\n" > "$OUT/cpu.tsv"
for role in server client; do
  for q in $QUOTAS; do
    k=0
    for c in $CONFIGS; do
      IFS=: read -r NAME POL LVL <<< "$c"; PORT=$((BASEPORT+k)); k=$((k+1))
      SRV=("$BUILD/server" --port "$PORT" --id "$OUT/id" --policy "$CODE/policies/$POL" --caps all --workers 1 --quiet --timeout 30)
      CLI=("$BUILD/client" --host 127.0.0.1 --port "$PORT" --trust "$OUT/trust" --offer "$(offer_for "$NAME")"
           --min-level "$LVL" --repeat "$N" --quiet --timeout 30 --csv "$OUT/hs_${role}_q${q}_${NAME}.csv")
      rm -f "$OUT/hs_${role}_q${q}_${NAME}.csv"
      if [ "$role" = server ]; then
        limited "$q" "${SRV[@]}" > "$OUT/server_${role}_q${q}_${NAME}.log" 2>&1 &
        sleep 0.8; taskset -c $((PIN+1)) "${CLI[@]}" > "$OUT/client_${role}_q${q}_${NAME}.log" 2>&1
      else
        taskset -c $((PIN+1)) "${SRV[@]}" > "$OUT/server_${role}_q${q}_${NAME}.log" 2>&1 &
        sleep 0.5; limited "$q" "${CLI[@]}" > "$OUT/client_${role}_q${q}_${NAME}.log" 2>&1
      fi
      pkill -f "server --port $PORT" 2>/dev/null; sleep 0.3
      python3 - "$OUT/hs_${role}_q${q}_${NAME}.csv" "$role" "$q" "$NAME" >> "$OUT/cpu.tsv" <<'EOF'
import csv, statistics as st, sys
f, role, q, name = sys.argv[1:]
try: rows = list(csv.DictReader(open(f)))
except FileNotFoundError: rows = []
lat = sorted(float(r["hs_ms"]) for r in rows if r["ok"] == "1")
print(f"{role}\t{q}\t{name}\t{len(lat)}/{len(rows)}\t" + (f"{st.median(lat):.3f}\t{lat[int(.95*(len(lat)-1))]:.3f}" if lat else "-\t-"))
EOF
    done
  done
done
python3 -c "import csv,sys;r=list(csv.reader(open(sys.argv[1]),delimiter='\t'));w=[max(len(x[i]) for x in r) for i in range(len(r[0]))];[print('  '.join(c.ljust(w[i]) for i,c in enumerate(x))) for x in r]" "$OUT/cpu.tsv"

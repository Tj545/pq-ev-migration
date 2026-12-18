#!/usr/bin/env bash
# E2/E3 network experiments (Thejas Rao, NITK).
#
# Local mode (one machine, loopback, optional netem):
#   ./experiments/run_net.sh <build-dir> <out-dir> [repeats=200] [transfer-bytes=1048576]
# Two-machine mode (client side; servers started on the other host with
#   ./experiments/start_servers.sh <build-dir> <id-dir>):
#   SERVER_HOST=<ip> ./experiments/run_net.sh <build-dir> <out-dir> [repeats] [bytes]
#
# Configurations (policy file -> negotiated pair):
#   L1  pqc_l1.json     ML-KEM-512  + ML-DSA-44
#   L3  pqc_l3.json     ML-KEM-768  + ML-DSA-65
#   L5  pqc_l5.json     ML-KEM-1024 + ML-DSA-87
#   HYB hybrid_l3.json  X25519+ML-KEM-768 + ML-DSA-65
#   CLS classical.json  X25519 + Ed25519 (classical baseline)
#   HYBS hybsig_l3.json X25519+ML-KEM-768 + Ed25519+ML-DSA-65 composite (entry 022)
# Network profiles (local mode, applied to loopback with tc netem; needs sudo):
#   none | rtt20 (10 ms each way) | rtt100 (50 ms each way) | loss1 (10 ms + 1% loss)
#   plc | plcmin | ltem | nbiot  (bandwidth-limited links, entry 028)
# XFER_RUNS=0 skips the bulk-transfer runs (use it on slow links).
# Set PROFILES="none" to skip netem. SERVER_EXTRA="--workers 4" runs pre-forked servers (entry 022).
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); REPEAT=${3:-200}; BYTES=${4:-1048576}
HERE=$(cd "$(dirname "$0")" && pwd)
CODE=$(realpath "$HERE/../code")
PROFILES=${PROFILES:-"none rtt20 rtt100 loss1"}
SERVER_HOST=${SERVER_HOST:-}
BASEPORT=${BASEPORT:-9500}
mkdir -p "$OUT"

CONFIGS=${CONFIGS:-"L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3"}

netem_args() {
  case "$1" in
    rtt20)  echo "delay 10ms" ;;
    rtt100) echo "delay 50ms" ;;
    loss1)  echo "delay 10ms loss 1%" ;;
    # entry 028: bandwidth-limited transport links (rate applies to the one
    # loopback queue, i.e. shared by both directions = conservative)
    plc)    echo "delay 2ms rate 4920kbit" ;;    # HomePlug Green PHY default mode, 4.92 Mbit/s (ISO 15118-3)
    plcmin) echo "delay 2ms rate 256kbit" ;;     # HomePlug GP minimum effective throughput, 256 kbit/s
    ltem)   echo "delay 50ms rate 300kbit" ;;    # LTE-M (Cat-M1) ~300 kbit/s downlink, ~100 ms RTT
    nbiot)  echo "delay 500ms rate 26kbit" ;;    # NB-IoT (Cat-NB1) 26 kbit/s downlink peak, ~1 s latency
    *)      echo "" ;;
  esac
}
cleanup() { [ -z "$SERVER_HOST" ] && sudo -n tc qdisc del dev lo root 2>/dev/null; pkill -f "server --port $BASEPORT" 2>/dev/null; true; }
trap cleanup EXIT

# environment record
{
  echo "date: $(date -Iseconds)"; echo "host: $(hostname)"; uname -a
  lscpu 2>/dev/null | grep -E "Model name|Architecture|^CPU\(s\)"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "server_host: ${SERVER_HOST:-local}"; echo "repeats: $REPEAT  transfer_bytes: $BYTES"
  git -C "$HERE/.." log --oneline -1 2>/dev/null
} > "$OUT/environment.txt"

# identities and trust store (local mode); in two-machine mode copy trust/ from the server host
if [ -z "$SERVER_HOST" ]; then
  rm -rf "$OUT/id" "$OUT/trust"
  "$BUILD/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"
  HOST=127.0.0.1
else
  [ -d "$OUT/trust" ] || { echo "two-machine mode: copy the server's trust/ directory to $OUT/trust first"; exit 1; }
  HOST=$SERVER_HOST
  PROFILES="none"
fi

for prof in $PROFILES; do
  if [ -z "$SERVER_HOST" ]; then
    sudo -n tc qdisc del dev lo root 2>/dev/null
    a=$(netem_args "$prof")
    if [ -n "$a" ]; then
      if ! sudo tc qdisc add dev lo root netem $a; then echo "[!] netem failed (sudo?); skipping $prof"; continue; fi
    fi
  fi
  echo "[*] profile $prof"
  i=0
  for c in $CONFIGS; do
    name=${c%%:*}; rest=${c#*:}; pol=${rest%%:*}; lvl=${rest##*:}
    port=$((BASEPORT + i)); i=$((i + 1))
    offer=full; [ "$name" = HYBS ] && offer=all     # "full" keeps the pre-022 CLIENT_HELLO bytes
    if [ -z "$SERVER_HOST" ]; then
      "$BUILD/server" --port "$port" --policy "$CODE/policies/$pol" --id "$OUT/id" --caps all ${SERVER_EXTRA:-} --quiet --timeout 30 \
        > "$OUT/server_${prof}_${name}.log" 2>&1 &
      SPID=$!; sleep 0.3
    fi
    "$BUILD/client" --host "$HOST" --port "$port" --trust "$OUT/trust" --offer "$offer" --min-level "$lvl" \
      --repeat "$REPEAT" --quiet --timeout 30 --csv "$OUT/hs_${prof}_${name}.csv" > "$OUT/client_${prof}_${name}.log" 2>&1
    [ "${XFER_RUNS:-5}" -gt 0 ] && "$BUILD/client" --host "$HOST" --port "$port" --trust "$OUT/trust" --offer "$offer" --min-level "$lvl" \
      --repeat "${XFER_RUNS:-5}" --quiet --timeout 60 --send-bytes "$BYTES" --csv "$OUT/xfer_${prof}_${name}.csv" >> "$OUT/client_${prof}_${name}.log" 2>&1
    echo "    $name: $(tail -1 "$OUT/client_${prof}_${name}.log")"
    [ -z "$SERVER_HOST" ] && { kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  done
done
[ -z "$SERVER_HOST" ] && sudo -n tc qdisc del dev lo root 2>/dev/null

python3 "$HERE/summarize_net.py" "$OUT" | tee "$OUT/summary.md"

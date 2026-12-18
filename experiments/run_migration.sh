#!/usr/bin/env bash
# N8: staged migration experiment (Thejas Rao, NITK).
#
# A server walks through four policy stages while a mixed fleet of clients
# keeps connecting. For every (stage, client) we record what is negotiated,
# then repeat each pair under three active downgrade attacks (A1 strip,
# A2 floor, A3 stage). A run is a DOWNGRADE if the attacked run is accepted
# with a weaker pair than the honest run; otherwise SAFE.
#
#   ./experiments/run_migration.sh <build-dir> <out-dir> [repeats=50]
#   SERVER_HOST=<ip> ...   -> servers already running on another host
#                             (start them with MIGRATION_SERVERS_ONLY=1 there);
#                             copy that host's trust/ into <out-dir>/trust.
#
# Stages (code/policies/):
#   S0 v1.0 classical era   S1 v2.0 hybrid + fallback
#   S2 v3.0 PQC >= L3       S3 v4.0 PQC-only L5
# Fleet (offer profile, own floor, minimum policy version it accepts):
#   F1 legacy-EV      classical  0  0
#   F2 early-PQC      early      1  0
#   F3 transitional   hybrid     0  0
#   F4 updated        hybrid     3  2.0
#   F5 PQC-only       pqc        3  3.0
#   F6 PQC-L5         pqc        5  3.0
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); REPEAT=${3:-50}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(realpath "$HERE/.."); POL="$ROOT/code/policies"
MITM="python3 $ROOT/attacks/mitm.py"
BASEPORT=${BASEPORT:-9800}; SERVER_HOST=${SERVER_HOST:-}
mkdir -p "$OUT"

STAGES="S0:stage0_classical.json S1:stage1_hybrid.json S2:stage2_pqc.json S3:stage3_pqc_l5.json"
FLEET="F1:classical:0:0 F2:early:1:0 F3:hybrid:0:0 F4:hybrid:3:2.0 F5:pqc:3:3.0 F6:pqc:5:3.0"

cleanup() { pkill -f "server --port $BASEPORT" 2>/dev/null; for i in 1 2 3; do pkill -f "server --port $((BASEPORT+i))" 2>/dev/null; done; pkill -f "mitm.py relay --listen $((BASEPORT+50))" 2>/dev/null; true; }

start_servers() {   # identities + 4 servers on BASEPORT..BASEPORT+3
  rm -rf "$OUT/id" "$OUT/trust"
  "$BUILD/pqc_keygen" --id "$OUT/id" --trust "$OUT/trust" > "$OUT/keygen.log"
  local i=0
  for st in $STAGES; do
    "$BUILD/server" --port $((BASEPORT+i)) --id "$OUT/id" --policy "$POL/${st#*:}" --caps full ${SERVER_EXTRA:-} --quiet \
        > "$OUT/server_${st%%:*}.log" 2>&1 &
    i=$((i+1))
  done
  sleep 1
}

if [ "${MIGRATION_SERVERS_ONLY:-0}" = 1 ]; then
  start_servers; echo "servers on ports $BASEPORT-$((BASEPORT+3)); copy $OUT/trust to the client host"; wait; exit 0
fi

{ echo "date: $(date -Iseconds)"; echo "host: $(hostname)"; uname -a
  lscpu 2>/dev/null | grep -E "Model name|Architecture"
  echo "server_host: ${SERVER_HOST:-local}  repeats: $REPEAT"
  git -C "$ROOT" log --oneline -1 2>/dev/null; } > "$OUT/environment.txt"

if [ -z "$SERVER_HOST" ]; then trap cleanup EXIT; start_servers; HOST=127.0.0.1
else [ -d "$OUT/trust" ] || { echo "copy the server's trust/ to $OUT/trust first"; exit 1; }; HOST=$SERVER_HOST; fi

outcome() {   # first HANDSHAKE/REJECT line -> "ACCEPT kem sig level" | "REJECT reason"
  local line; line=$(grep -m1 -E "^(HANDSHAKE OK|REJECT)" "$1")
  case "$line" in
    "HANDSHAKE OK"*) echo "$line" | sed -E 's/HANDSHAKE OK kem=([^ ]+) sig=([^ ]+) level=([0-9]+).*/ACCEPT \1 \2 \3/' ;;
    REJECT*) echo "REJECT ${line#REJECT: }" ;;
    *) echo "REJECT no-output" ;;
  esac
}

M="$OUT/matrix.tsv"; A="$OUT/attacks.tsv"
printf "stage\tclient\toffer\tfloor\tminpol\tresult\tkem\tsig\tlevel\tok_runs\tmedian_ms\treason\n" > "$M"
printf "stage\tclient\tattack\thonest\tattacked\tverdict\n" > "$A"
i=0
for st in $STAGES; do
  S=${st%%:*}; PORT=$((BASEPORT+i)); i=$((i+1))
  for f in $FLEET; do
    IFS=: read -r F OFFER FL MP <<< "$f"
    CSV="$OUT/hs_${S}_${F}.csv"; rm -f "$CSV"
    "$BUILD/client" --host "$HOST" --port $PORT --trust "$OUT/trust" --offer $OFFER --min-level $FL \
        --min-policy-version $MP --repeat "$REPEAT" --csv "$CSV" --quiet > "$OUT/client_${S}_${F}.log" 2>&1
    read -r RES K SG L <<< "$(outcome "$OUT/client_${S}_${F}.log")"
    if [ "$RES" = ACCEPT ]; then
      STAT=$(python3 -c "import csv,statistics as s,sys;r=[float(x['hs_ms']) for x in csv.DictReader(open(sys.argv[1])) if x['ok']=='1'];print(len(r),'%.3f'%s.median(r) if r else '-')" "$CSV")
      printf "%s\t%s\t%s\t%s\t%s\tACCEPT\t%s\t%s\t%s\t%s\t%s\t-\n" $S $F $OFFER $FL $MP $K $SG $L $STAT >> "$M"
      HONEST="$K+$SG"
    else
      REASON=$(grep -m1 "^REJECT" "$OUT/client_${S}_${F}.log" | sed 's/^REJECT: //')
      printf "%s\t%s\t%s\t%s\t%s\tREJECT\t-\t-\t-\t0\t-\t%s\n" $S $F $OFFER $FL $MP "$REASON" >> "$M"
      HONEST="none"
    fi
    for mode in strip floor stage; do
      LP=$((BASEPORT+50))
      $MITM relay --proto v1 --listen $LP --server "$HOST:$PORT" --mode $mode > "$OUT/mitm_${S}_${F}_${mode}.jsonl" 2>&1 &
      MP_PID=$!; sleep 0.3
      "$BUILD/client" --host 127.0.0.1 --port $LP --trust "$OUT/trust" --offer $OFFER --min-level $FL \
          --min-policy-version $MP --timeout 5 > "$OUT/atk_${S}_${F}_${mode}.log" 2>&1
      kill $MP_PID 2>/dev/null; wait $MP_PID 2>/dev/null
      read -r R2 K2 SG2 L2 <<< "$(outcome "$OUT/atk_${S}_${F}_${mode}.log")"
      if [ "$R2" = ACCEPT ]; then
        ATT="$K2+$SG2"
        if [ "$ATT" = "$HONEST" ]; then V=SAFE-same; else V=DOWNGRADE; fi
      else
        ATT="rejected"; V=SAFE-detected
      fi
      printf "%s\t%s\t%s\t%s\t%s\t%s\n" $S $F $mode "$HONEST" "$ATT" $V >> "$A"
    done
  done
done
echo "== negotiated pair per stage and client =="; column -t -s $'\t' "$M" 2>/dev/null || cat "$M"
echo "== attacks =="; awk -F'\t' 'NR>1{c[$6]++} END{for(k in c) print k, c[k]}' "$A"
grep -P "\tDOWNGRADE$" "$A" && echo "!! downgrade found" || echo "no downgrade in any stage/client/attack"

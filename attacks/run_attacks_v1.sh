#!/usr/bin/env bash
# Adaptive PQC Migration Framework — v1 attack campaign (Thejas Rao, NITK)
#
#   ./run_attacks_v1.sh <build-dir> <out-dir> [base-port]
#
# Same attacks as v0 (run_attacks.sh) against the v1 wire format, plus
# A6 policy rollback, A10 record tampering and A8d against the forking server;
# entry 022 adds A11/A12 against the composite Ed25519+ML-DSA-65 signature;
# entry 028 adds B0e/A4c/A4d for the optional early client confirmation.
# Server folder: policy files + id/ (identity store). Client folder: trust/ only.
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); PORT=${3:-9800}
HERE=$(cd "$(dirname "$0")" && pwd)
CODE=$(realpath "$HERE/../code")
MITM="python3 $HERE/mitm.py"
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}
CLIENT_ARGS="--offer hybrid --min-level 3 --send-bytes 65536 --timeout 5"
mkdir -p "$OUT"
SUM="$OUT/summary.tsv"
printf "case\tattack\tpolicy\tclient_exit\tclient_result\tserver_exit\tserver_result\tidentity\n" > "$SUM"

np() { PORT=$((PORT + 1)); }
idhash() { cat "$1"/id/*.pub 2>/dev/null | sha256sum | cut -c1-16; }

fresh_dirs() {                 # $1 case dir
  rm -rf "$1"; mkdir -p "$1/srv" "$1/cli"
  cp "$CODE/policy.json" "$CODE/policy_migration.json" "$CODE/policies/hybsig_l3.json" "$1/srv/"
  cp -a "$OUT/_id/id" "$1/srv/id"
  cp -a "$OUT/_id/trust" "$1/cli/trust"
}

short() { grep -v '^\s*$' "$1" | grep -v oqs-stub | tail -1 | tr '\t' ' ' | cut -c1-70; }
classify_client() {
  local f=$1
  if grep -q "AddressSanitizer\|runtime error\|buffer overflow detected" "$f"; then echo "MEMORY-SAFETY-VIOLATION"
  elif grep -q "^HANDSHAKE OK" "$f" && grep -q "^TRANSFER OK" "$f"; then echo "ACCEPTED+transfer-ok"
  elif grep -q "^HANDSHAKE OK" "$f"; then echo "handshake-ok:$(grep '^REJECT' "$f" | head -1 | cut -c9-60)"
  elif grep -q "^REJECT" "$f"; then echo "rejected:$(grep '^REJECT' "$f" | head -1 | cut -c9-70)"
  else echo "other:$(short "$f")"; fi
}
classify_server() {
  local f=$1
  if grep -q "AddressSanitizer\|runtime error\|buffer overflow detected\|stack smashing" "$f"; then echo "MEMORY-SAFETY-VIOLATION"
  elif grep -q "^SESSION OK" "$f" && grep -q "^TRANSFER OK" "$f"; then echo "completed"
  elif grep -q "^SESSION OK" "$f"; then echo "session-ok:$(grep '^REJECT' "$f" | head -1 | cut -c9-60)"
  elif grep -q "^REJECT" "$f"; then echo "rejected:$(grep '^REJECT' "$f" | head -1 | cut -c9-70)"
  else echo "other:$(short "$f")"; fi
}
record() {   # case attack policy dir cexit sexit
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$5" "$(classify_client "$4/client.log")" \
    "$6" "$(classify_server "$4/server.log")" "$(idhash "$4/srv")" >> "$SUM"
}
start_server() {  # dir port policy [extra]
  ( cd "$1/srv" && exec timeout 20 "$BUILD/server" --once --port "$2" --policy "$3" --id id --caps hybrid --timeout 5 ${4:-} ) \
    > "$1/server.log" 2>&1 &
  SPID=$!; sleep 0.4
}
run_client() {    # dir port [extra]
  ( cd "$1/cli" && exec timeout 15 "$BUILD/client" --host 127.0.0.1 --port "$2" --trust trust $CLIENT_ARGS ${3:-} ) \
    > "$1/client.log" 2>&1
  CEXIT=$?
}
wait_server() { wait "$SPID" 2>/dev/null; SEXIT=$?; }

relay_case() {    # case label policy mode [record-file]
  local d="$OUT/$1" sp rp; fresh_dirs "$d"; np; sp=$PORT; np; rp=$PORT
  start_server "$d" "$sp" "$3"
  ( exec timeout 20 $MITM relay --proto v1 --listen "$rp" --server "127.0.0.1:$sp" --mode "$4" ${5:+--record $5} ) \
    > "$d/mitm.jsonl" 2>&1 &
  local MPID=$!; sleep 0.4
  run_client "$d" "$rp"; wait_server; wait "$MPID" 2>/dev/null
  record "$1" "$2" "$3" "$d" "$CEXIT" "$SEXIT"
}

echo "[*] provisioning identities (pqc_keygen) and the client trust store"
rm -rf "$OUT/_id"; mkdir -p "$OUT/_id"
"$BUILD/pqc_keygen" --id "$OUT/_id/id" --trust "$OUT/_id/trust" > "$OUT/_id/keygen.log" 2>&1
echo "    identity set: $(cat "$OUT"/_id/id/*.pub | sha256sum | cut -c1-16)"

P1=policy.json; P2=policy_migration.json
echo "[*] B0 baseline";        relay_case B0-baseline   "none (honest)"                          $P1 pass "$OUT/flight.json"
echo "[*] B0m baseline mig.";  relay_case B0m-baseline  "none (honest), migration policy"        $P2 pass
echo "[*] A1 strip";           relay_case A1-strip      "strip hybrid+strongest from offer"      $P2 strip
echo "[*] A2 floor";           relay_case A2-floor      "lower client min level 3->0"            $P2 floor
echo "[*] A3a stage";          relay_case A3a-stage     "spoof classical-only stage"             $P1 stage
echo "[*] A3b stage";          relay_case A3b-stage     "spoof classical-only stage (fallback on)" $P2 stage
echo "[*] A7a tamper ct";      relay_case A7a-tamper-ct "flip 1 byte of client KEX"              $P1 tamper-ct
echo "[*] A7b tamper sig";     relay_case A7b-tamper-sig "flip 1 byte of server signature"       $P1 tamper-sig
echo "[*] A8a malformed ch";   relay_case A8a-malformed-ch "CLIENT_HELLO nkem=255, truncated"    $P1 malformed
echo "[*] A8b malformed sh";   relay_case A8b-malformed-sh "SERVER_HELLO junk"                   $P1 malformed-sh
echo "[*] A8c fragmentation";  relay_case A8c-frag      "frames in 64-byte TCP pieces"           $P1 frag
echo "[*] A9 force ML-DSA-87"; relay_case A9-force87    "offer only ML-DSA-87"                   $P1 force87
echo "[*] A10 tamper record";  relay_case A10-tamper-app "flip 1 byte of first APP_DATA record"  $P1 tamper-app

echo "[*] A9b honest client after A9 (identity must be unchanged)"
d="$OUT/A9-force87"; mv "$d/client.log" "$d/client-attack.log"; mv "$d/server.log" "$d/server-attack.log"
np; start_server "$d" "$PORT" $P1; run_client "$d" "$PORT"; wait_server
record A9b-after-attack "honest client, direct, after A9" $P1 "$d" "$CEXIT" "$SEXIT"

echo "[*] A4a replay recorded server flight to a new client"
d="$OUT/A4a-replay-server"; fresh_dirs "$d"; np
( exec timeout 15 $MITM replay-server --proto v1 --listen "$PORT" --flight "$OUT/flight.json" ) > "$d/mitm.jsonl" 2>&1 &
MPID=$!; sleep 0.4; run_client "$d" "$PORT"; wait "$MPID" 2>/dev/null
echo "(no real server)" > "$d/server.log"
record A4a-replay-server "replay recorded server flight" $P1 "$d" "$CEXIT" "-"

echo "[*] A4b replay recorded client flight to the real server"
d="$OUT/A4b-replay-client"; fresh_dirs "$d"; np; start_server "$d" "$PORT" $P1
timeout 15 $MITM replay-client --proto v1 --server "127.0.0.1:$PORT" --flight "$OUT/flight.json" > "$d/mitm.jsonl" 2>&1
wait_server; echo "(no real client; see mitm.jsonl)" > "$d/client.log"
record A4b-replay-client "replay recorded client flight" $P1 "$d" "-" "$SEXIT"

echo "[*] A5 impersonation: server with a different identity set"
d="$OUT/A5-impersonate"; fresh_dirs "$d"; rm -rf "$d/srv/id"
"$BUILD/pqc_keygen" --id "$d/srv/id" > /dev/null 2>&1
np; start_server "$d" "$PORT" $P1; run_client "$d" "$PORT"; wait_server
record A5-impersonate "rogue server, own ML-DSA keys" $P1 "$d" "$CEXIT" "$SEXIT"

echo "[*] A6a policy rollback: server on policy v1.0, client requires >= v2.0"
d="$OUT/A6a-policy-rollback"; fresh_dirs "$d"; np; start_server "$d" "$PORT" $P1
run_client "$d" "$PORT" "--min-policy-version 2.0"; wait_server
record A6a-policy-rollback "old policy v1.0 vs client min v2.0" $P1 "$d" "$CEXIT" "$SEXIT"
echo "[*] A6b current policy v2.0, client requires >= v2.0"
d="$OUT/A6b-policy-current"; fresh_dirs "$d"; np; start_server "$d" "$PORT" $P2
run_client "$d" "$PORT" "--min-policy-version 2.0"; wait_server
record A6b-policy-current "policy v2.0 vs client min v2.0" $P2 "$d" "$CEXIT" "$SEXIT"

echo "[*] A8d idle connection against the forking server, honest client in parallel"
d="$OUT/A8d-slowloris"; fresh_dirs "$d"; np
( cd "$d/srv" && exec timeout 15 "$BUILD/server" --port "$PORT" --policy $P1 --id id --caps hybrid --timeout 5 ) > "$d/server.log" 2>&1 &
SPID=$!; sleep 0.4
( exec $MITM slowloris --server "127.0.0.1:$PORT" --hold 6 ) > "$d/mitm.jsonl" 2>&1 &
MPID=$!; sleep 0.3
run_client "$d" "$PORT"; wait "$MPID"; kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
record A8d-slowloris "one idle TCP connection (forking server)" $P1 "$d" "$CEXIT" "killed-after-test"

echo "[*] A8e pool exhaustion: idle peers fill a --workers 2 pool; honest client in parallel; without vs with --hello-timeout (entry 038)"
pool_case() {     # case label server-extra  (idle count = 3 > pool of 2)
  local d="$OUT/$1"; fresh_dirs "$d"; np
  ( cd "$d/srv" && exec timeout 20 "$BUILD/server" --port "$PORT" --policy $P1 --id id --caps hybrid --workers 2 --timeout 5 ${3:-} ) > "$d/server.log" 2>&1 &
  SPID=$!; sleep 0.5
  ( exec $MITM slowloris --server "127.0.0.1:$PORT" --count 3 --hold 6 ) > "$d/mitm.jsonl" 2>&1 &
  MPID=$!; sleep 0.3
  ( cd "$d/cli" && exec timeout 8 "$BUILD/client" --host 127.0.0.1 --port "$PORT" --trust trust $CLIENT_ARGS ) > "$d/client.log" 2>&1
  CEXIT=$?
  wait "$MPID" 2>/dev/null; kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
  record "$1" "$2" $P1 "$d" "$CEXIT" "killed-after-test"
}
pool_case A8e-pool-nohts   "3 idle peers, pool 2, NO hello-timeout"       ""
pool_case A8e-pool-hts     "3 idle peers, pool 2, --hello-timeout 500"    "--hello-timeout 500"

echo "[*] A11/A12 composite hybrid signature (entry 022): server --caps all, client --offer hybsig"
hs_case() {       # case label mode
  local d="$OUT/$1" sp rp; fresh_dirs "$d"; np; sp=$PORT; np; rp=$PORT
  start_server "$d" "$sp" hybsig_l3.json "--caps all"
  ( exec timeout 20 $MITM relay --proto v1 --listen "$rp" --server "127.0.0.1:$sp" --mode "$3" ) > "$d/mitm.jsonl" 2>&1 &
  local MPID=$!; sleep 0.4
  run_client "$d" "$rp" "--offer hybsig"; wait_server; wait "$MPID" 2>/dev/null
  record "$1" "$2" hybsig_l3.json "$d" "$CEXIT" "$SEXIT"
}
hs_case B0h-baseline     "none (honest), composite signature"        pass
hs_case A11-strip-hsig   "remove composite signature from offer"     strip-hsig
hs_case A12a-tamper-ed   "flip byte in Ed25519 half of composite"    tamper-sig
hs_case A12b-tamper-pq   "flip byte in ML-DSA half of composite"     tamper-sig-pq

echo "[*] A4c/A4d early client confirmation (entry 028): server and client --early-confirm"
d="$OUT/B0e-early-confirm"; fresh_dirs "$d"; np; sp=$PORT; np; rp=$PORT
start_server "$d" "$sp" $P1 "--early-confirm"
( exec timeout 20 $MITM relay --proto v1 --listen "$rp" --server "127.0.0.1:$sp" --mode pass --record "$OUT/flight-ec.json" ) > "$d/mitm.jsonl" 2>&1 &
MPID=$!; sleep 0.4; run_client "$d" "$rp" "--early-confirm"; wait_server; wait "$MPID" 2>/dev/null
record B0e-early-confirm "none (honest), early client confirmation" $P1 "$d" "$CEXIT" "$SEXIT"
d="$OUT/A4c-replay-client-ec"; fresh_dirs "$d"; np; start_server "$d" "$PORT" $P1 "--early-confirm"
timeout 15 $MITM replay-client --proto v1 --server "127.0.0.1:$PORT" --flight "$OUT/flight-ec.json" > "$d/mitm.jsonl" 2>&1
wait_server; echo "(no real client; see mitm.jsonl)" > "$d/client.log"
record A4c-replay-client-ec "replay client flight, server --early-confirm" $P1 "$d" "-" "$SEXIT"
grep -q '"server_signed": false' "$d/mitm.jsonl" && echo "    A4c: server did NOT sign (residual closed)" || echo "    A4c: server signed"
d="$OUT/A4d-ec-mismatch"; fresh_dirs "$d"; np; start_server "$d" "$PORT" $P1
run_client "$d" "$PORT" "--early-confirm"; wait_server
record A4d-ec-mismatch "client --early-confirm, server without" $P1 "$d" "$CEXIT" "$SEXIT"

echo; python3 -c "import csv,sys;r=list(csv.reader(open(sys.argv[1]),delimiter='\t'));w=[max(len(x[i]) for x in r) for i in range(len(r[0]))];[print('  '.join(c.ljust(w[i]) for i,c in enumerate(x))) for x in r]" "$SUM"

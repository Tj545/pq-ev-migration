#!/usr/bin/env bash
# Round 3 (entry 028), Computer 1 (x86, nitk). One command:
#   SKIP_APT=1 GOVERNOR=performance ./experiments/run_round3.sh
# Steps (resumable: each step folder gets .done; delete it to redo):
#   build      rebuild release + ASan with the entry-028 code (tie-break, early confirmation)
#   tests      ctest
#   attacks    v1 campaign, now 27 cases (+B0e, A4c, A4d), ASan
#   proverif   v1 model with Q5 policy rollback, 6 variants
#   migration  staged migration again (tie-break now prefers the policy's choice)
#   links      bandwidth-limited links: plc, plcmin (n=200), ltem (n=100), nbiot (n=20)
#   cpulimit   constrained charger / vehicle CPU: 100/50/25/10 % of one core, n=100
#   energy     Intel RAPL energy per handshake, 3 x 8 x 500 handshakes per config
# Output: results/round3/<step>/ and results-round3.tgz (no private keys).
set -u
TRANS=$(cd "$(dirname "$0")/.." && pwd); E="$TRANS/experiments"; R="$TRANS/results/round3"
mkdir -p "$R"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$R/round3.log"; }
done_() { [ -e "$R/$1/.done" ]; }
mark() { mkdir -p "$R/$1"; touch "$R/$1/.done"; }
{ sudo -n true 2>/dev/null || sudo -v; } && { while true; do sudo -n true; sleep 60; done 2>/dev/null & KEEP=$!; }
GOVF=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor; OLD=$(cat $GOVF 2>/dev/null || echo n/a)
[ -n "${GOVERNOR:-}" ] && [ "$OLD" != n/a ] && echo "$GOVERNOR" | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
trap '[ -n "${GOVERNOR:-}" ] && [ "$OLD" != n/a ] && echo "$OLD" | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null; kill ${KEEP:-0} 2>/dev/null; sudo -n tc qdisc del dev lo root 2>/dev/null; true' EXIT
{ date -Iseconds; uname -a; lscpu | grep -E "Model name|^CPU\(s\)"; echo "governor: $(cat $GOVF 2>/dev/null)"
  git -C "$TRANS" log --oneline -1; } > "$R/environment.txt"
REL="$TRANS/build-v1-rel"; ASAN="$TRANS/build-v1-asan"

if ! done_ build; then
  mkdir -p "$R/build"; log "build"
  "$E/setup_node.sh" > "$R/build/setup_node.txt" 2>&1 || { log "setup_node failed"; tail -5 "$R/build/setup_node.txt"; exit 1; }
  OQS=$(grep -o "liboqs at [^ ]*" "$R/build/setup_node.txt" | head -1 | cut -d' ' -f3)
  cmake -S "$TRANS/code" -B "$ASAN" -DSANITIZE=ON -DOQS_ROOT="$OQS" > /dev/null && cmake --build "$ASAN" -j"$(nproc)" > "$R/build/asan.txt" 2>&1 \
    || { log "ASan build failed"; tail -5 "$R/build/asan.txt"; exit 1; }
  mark build
fi
if ! done_ tests; then
  mkdir -p "$R/tests"; log "tests"
  (cd "$REL" && ctest --output-on-failure) > "$R/tests/ctest-rel.txt" 2>&1
  (cd "$ASAN" && ctest --output-on-failure) > "$R/tests/ctest-asan.txt" 2>&1
  tail -n 2 "$R/tests/"*.txt | tee -a "$R/round3.log"; mark tests
fi
if ! done_ attacks; then
  log "attacks (27 cases, ASan)"
  "$TRANS/attacks/run_attacks_v1.sh" "$ASAN" "$R/attacks" 9800 > "$R/attacks.txt" 2>&1
  grep -E "A4c:|^B0e|^A4c|^A4d" "$R/attacks.txt" | cut -c1-160 | tee -a "$R/round3.log"; mark attacks
fi
if ! done_ proverif; then
  log "proverif (6 variants incl. Q5)"
  command -v proverif >/dev/null || eval "$(opam env 2>/dev/null)"
  "$TRANS/formal/run_proverif.sh" "$R/proverif" > "$R/proverif.txt" 2>&1
  tail -n 8 "$R/proverif.txt" | tee -a "$R/round3.log"; mark proverif
fi
if ! done_ migration; then
  log "migration"
  BASEPORT=9600 "$E/run_migration.sh" "$REL" "$R/migration" 50 > "$R/migration.txt" 2>&1
  tail -n 3 "$R/migration.txt" | tee -a "$R/round3.log"; mark migration
fi
if ! done_ links; then
  log "links: plc + plcmin (n=200)"
  XFER_RUNS=0 PROFILES="plc plcmin" BASEPORT=9500 "$E/run_net.sh" "$REL" "$R/links-plc" 200 > "$R/links-plc.txt" 2>&1
  log "links: ltem (n=100)"
  XFER_RUNS=0 PROFILES="ltem" BASEPORT=9510 "$E/run_net.sh" "$REL" "$R/links-ltem" 100 > "$R/links-ltem.txt" 2>&1
  log "links: nbiot (n=20)"
  XFER_RUNS=0 PROFILES="nbiot" BASEPORT=9520 "$E/run_net.sh" "$REL" "$R/links-nbiot" 20 > "$R/links-nbiot.txt" 2>&1
  mark links
fi
if ! done_ cpulimit; then
  log "cpulimit"
  "$E/run_cpulimit.sh" "$REL" "$R/cpulimit" 100 "100 50 25 10" > "$R/cpulimit.txt" 2>&1; tail -3 "$R/cpulimit.txt" >> "$R/round3.log"; mark cpulimit
fi
if ! done_ energy; then
  log "energy (RAPL)"
  "$E/run_energy.sh" "$REL" "$R/energy" 500 8 > "$R/energy.txt" 2>&1; tail -8 "$R/energy.txt" | tee -a "$R/round3.log"; mark energy
fi
find "$R" -name "*.log" -size +200k -exec gzip -9f {} \;
tar czf "$TRANS/results-round3.tgz" -C "$TRANS/results" --exclude='*.key' --exclude='id' --exclude='.done' round3
log "done -> $TRANS/results-round3.tgz ($(du -h "$TRANS/results-round3.tgz" | cut -f1))"

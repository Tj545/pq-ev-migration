#!/usr/bin/env bash
# Full measurement suite for ONE machine (Thejas Rao, NITK). Entry 022.
# Used unchanged on nitk (x86) and on AWS Graviton (ARM64).
#
#   ./experiments/run_suite.sh <tag>           e.g.  nitk-x86   graviton-c7g
#
# Steps (each writes results/<tag>/<step>/ and is skipped if already done;
# delete a step folder to redo it):
#   build      release + ASan builds against liboqs 0.15.0 (setup_node.sh)
#   tests      ctest (release, ASan)
#   e1         primitive costs incl. the composite signature, pinned CPU, 1000 iterations
#   attacks    v1 campaign (24 cases incl. A11/A12), ASan build
#   net-fork   loopback, netem none/rtt20/rtt100/loss1, 6 configs, n=200, fork per connection
#   net-pool   loopback, no netem, n=200, pre-forked pool (--workers 4)
#   loss1000   loopback, 10 ms + 1% loss, n=1000 per config
#   cap-fork / cap-pool   capacity, 1/4/16/64 parallel clients, 200 handshakes each
#   migration  4 policy stages x 6 client types x 3 downgrade attacks, n=50
# Needs sudo for apt and tc netem. GOVERNOR=performance pins the CPU governor
# for the run (restored afterwards) where cpufreq exists.
set -u
TAG=${1:?usage: run_suite.sh <tag>}
TRANS=$(cd "$(dirname "$0")/.." && pwd); E="$TRANS/experiments"
R="$TRANS/results/$TAG"; mkdir -p "$R"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$R/suite.log"; }
done_() { [ -e "$R/$1/.done" ]; }
mark() { touch "$R/$1/.done"; }

N=${REPEAT:-200}; NL=${REPEAT_LOSS:-1000}; NM=${REPEAT_MIG:-50}
# keep sudo alive for netem during the long run
{ sudo -n true 2>/dev/null || sudo -v; } && { while true; do sudo -n true; sleep 60; done 2>/dev/null & KEEP=$!; }
GOV_FILE=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
OLD_GOV=$(cat $GOV_FILE 2>/dev/null || echo n/a)
if [ "${GOVERNOR:-}" != "" ] && [ "$OLD_GOV" != n/a ]; then
  echo "$GOVERNOR" | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null && log "governor $OLD_GOV -> $GOVERNOR"
fi
cleanup_suite() {
  [ "${GOVERNOR:-}" != "" ] && [ "$OLD_GOV" != n/a ] && echo "$OLD_GOV" | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null
  kill "${KEEP:-0}" 2>/dev/null; true
}
trap cleanup_suite EXIT
{
  echo "tag: $TAG"; date -Iseconds; uname -a; head -2 /etc/os-release
  lscpu | grep -E "Model name|Architecture|^CPU\(s\)|Vendor|Flags" | cut -c1-200
  echo "governor: $(cat $GOV_FILE 2>/dev/null || echo n/a)"
  curl -s -m 2 http://169.254.169.254/latest/meta-data/instance-type 2>/dev/null && echo " (EC2 instance type)"
  openssl version; git -C "$TRANS" log --oneline -1
} > "$R/environment.txt"

# ---------- build ----------
if [ -n "${REL_DIR:-}" ]; then mkdir -p "$R/build"; mark build; fi   # testing: use existing builds
if ! done_ build; then
  mkdir -p "$R/build"; log "build"
  "$E/setup_node.sh" > "$R/build/setup_node.txt" 2>&1 || { log "setup_node failed"; tail "$R/build/setup_node.txt"; exit 1; }
  OQS_ROOT=$(grep -o "liboqs at [^ ]*" "$R/build/setup_node.txt" | head -1 | cut -d' ' -f3)
  cmake -S "$TRANS/code" -B "$TRANS/build-v1-asan" -DSANITIZE=ON -DOQS_ROOT="$OQS_ROOT" > /dev/null
  cmake --build "$TRANS/build-v1-asan" -j"$(nproc)" > "$R/build/asan-build.txt" 2>&1
  grep -h "liboqs at" "$R/build/setup_node.txt" | tee -a "$R/environment.txt"
  mark build
fi
REL=${REL_DIR:-$TRANS/build-v1-rel}; ASAN=${ASAN_DIR:-$TRANS/build-v1-asan}

if ! done_ tests; then
  mkdir -p "$R/tests"; log "tests"
  (cd "$REL" && ctest --output-on-failure) > "$R/tests/ctest-rel.txt" 2>&1
  (cd "$ASAN" && ctest --output-on-failure) > "$R/tests/ctest-asan.txt" 2>&1
  tail -n 3 "$R/tests/"*.txt | tee -a "$R/suite.log"; mark tests
fi

if ! done_ e1; then
  mkdir -p "$R/e1"; log "e1 primitives (pinned to CPU 1)"
  taskset -c 1 "$REL/bench_primitives" 1000 > "$R/e1/e1_e4.csv" 2> "$R/e1/stderr.txt"; mark e1
fi

if ! done_ attacks; then
  log "attacks (ASan)"
  "$TRANS/attacks/run_attacks_v1.sh" "$ASAN" "$R/attacks" 9800 > "$R/attacks.txt" 2>&1
  tail -n 26 "$R/attacks.txt" | cut -c1-150 >> "$R/suite.log"; mark attacks
fi

if ! done_ net-fork; then
  log "net-fork (netem; sudo)"
  "$E/run_net.sh" "$REL" "$R/net-fork" $N 1048576 > "$R/net-fork.txt" 2>&1; mark net-fork
fi

if ! done_ net-pool; then
  log "net-pool"
  SERVER_EXTRA="--workers 4" PROFILES=none BASEPORT=9520 "$E/run_net.sh" "$REL" "$R/net-pool" $N 1048576 > "$R/net-pool.txt" 2>&1
  mark net-pool
fi

if ! done_ loss1000; then
  log "loss1000 (netem; sudo)"
  PROFILES=loss1 BASEPORT=9540 "$E/run_net.sh" "$REL" "$R/loss1000" $NL 65536 > "$R/loss1000.txt" 2>&1; mark loss1000
fi

if ! done_ cap-fork; then
  log "capacity, fork per connection"
  BASEPORT=9560 "$E/run_capacity.sh" "$REL" "$R/cap-fork" $N "1 4 16 64" > "$R/cap-fork.txt" 2>&1; mark cap-fork
fi
if ! done_ cap-pool; then
  NW=$(nproc); log "capacity, pre-forked pool of $NW"
  SERVER_EXTRA="--workers $NW" BASEPORT=9580 "$E/run_capacity.sh" "$REL" "$R/cap-pool" $N "1 4 16 64" > "$R/cap-pool.txt" 2>&1
  mark cap-pool
fi

if ! done_ migration; then
  log "migration experiment"
  BASEPORT=9600 "$E/run_migration.sh" "$REL" "$R/migration" $NM > "$R/migration.txt" 2>&1
  tail -n 4 "$R/migration.txt" | tee -a "$R/suite.log"; mark migration
fi

# small archive of everything except private keys and builds
tar czf "$TRANS/results-$TAG.tgz" -C "$TRANS/results" --exclude='*.key' --exclude='id' "$TAG"
log "done -> $TRANS/results-$TAG.tgz ($(du -h "$TRANS/results-$TAG.tgz" | cut -f1))"

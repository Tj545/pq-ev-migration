#!/usr/bin/env bash
# One-shot setup + measurement on an ARM64 Linux host (AWS Graviton, Ubuntu 24.04).
# Thejas Rao, NITK.   Run inside the trans/ folder:  ./experiments/setup_graviton.sh
# Builds liboqs 0.15.0 (same version as nitk), the project (release + ASan),
# then runs tests, E1/E4, and the v1 attack campaign. Results -> results/graviton/
set -eu
TRANS=$(cd "$(dirname "$0")/.." && pwd)
OUT="$TRANS/results/graviton"; mkdir -p "$OUT"
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential cmake ninja-build libssl-dev git python3 iproute2 > /dev/null
if [ ! -f /usr/local/lib/liboqs.a ] && [ ! -f /usr/local/lib/liboqs.so ]; then
  git clone -q --depth 1 --branch 0.15.0 https://github.com/open-quantum-safe/liboqs "$HOME/liboqs"
  cmake -S "$HOME/liboqs" -B "$HOME/liboqs/build" -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release > /dev/null
  cmake --build "$HOME/liboqs/build" > /dev/null && sudo cmake --install "$HOME/liboqs/build" > /dev/null && sudo ldconfig
fi
{
  date -Iseconds; uname -a; lscpu | grep -E "Model name|Architecture|^CPU\(s\)|Vendor"
  cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || true
  curl -s -m 2 http://169.254.169.254/latest/meta-data/instance-type 2>/dev/null && echo
  openssl version; pkg-config --modversion liboqs 2>/dev/null || true
  git -C "$TRANS" log --oneline -1
} > "$OUT/environment.txt"
cmake -S "$TRANS/code" -B "$TRANS/build-grav" -DCMAKE_BUILD_TYPE=Release > /dev/null && cmake --build "$TRANS/build-grav" -j > /dev/null
cmake -S "$TRANS/code" -B "$TRANS/build-grav-asan" -DSANITIZE=ON > /dev/null && cmake --build "$TRANS/build-grav-asan" -j > /dev/null
(cd "$TRANS/build-grav-asan" && ctest --output-on-failure) > "$OUT/ctest.txt" 2>&1 && tail -3 "$OUT/ctest.txt"
taskset -c 1 "$TRANS/build-grav/bench_primitives" 1000 > "$OUT/e1_e4_graviton.csv"
"$TRANS/attacks/run_attacks_v1.sh" "$TRANS/build-grav-asan" "$OUT/attacks-asan" 9800 > "$OUT/attacks-asan.txt" 2>&1
PROFILES=none "$TRANS/experiments/run_net.sh" "$TRANS/build-grav" "$OUT/net-local" 200 1048576 > "$OUT/net-local.txt" 2>&1
echo "done: $(ls "$OUT")"

#!/usr/bin/env bash
# Prepare any Linux node (system 2, Graviton, ...) to run this project.
# Thejas Rao, NITK.   Run inside the trans/ folder:  ./experiments/setup_node.sh
# - installs build dependencies (apt, needs sudo) unless SKIP_APT=1
# - uses an installed liboqs if found; otherwise builds liboqs 0.15.0 into ~/.local (no sudo)
# - builds the project (release) into build-v1-rel and runs the unit tests
set -eu
TRANS=$(cd "$(dirname "$0")/.." && pwd)
if [ "${SKIP_APT:-0}" != 1 ]; then
  # wait (up to 15 min) for unattended-upgrades instead of failing on the dpkg lock
  # a broken extra source (e.g. arm64 added for cross-builds on an x86 box) must not stop us
  sudo apt-get -o DPkg::Lock::Timeout=900 update -qq || echo "[!] apt-get update reported errors; continuing"
  sudo apt-get -o DPkg::Lock::Timeout=900 install -y -qq build-essential cmake ninja-build libssl-dev git python3 iproute2 > /dev/null
fi
OQS_ROOT=""
for d in /usr/local /usr "$HOME/.local"; do
  if [ -f "$d/include/oqs/oqs.h" ]; then OQS_ROOT=$d; break; fi
done
if [ -z "$OQS_ROOT" ]; then
  echo "[*] building liboqs 0.15.0 into ~/.local"
  [ -d "$HOME/liboqs-0.15.0" ] || git clone -q --depth 1 --branch 0.15.0 https://github.com/open-quantum-safe/liboqs "$HOME/liboqs-0.15.0"
  GEN=""; command -v ninja >/dev/null && GEN="-GNinja"
  cmake -S "$HOME/liboqs-0.15.0" -B "$HOME/liboqs-0.15.0/build" $GEN -DBUILD_SHARED_LIBS=OFF \
        -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$HOME/.local" > /dev/null
  cmake --build "$HOME/liboqs-0.15.0/build" > /dev/null
  cmake --install "$HOME/liboqs-0.15.0/build" > /dev/null
  OQS_ROOT="$HOME/.local"
fi
echo "[*] liboqs at $OQS_ROOT ($(grep -h 'define OQS_VERSION_TEXT' "$OQS_ROOT"/include/oqs/oqsconfig.h 2>/dev/null | cut -d'"' -f2))"
cmake -S "$TRANS/code" -B "$TRANS/build-v1-rel" -DCMAKE_BUILD_TYPE=Release -DOQS_ROOT="$OQS_ROOT" > /dev/null
cmake --build "$TRANS/build-v1-rel" -j"$(nproc)" > /dev/null
(cd "$TRANS/build-v1-rel" && ctest) | tail -2
{
  echo "host: $(hostname)  user: $(whoami)"; date -Iseconds; uname -a
  head -2 /etc/os-release; lscpu | grep -E "Model name|Architecture|^CPU\(s\)"
  echo "addresses: $(hostname -I 2>/dev/null)"; openssl version
  echo "liboqs: $OQS_ROOT"; git -C "$TRANS" log --oneline -1
} | tee "$TRANS/results/node-$(hostname)-$(whoami).txt"

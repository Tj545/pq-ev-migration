#!/usr/bin/env bash
# Two-machine mode, SERVER side (Thejas Rao, NITK):
#   ./experiments/start_servers.sh <build-dir> <work-dir>
# Provisions identities in <work-dir>/id (+ <work-dir>/trust to copy to the client host)
# and starts one forking server per configuration on ports BASEPORT..BASEPORT+5.
# Stop with: pkill -f "server --port"
set -u
BUILD=$(realpath "$1"); W=$(realpath -m "$2")
HERE=$(cd "$(dirname "$0")" && pwd)
CODE=$(realpath "$HERE/../code")
BASEPORT=${BASEPORT:-9500}
mkdir -p "$W"
[ -d "$W/id" ] || "$BUILD/pqc_keygen" --id "$W/id" --trust "$W/trust"
i=0
for pol in pqc_l1.json pqc_l3.json pqc_l5.json hybrid_l3.json classical.json hybsig_l3.json; do
  port=$((BASEPORT + i)); i=$((i + 1))
  nohup "$BUILD/server" --port "$port" --policy "$CODE/policies/$pol" --id "$W/id" --caps all ${SERVER_EXTRA:-} --quiet --timeout 30 \
    > "$W/server_${pol%.json}.log" 2>&1 &
  echo "server $pol on port $port (pid $!)"
done
echo "copy $W/trust to the client host, then run there:"
echo "  SERVER_HOST=<this-host-ip> ./experiments/run_net.sh <build-dir> <out-dir>   (with <out-dir>/trust present)"

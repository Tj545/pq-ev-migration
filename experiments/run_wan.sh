#!/usr/bin/env bash
# Internet path, this machine (client) -> a remote server host (entry 030).
#   GIP=<server ip> KEY=<ssh key> ./experiments/run_wan.sh <build-dir> <out-dir> <pool|fork> [repeats=200]
# TRANSPORT=direct (default): one server at a time on TCP 443 on the remote
#   host (needs sudo there and an inbound 443 rule); real TCP end to end.
# TRANSPORT=tunnel: SSH tunnel in interactive mode (ssh -tt => TCP_NODELAY),
#   local ports 9900..9905 -> remote 9500..9505; the TCP connect is local.
# Remote side expects the repo in ~/trans with build-v1-rel and ids in ~/wan-srv.
set -u
BUILD=$(realpath "$1"); OUT=$(realpath -m "$2"); MODE=$3; N=${4:-200}
GIP=${GIP:?set GIP}; KEY=${KEY:?set KEY}; TRANSPORT=${TRANSPORT:-direct}
HERE=$(cd "$(dirname "$0")" && pwd)
SSH=(ssh -i "$KEY" -o ConnectTimeout=10 "ubuntu@$GIP")
EXTRA=""; [ "$MODE" = pool ] && EXTRA="--workers 2"
CONFIGS="L1:pqc_l1.json:1 L3:pqc_l3.json:3 L5:pqc_l5.json:5 HYB:hybrid_l3.json:3 CLS:classical.json:0 HYBS:hybsig_l3.json:3"
mkdir -p "$OUT"; rm -f "$OUT"/hs_*.csv "$OUT"/xfer_*.csv
"${SSH[@]}" 'cd ~/trans && [ -d ~/wan-srv/id ] || ./build-v1-rel/pqc_keygen --id ~/wan-srv/id --trust ~/wan-srv/trust > /dev/null; sudo pkill -x server ; echo remote-ready' || exit 1
rm -rf "$OUT/trust"; scp -q -r -i "$KEY" "ubuntu@$GIP:~/wan-srv/trust" "$OUT/" || exit 1
echo "transport: $TRANSPORT  mode: $MODE  server: $GIP" > "$OUT/transport.txt"

if [ "$TRANSPORT" = direct ]; then
  for c in $CONFIGS; do
    IFS=: read -r NAME POL LVL <<< "$c"
    "${SSH[@]}" "sudo pkill -x server; sudo nohup ~/trans/build-v1-rel/server --port 443 --id ~/wan-srv/id --policy ~/trans/code/policies/$POL --caps all $EXTRA --quiet --timeout 30 > /tmp/s443.log 2>&1 < /dev/null & sleep 1; echo up"
    if ! nc -z -w 5 "$GIP" 443; then echo "[!] TCP 443 to $GIP not reachable (firewall or security group); use TRANSPORT=tunnel"; exit 1; fi
    CONFIGS="$c" BASEPORT=443 PROFILES=none XFER_RUNS=${XFER_RUNS:-5} SERVER_HOST="$GIP" \
      "$HERE/run_net.sh" "$BUILD" "$OUT" "$N" 1048576 | tail -1
  done
  "${SSH[@]}" "sudo pkill -x server"
else
  "${SSH[@]}" "cd ~/trans && SERVER_EXTRA='$EXTRA' ./experiments/start_servers.sh build-v1-rel ~/wan-srv > /dev/null 2>&1; echo servers-started"
  ssh -tt -i "$KEY" -o ExitOnForwardFailure=yes -L 9900:127.0.0.1:9500 -L 9901:127.0.0.1:9501 -L 9902:127.0.0.1:9502 \
      -L 9903:127.0.0.1:9503 -L 9904:127.0.0.1:9504 -L 9905:127.0.0.1:9505 "ubuntu@$GIP" 'sleep 7200' < /dev/null > /dev/null 2>&1 &
  TUN=$!; sleep 3
  nc -z -w 5 127.0.0.1 9900 || { echo "[!] tunnel not up"; kill $TUN; exit 1; }
  BASEPORT=9900 PROFILES=none XFER_RUNS=${XFER_RUNS:-5} SERVER_HOST=127.0.0.1 "$HERE/run_net.sh" "$BUILD" "$OUT" "$N" 1048576 | tail -12
  kill $TUN 2>/dev/null
  "${SSH[@]}" 'sudo pkill -x server'
fi
python3 "$HERE/summarize_net.py" "$OUT" | tee "$OUT/summary.md"

#!/usr/bin/env bash
# Entry 050 (R6-7): the four rate-limited links and 1% loss on loopback with
# MTU 1500 and segmentation offloads off, so handshake messages are split into
# segments as on Ethernet (the original runs used MTU 65536 with TSO/GSO on).
#   ./experiments/run_mtu1500.sh <build-dir> <out-prefix>      e.g. build-v1-rel results/mtu1500
# Same configurations, profiles and repeats as A7.5/A7.11 (fork server, no transfers).
# Restores MTU, offloads and CPU governor on exit, also after Ctrl-C. About 45 min.
set -u
B="$1"; P=$(realpath -m "$2"); HERE=$(cd "$(dirname "$0")" && pwd)
PCAP=/tmp/pqt_mtu1500_check.pcap
st() { ethtool -k lo | awk -v k="$1:" '$1 == k { print $2 }'; }

tc qdisc show dev lo | grep -q netem && { echo "[!] netem is already on lo; stop the other run first"; exit 1; }
sudo -v || exit 1
( while true; do sudo -n true; sleep 50; done ) & KEEP=$!
GOVF=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
MTU0=$(cat /sys/class/net/lo/mtu); GOV0=$(cat "$GOVF" 2>/dev/null)
TSO0=$(st tcp-segmentation-offload); GSO0=$(st generic-segmentation-offload); GRO0=$(st generic-receive-offload)
TD=""

restore() {
  [ -n "$TD" ] && sudo -n kill "$TD" 2>/dev/null
  sudo -n tc qdisc del dev lo root 2>/dev/null
  sudo -n ip link set dev lo mtu "$MTU0"
  sudo -n ethtool -K lo tso "$TSO0" 2>/dev/null; sudo -n ethtool -K lo gso "$GSO0" 2>/dev/null
  [ -n "$GRO0" ] && sudo -n ethtool -K lo gro "$GRO0" 2>/dev/null
  [ -n "$GOV0" ] && echo "$GOV0" | sudo -n tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null
  kill "$KEEP" 2>/dev/null
  echo "[*] restored: mtu $(cat /sys/class/net/lo/mtu), tso $(st tcp-segmentation-offload), gso $(st generic-segmentation-offload), governor $(cat "$GOVF" 2>/dev/null); qdisc: $(tc qdisc show dev lo)"
}
trap 'exit 130' INT TERM
trap restore EXIT

[ -n "$GOV0" ] && echo performance | sudo -n tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null
sudo -n ip link set dev lo mtu 1500
sudo -n ethtool -K lo tso off; sudo -n ethtool -K lo gso off
sudo -n ethtool -K lo gro off || echo "[ ] gro could not be changed (not needed for the test)"
[ "$(cat /sys/class/net/lo/mtu)" = 1500 ] || { echo "[!] MTU is not 1500"; exit 1; }
[ "$(st tcp-segmentation-offload)" = off ] && [ "$(st generic-segmentation-offload)" = off ] || { echo "[!] TSO/GSO still on"; exit 1; }
mkdir -p "$(dirname "$P")"
{ date -Iseconds; ip link show lo; ethtool -k lo | grep -E "segmentation-offload|receive-offload"; } > "$P-lo-state.txt"

# check that messages are really segmented: no TCP payload above 1460 B (MTU 1500)
sudo -n rm -f "$PCAP"
sudo -n timeout 300 tcpdump -i lo -nn -s 96 -Z root -w "$PCAP" 'tcp portrange 9560-9561' 2>/dev/null & TD=$!
sleep 1
XFER_RUNS=0 PROFILES=none BASEPORT=9560 CONFIGS="L5:pqc_l5.json:5 CLS:classical.json:0" "$HERE/run_net.sh" "$B" "$P-check" 5
sleep 1; sudo -n kill "$TD"; wait "$TD" 2>/dev/null; TD=""
MAXPAY=$(sudo -n tcpdump -r "$PCAP" -nn 2>/dev/null | grep -oE "length [0-9]+" | awk '{print $2}' | sort -n | tail -1)
echo "largest TCP payload in the check run: ${MAXPAY:-none} B" | tee -a "$P-lo-state.txt"
[ -n "$MAXPAY" ] && [ "$MAXPAY" -le 1460 ] || { echo "[!] no capture or segments above 1460 B; stopping"; exit 1; }

run() {   # profiles, base port, tag, repeats
  XFER_RUNS=0 PROFILES="$1" BASEPORT="$2" "$HERE/run_net.sh" "$B" "$P-$3" "$4"
  if tc qdisc show dev lo | grep -q netem; then echo "[!] netem left on lo after $3; removing"; sudo -n tc qdisc del dev lo root; fi
}
run "plc plcmin" 9520 plc   200
run ltem         9530 ltem  100
run nbiot        9540 nbiot 50
run loss1        9550 loss1 1000

# results for Claude, private keys excluded
D=$(dirname "$P"); N=$(basename "$P")
tar czf "$HOME/mtu1500_results.tgz" --exclude=id -C "$D" $(cd "$D" && ls -d "$N"-*)
echo "[*] done: $HOME/mtu1500_results.tgz"

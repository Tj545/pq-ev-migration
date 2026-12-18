#!/usr/bin/env python3
"""Summarise run_net.sh CSVs into a markdown table (Thejas Rao, NITK).
Handshake: success rate, median / p95 / mean latency, bytes on the wire per handshake.
Transfer: median throughput over the encrypted channel."""
import csv
import glob
import os
import statistics
import sys

out = sys.argv[1]
ORDER = ["L1", "L3", "L5", "HYB", "CLS", "HYBS"]
PROF = ["none", "rtt20", "rtt100", "loss1", "plc", "plcmin", "ltem", "nbiot"]


def rows(path):
    try:
        return list(csv.DictReader(open(path)))
    except FileNotFoundError:
        return []


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(p * (len(v) - 1))))] if v else float("nan")


print("| profile | config | pair | ok | median ms | p95 ms | mean ms | client→server B | server→client B | total B | xfer MB/s |")
print("|---|---|---|---|---|---|---|---|---|---|---|")
summary = []
for prof in PROF:
    for cfg in ORDER:
        hs = rows(os.path.join(out, f"hs_{prof}_{cfg}.csv"))
        if not hs:
            continue
        ok = [r for r in hs if r["ok"] == "1"]
        if not ok:
            print(f"| {prof} | {cfg} | - | 0/{len(hs)} | - | - | - | - | - | - | - |")
            continue
        lat = [float(r["hs_ms"]) for r in ok]
        tx = [int(r["bytes_tx"]) for r in ok]
        rx = [int(r["bytes_rx"]) for r in ok]
        xf = [float(r["mbps"]) for r in rows(os.path.join(out, f"xfer_{prof}_{cfg}.csv")) if r["ok"] == "1"]
        pair = f'{ok[0]["kem"]} + {ok[0]["sig"]}' if ok else "-"
        # tx/rx include the empty end-of-data record and the 40-byte ack (+ headers): subtract them
        txh = statistics.median(tx) - (8 + 16) if tx else float("nan")
        rxh = statistics.median(rx) - (8 + 56) if rx else float("nan")
        print(f"| {prof} | {cfg} | {pair} | {len(ok)}/{len(hs)} | {statistics.median(lat):.3f} | {pct(lat, .95):.3f} | "
              f"{statistics.mean(lat):.3f} | {txh:.0f} | {rxh:.0f} | {txh + rxh:.0f} | "
              f"{(statistics.median(xf) if xf else float('nan')):.1f} |")
print()
print("Bytes are handshake frames only (8-byte headers included); the end-of-data record and the server's ack are subtracted.")

# entry 022: where the time goes (only for CSVs that carry the phase columns)
ph = []
for prof in PROF:
    for cfg in ORDER:
        ok = [r for r in rows(os.path.join(out, f"hs_{prof}_{cfg}.csv")) if r["ok"] == "1" and r.get("t_ver")]
        if not ok:
            continue
        m = lambda f: statistics.median(f(r) for r in ok)
        ph.append((prof, cfg, m(lambda r: float(r["t_conn"])), m(lambda r: float(r["t_sh"]) - float(r["t_conn"])),
                   m(lambda r: float(r["t_skex"]) - float(r["t_sh"])), m(lambda r: float(r["t_auth"]) - float(r["t_skex"])),
                   m(lambda r: float(r["t_ver"]) - float(r["t_auth"])), m(lambda r: float(r["hs_ms"]) - float(r["t_ver"]))))
if ph:
    print()
    print("| profile | config | connect | →SERVER_HELLO | →SERVER_KEX | →SERVER_AUTH (encaps+server sign) | verify | →Finished |")
    print("|---|---|---|---|---|---|---|---|")
    for p_ in ph:
        print("| " + " | ".join(p_[:2]) + " | " + " | ".join(f"{x:.3f}" for x in p_[2:]) + " |")
    print()
    print("Phase medians in ms (client clock).")

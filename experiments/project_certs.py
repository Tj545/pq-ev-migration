#!/usr/bin/env python3
"""N15 (entry 041): certificate-chain cost projection for the v1 handshake,
using ONLY the bytes-over-rate law validated in A7.11 (Delta t = Delta bytes
* 8 / rate, <=0.5% error on the constrained links). No new measurement: this
projects what X.509 certificate chains would add to the pinned-key handshake,
per link. Pinned keys (what v1 actually does) add 0 chain bytes.

A chain of depth d sends, for each of the d certificates below a trusted root:
one subject public key + one issuer signature + ASN.1/TLS framing. We size
the framing at 300 B/cert (conservative for X.509 + TLS CertificateEntry).
Object sizes are the FIPS 203/204 and RFC 8032 sizes already in code/alg.c."""
PK  = {"Ed25519": 32,   "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
SIG = {"Ed25519": 64,   "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
FRAME = 300
# measured constrained links (A7.11): name -> (rate_kbit, label)
LINKS = [("PLC 4.92Mbit", 4920), ("PLC 256kbit", 256), ("LTE-M 300kbit", 300), ("NB-IoT 26kbit", 26)]

def chain_bytes(alg, depth):
    return depth * (PK[alg] + SIG[alg] + FRAME)

def main():
    print("N15 certificate-chain projection (pinned keys = 0 chain bytes; model: Dt = bytes*8/rate)\n")
    print(f"{'signature':10} {'depth':5} {'chain bytes':11}  " + "  ".join(f"{l:>13}" for l,_ in LINKS))
    for alg in ("Ed25519", "ML-DSA-65", "ML-DSA-87"):
        for depth in (1, 2, 3):
            b = chain_bytes(alg, depth)
            cols = []
            for _, kbit in LINKS:
                ms = b * 8 / kbit            # kbit/s -> ms since bytes*8/kbit = ms
                cols.append(f"+{ms:7.1f} ms")
            print(f"{alg:10} {depth:<5} {b:<11}  " + "  ".join(f"{c:>13}" for c in cols))
    print("\nRead: added handshake time vs the v1 pinned-key baseline, per extra")
    print("certificate in the chain. A 2-deep ML-DSA-65 chain on NB-IoT adds")
    print(f"{chain_bytes('ML-DSA-65',2)*8/26/1000:.2f} s; the same chain on the 4.92 Mbit/s power line adds")
    print(f"{chain_bytes('ML-DSA-65',2)*8/4920:.0f} ms. Pinned keys avoid all of it, which is why v1 pins.")

if __name__ == "__main__":
    main()

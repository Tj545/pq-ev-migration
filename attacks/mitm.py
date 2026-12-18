#!/usr/bin/env python3
"""
Adaptive PQC Migration Framework — attack harness (Thejas Rao, NITK).

A protocol-aware man-in-the-middle relay and fake-peer tool for testing OUR OWN
client/server in OUR OWN testbed. It understands the framing in protocol.h /
messages.h (8-byte header {u32 type, u32 length}, little-endian, then a raw C
struct payload) and can apply one attack per run.

Usage:
  relay:        mitm.py relay  --listen 9200 --server HOST:9100 --mode MODE [--record F]
  fake server:  mitm.py replay-server --listen 9200 --flight F
  fake client:  mitm.py replay-client --server HOST:9100 --flight F
  idle socket:  mitm.py slowloris --server HOST:9100 --hold SECONDS

Relay modes:
  pass        forward unchanged (baseline)
  strip       A1  remove hybrid + strongest algorithms from CLIENT_HELLO
  floor       A2  lower the client's minimum_security_level 3 -> 1
  stage       A3  make the client look classical-only (X25519 / ECDSA-P256)
  tamper-ct   A7a flip one byte of the ML-KEM ciphertext
  tamper-sig  A7b flip one byte of the server's ML-DSA signature
  malformed   A8a CLIENT_HELLO with unterminated algorithm names (memory safety)
  malformed-sh A8b SERVER_HELLO with unterminated names (client memory safety)
  frag        A8c deliver every frame in 64-byte TCP pieces (robustness)
  force87     A9  offer only ML-DSA-87 signatures (identity-file overwrite)
  tamper-app  A10 flip one byte of the first encrypted APP_DATA record (v1)
  strip-hsig  A11 remove the composite Ed25519+ML-DSA-65 signature from the offer (v1)
  tamper-sig-pq A12 flip one byte inside the ML-DSA half of a composite signature (v1)

Add --proto v1 for the v1 wire format (default v0).

Every frame seen is logged as one JSON line on stdout.
"""
import argparse
import json
import socket
import struct
import sys
import threading
import time
import hashlib

MSG_V0 = {1: "CLIENT_HELLO", 2: "SERVER_HELLO", 3: "KEM_PUBLIC_KEY", 4: "KEM_CIPHERTEXT",
          5: "SIGNATURE_PUBLIC_KEY", 6: "SIGNATURE", 7: "FINISHED", 8: "RENEGOTIATE",
          9: "ERROR", 10: "CLASSICAL_PUBLIC_KEY"}
MSG_V1 = {1: "CLIENT_HELLO", 2: "SERVER_HELLO", 3: "SERVER_KEX", 4: "CLIENT_KEX", 5: "SERVER_AUTH",
          6: "SERVER_FINISHED", 7: "CLIENT_FINISHED", 8: "APP_DATA", 9: "ALERT", 10: "CLIENT_CONFIRM"}
HDR = struct.Struct("<II")            # v0: {u32 type, u32 length}, host (little) endian
HDR1 = struct.Struct(">2sBBI")        # v1: 'PQ', version, type, u32 big-endian length
PROTO = "v0"
MSG = MSG_V0
# v1 algorithm code points (code/alg.h)
K512, K768, K1024, KHYB, KX = 0x0001, 0x0002, 0x0003, 0x0102, 0x0200
S44, S65, S87, SED, SHYB = 0x0011, 0x0012, 0x0013, 0x0210, 0x0212
ALG1 = {K512: "ML-KEM-512", K768: "ML-KEM-768", K1024: "ML-KEM-1024", KHYB: "X25519+ML-KEM-768",
        KX: "X25519", S44: "ML-DSA-44", S65: "ML-DSA-65", S87: "ML-DSA-87", SED: "Ed25519",
        SHYB: "Ed25519+ML-DSA-65"}
MAX_CAP, NAME = 10, 50
CH_SIZE, SH_SIZE = 1024, 112          # verified with offsetof() on x86_64 gcc


def log(**kv):
    kv["t"] = round(time.time(), 6)
    print(json.dumps(kv), flush=True)


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def read_frame(s):
    if PROTO == "v1":
        magic, ver, t, ln = HDR1.unpack(recv_exact(s, HDR1.size))
        if magic != b"PQ" or ln > 70000:
            raise ConnectionError("bad v1 header")
    else:
        t, ln = HDR.unpack(recv_exact(s, HDR.size))
    return t, (recv_exact(s, ln) if ln else b"")


def send_frame(s, t, payload, frag=0):
    data = (HDR1.pack(b"PQ", 1, t, len(payload)) if PROTO == "v1" else HDR.pack(t, len(payload))) + payload
    if not frag:
        s.sendall(data)
        return
    for i in range(0, len(data), frag):
        s.sendall(data[i:i + frag])
        time.sleep(0.002)


# ---------------- ClientHello / ServerHello codecs ----------------

def _names(blob):
    return [blob[i * NAME:(i + 1) * NAME].split(b"\0", 1)[0].decode(errors="replace")
            for i in range(MAX_CAP)]


def parse_ch(p):
    kc, = struct.unpack_from("<I", p, 0)
    sc, = struct.unpack_from("<I", p, 504)
    mn, = struct.unpack_from("<I", p, 1008)
    nonce, = struct.unpack_from("<Q", p, 1016)
    return {"kems": _names(p[4:504])[:min(kc, MAX_CAP)], "sigs": _names(p[508:1008])[:min(sc, MAX_CAP)],
            "min": mn, "nonce": nonce}


def _pack_names(names):
    out = b""
    for i in range(MAX_CAP):
        n = names[i].encode() if i < len(names) else b""
        out += n[:NAME - 1].ljust(NAME, b"\0")
    return out


def build_ch(kems, sigs, mn, nonce):
    p = struct.pack("<I", len(kems)) + _pack_names(kems)
    p += struct.pack("<I", len(sigs)) + _pack_names(sigs)
    p += struct.pack("<I", mn) + b"\0" * 4 + struct.pack("<Q", nonce)
    assert len(p) == CH_SIZE
    return p


def parse_sh(p):
    return {"kem": p[0:50].split(b"\0", 1)[0].decode(errors="replace"),
            "sig": p[50:100].split(b"\0", 1)[0].decode(errors="replace"),
            "level": struct.unpack_from("<I", p, 100)[0], "nonce": struct.unpack_from("<Q", p, 104)[0]}


def parse_ch1(p):
    o = 32
    mn, st, nk = p[o], p[o + 1], p[o + 2]; o += 3
    kems = [struct.unpack_from(">H", p, o + 2 * i)[0] for i in range(nk)]; o += 2 * nk
    ns = p[o]; o += 1
    sigs = [struct.unpack_from(">H", p, o + 2 * i)[0] for i in range(ns)]
    return {"random": p[:32], "min": mn, "stage": st, "kems": kems, "sigs": sigs}


def build_ch1(h):
    out = h["random"] + bytes([h["min"], h["stage"], len(h["kems"])])
    out += b"".join(struct.pack(">H", k) for k in h["kems"]) + bytes([len(h["sigs"])])
    return out + b"".join(struct.pack(">H", k) for k in h["sigs"])


def show_ch1(h):
    return {"min": h["min"], "stage": h["stage"], "kems": [ALG1.get(k, hex(k)) for k in h["kems"]],
            "sigs": [ALG1.get(k, hex(k)) for k in h["sigs"]]}


def summary(t, p):
    d = {"type": MSG.get(t, t), "len": len(p), "sha256": hashlib.sha256(p).hexdigest()[:16]}
    try:
        if PROTO == "v1" and t == 1:
            d["hello"] = show_ch1(parse_ch1(p))
        elif PROTO == "v1" and t == 2 and len(p) == 73:
            d["server_hello"] = {"kem": ALG1.get(struct.unpack_from(">H", p, 32)[0]),
                                 "sig": ALG1.get(struct.unpack_from(">H", p, 34)[0]),
                                 "level": p[36], "policy_version": struct.unpack_from(">I", p, 37)[0]}
        elif PROTO == "v1" and t == 9 and len(p) == 1:
            d["alert"] = p[0]
        elif t == 1 and len(p) == CH_SIZE:
            d["hello"] = parse_ch(p)
        elif t == 2 and len(p) == SH_SIZE:
            d["server_hello"] = parse_sh(p)
    except (IndexError, struct.error):
        d["unparsable"] = True
    return d


# ---------------- attacks applied in the relay ----------------

def flip(p, off):
    b = bytearray(p)
    b[off] ^= 0x01
    return bytes(b)


def attack_v1(mode, direction, t, p, state):
    if direction == "c2s" and t == 1:
        h = parse_ch1(p)
        if mode == "strip":
            h["kems"] = [k for k in h["kems"] if k not in (KHYB, K1024)]
            h["sigs"] = [k for k in h["sigs"] if k != S87]
        elif mode == "floor":
            h["min"] = 0
        elif mode == "stage":
            h["kems"], h["sigs"], h["min"], h["stage"] = [KX], [SED], 0, 0
        elif mode == "force87":
            h["sigs"] = [S87]
        elif mode == "strip-hsig":
            h["sigs"] = [k for k in h["sigs"] if k != SHYB]
        elif mode == "malformed":
            return p[:32] + bytes([3, 1, 255]) + b"A" * 40          # nkem=255, truncated
        else:
            return p
        return build_ch1(h)
    if direction == "s2c" and t == 2 and mode == "malformed-sh":
        return b"B" * len(p)                                       # unknown codes, junk version/hash
    if direction == "c2s" and t == 4 and mode == "tamper-ct":
        return flip(p, 10)
    if direction == "s2c" and t == 5 and mode == "tamper-sig":
        return flip(p, 8 + 10)
    if direction == "s2c" and t == 5 and mode == "tamper-sig-pq":
        return flip(p, 8 + 64 + 10)                                # composite: past the Ed25519 half
    if direction == "c2s" and t == 8 and mode == "tamper-app" and not state.get("done"):
        state["done"] = True
        return flip(p, 3)
    return p


def attack(mode, direction, t, p, state=None):
    """Return the (possibly modified) payload. direction: 'c2s' or 's2c'."""
    if PROTO == "v1":
        return attack_v1(mode, direction, t, p, state if state is not None else {})
    if direction == "c2s" and t == 1 and len(p) == CH_SIZE:
        h = parse_ch(p)
        if mode == "strip":
            kems = [k for k in h["kems"] if "+" not in k and k not in ("ML-KEM-1024",)]
            sigs = [s for s in h["sigs"] if "+" not in s and s not in ("ML-DSA-87",)]
            return build_ch(kems, sigs, h["min"], h["nonce"])
        if mode == "floor":
            return build_ch(h["kems"], h["sigs"], 1, h["nonce"])
        if mode == "stage":
            return build_ch(["X25519"], ["ECDSA-P256"], h["min"], h["nonce"])
        if mode == "force87":
            return build_ch([k for k in h["kems"] if "+" not in k], ["ML-DSA-87"], h["min"], h["nonce"])
        if mode == "malformed":
            p = struct.pack("<I", 1) + _pack_names(["ML-KEM-768"])
            p += struct.pack("<I", 1) + b"A" * 500          # signature names: no NUL anywhere
            p += b"A" * 4 + b"A" * 4 + b"A" * 8              # min level, padding, nonce: no NUL
            assert len(p) == CH_SIZE
            return p
    if direction == "s2c" and t == 2 and mode == "malformed-sh" and len(p) == SH_SIZE:
        return b"B" * SH_SIZE                                 # no NUL in either name
    if direction == "c2s" and t == 4 and mode == "tamper-ct":
        return flip(p, 4 + 10)                                # byte 10 of the ciphertext
    if direction == "s2c" and t == 6 and mode == "tamper-sig":
        return flip(p, 4 + 10)                                # byte 10 of the signature
    return p


LOCK = threading.Lock()


def pump(src, dst, direction, mode, record):
    frag = 64 if mode == "frag" else 0
    state = {}
    try:
        while True:
            t, p = read_frame(src)
            q = attack(mode, direction, t, p, state)
            log(dir=direction, modified=(q != p), **summary(t, q))
            if record is not None:
                with LOCK:
                    record.append((direction, t, q.hex()))
            send_frame(dst, t, q, frag)
    except (ConnectionError, OSError) as e:
        log(dir=direction, event="closed", why=str(e))
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def relay(a):
    host, port = a.server.rsplit(":", 1)
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", a.listen))
    ls.listen(1)
    log(event="relay-listening", listen=a.listen, upstream=a.server, mode=a.mode)
    c, _ = ls.accept()
    s = socket.create_connection((host, int(port)))
    for x in (c, s):
        x.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    record = [] if a.record else None
    th = [threading.Thread(target=pump, args=(c, s, "c2s", a.mode, record)),
          threading.Thread(target=pump, args=(s, c, "s2c", a.mode, record))]
    for x in th:
        x.start()
    for x in th:
        x.join()
    if a.record:
        json.dump(record, open(a.record, "w"))
        log(event="recorded", file=a.record, frames=len(record))


def replay_server(a):
    """A4a: answer a fresh client by replaying a recorded server flight, in order."""
    flight = [(d, t, bytes.fromhex(h)) for d, t, h in json.load(open(a.flight))]
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", a.listen))
    ls.listen(1)
    log(event="replay-server-listening", listen=a.listen, frames=len(flight))
    c, _ = ls.accept()
    try:
        for d, t, p in flight:
            if d == "c2s":
                t2, p2 = read_frame(c)
                log(dir="c2s", **summary(t2, p2))
                if PROTO == "v1" and t2 == 9:
                    break
            else:
                send_frame(c, t, p)
                log(dir="s2c-replayed", **summary(t, p))
    except (ConnectionError, OSError) as e:
        log(event="closed", why=str(e))
    c.close()


def replay_client(a):
    """A4b: replay a recorded client flight to the real server, in order."""
    host, port = a.server.rsplit(":", 1)
    flight = [(d, t, bytes.fromhex(h)) for d, t, h in json.load(open(a.flight))]
    s = socket.create_connection((host, int(port)))
    got = []
    try:
        for d, t, p in flight:
            if d == "c2s":
                send_frame(s, t, p)
                log(dir="c2s-replayed", **summary(t, p))
            else:
                t2, p2 = read_frame(s)
                got.append(MSG.get(t2, t2))
                log(dir="s2c", **summary(t2, p2))
                if PROTO == "v1" and t2 == 9:
                    break
    except (ConnectionError, OSError) as e:
        log(event="closed", why=str(e))
    signed = ("SIGNATURE" in got) or ("SERVER_AUTH" in got)
    log(event="replay-client-result", server_signed=signed, frames=got)


def slowloris(a):
    """A8d/A8e: open --count idle TCP connections and send nothing for --hold s.
    With a single connection this is A8d. With --count equal to a pre-forked
    pool size it is A8e: it shows whether idle peers can occupy every worker,
    and (with the server started under --hello-timeout) that each is dropped
    after the hello timeout so honest clients are served. This only holds its
    own sockets open; it sends no traffic and does not reconnect."""
    host, port = a.server.rsplit(":", 1)
    socks = []
    for _ in range(a.count):
        try:
            socks.append(socket.create_connection((host, int(port)), timeout=5))
        except OSError as e:
            log(event="connect-failed", why=str(e)); break
    log(event="idle-connections-open", count=len(socks), hold=a.hold)
    time.sleep(a.hold)
    for s_ in socks:
        s_.close()
    log(event="idle-connections-closed", count=len(socks))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("relay")
    r.add_argument("--listen", type=int, required=True)
    r.add_argument("--server", required=True)
    r.add_argument("--mode", default="pass",
                   choices=["pass", "strip", "floor", "stage", "tamper-ct", "tamper-sig",
                            "malformed", "malformed-sh", "frag", "force87", "tamper-app",
                            "strip-hsig", "tamper-sig-pq"])
    r.add_argument("--record")
    rs = sp.add_parser("replay-server")
    rs.add_argument("--listen", type=int, required=True)
    rs.add_argument("--flight", required=True)
    rc = sp.add_parser("replay-client")
    rc.add_argument("--server", required=True)
    rc.add_argument("--flight", required=True)
    sl = sp.add_parser("slowloris")
    sl.add_argument("--server", required=True)
    sl.add_argument("--hold", type=float, default=5)
    sl.add_argument("--count", type=int, default=1)
    for p_ in (r, rs, rc, sl):
        p_.add_argument("--proto", choices=["v0", "v1"], default="v0")
    a = ap.parse_args()
    global PROTO, MSG
    PROTO = a.proto
    MSG = MSG_V1 if PROTO == "v1" else MSG_V0
    {"relay": relay, "replay-server": replay_server, "replay-client": replay_client,
     "slowloris": slowloris}[a.cmd](a)


if __name__ == "__main__":
    main()

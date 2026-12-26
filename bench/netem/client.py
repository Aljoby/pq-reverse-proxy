"""E5 client: run inside the client namespace. For one path condition (cell), performs N fresh
connections per configuration, interleaved in a fresh random order each round, and records per
connection:

  connect_ms  TCP connect (SYN -> SYN/ACK)
  tls_ms      TLS 1.3 handshake, from the first ClientHello byte until the client has the server's
              Finished (blocking wrap_socket)
  ttfb_ms     from connect() start until the first byte of the HTTP response to GET /bytes/1024
  total_ms    until the whole 1 KiB response has been read

Output: JSON on stdout. Connections that fail or exceed the timeout are recorded as errors, never
dropped silently.
"""
from __future__ import annotations

import argparse
import json
import random
import socket
import ssl
import sys
import time


def ctx_for(groups: str, ca: str) -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.load_verify_locations(ca)
    c.check_hostname = True
    c.set_groups(groups)
    return c


def one(ctx: ssl.SSLContext, host: str, port: int, timeout: float) -> dict:
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        s.connect((host, port))
        t1 = time.perf_counter()
        tls = ctx.wrap_socket(s, server_hostname="localhost")
        t2 = time.perf_counter()
        tls.sendall(b"GET /bytes/1024 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        first = tls.recv(1)
        t3 = time.perf_counter()
        if not first:
            raise ConnectionError("empty response")
        n = 1
        while True:
            b = tls.recv(65536)
            if not b:
                break
            n += len(b)
        t4 = time.perf_counter()
        g = tls.group()
        tls.close()
        return {"connect_ms": (t1 - t0) * 1e3, "tls_ms": (t2 - t1) * 1e3, "ttfb_ms": (t3 - t0) * 1e3,
                "total_ms": (t4 - t0) * 1e3, "bytes": n, "group": g}
    except (OSError, ssl.SSLError, ConnectionError) as e:
        s.close()
        return {"error": f"{type(e).__name__}: {e}", "elapsed_ms": (time.perf_counter() - t0) * 1e3}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", required=True, help="JSON list of {label, port, groups, ca}")
    ap.add_argument("--host", default="10.10.1.2")
    ap.add_argument("-n", type=int, default=200)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--timeout", type=float, default=30.0)
    a = ap.parse_args()
    cfgs = json.loads(a.configs)
    ctxs = {c["label"]: ctx_for(c["groups"], c["ca"]) for c in cfgs}
    rng = random.Random(a.seed)
    for c in cfgs:                                   # warm-up, not recorded
        for _ in range(a.warmup):
            one(ctxs[c["label"]], a.host, c["port"], a.timeout)
    out = {c["label"]: [] for c in cfgs}
    t_start = time.time()
    for _ in range(a.n):
        order = list(cfgs)
        rng.shuffle(order)
        for c in order:
            out[c["label"]].append(one(ctxs[c["label"]], a.host, c["port"], a.timeout))
    json.dump({"n": a.n, "seed": a.seed, "seconds": round(time.time() - t_start, 1), "raw": out}, sys.stdout)


if __name__ == "__main__":
    main()

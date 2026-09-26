"""End-to-end system benchmark: client -> [proxy] -> legacy backend.

Configurations (all with the same legacy backend, 1 KiB response):
  direct               client -> backend (classical TLS, the pre-proxy baseline)
  proxy-classical      external X25519, ECDSA-P256 certificate
  proxy-hybrid         external X25519MLKEM768, ECDSA-P256 (Permissive)
  proxy-hybrid-strict  same, Strict mode
  proxy-hybrid-rsa     X25519MLKEM768, RSA-2048 certificate
  proxy-hybrid-mldsa44 X25519MLKEM768, ML-DSA-44 certificate (PQ authentication)
  proxy-hybrid-mldsa65 X25519MLKEM768, ML-DSA-65 certificate

Measurements:
  * new-connection request latency (TCP+TLS handshake + request + response),
    time-to-first-byte and total, N samples -> mean/sd/p50/p95/p99
  * keep-alive request latency on one persistent connection (forwarding cost
    without handshakes)
  * closed-loop throughput for C concurrent clients for T seconds, in
    new-connection and keep-alive modes, with latency percentiles and errors
  * proxy CPU utilisation and resident memory (psutil, sampled every 0.25 s)
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import statistics as st
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psutil  # noqa: E402
from lab import CERTS, LAB, ROOT, start_backend, start_proxy, stop, write_config  # noqa: E402

REQ = b"GET /bytes/1024 HTTP/1.1\r\nHost: localhost\r\n\r\n"


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p * (len(xs) - 1) + 0.5))] if xs else None


def summary(xs):
    if not xs:
        return None
    return {"n": len(xs), "mean": st.mean(xs), "sd": st.stdev(xs) if len(xs) > 1 else 0, "p50": pct(xs, .5),
            "p95": pct(xs, .95), "p99": pct(xs, .99), "max": max(xs)}


class Conn:
    def __init__(self, ctx, port):
        s = socket.create_connection(("127.0.0.1", port), 10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.s = ctx.wrap_socket(s, server_hostname="localhost")
        self.buf = b""

    def request(self):
        self.s.sendall(REQ)
        t_first = None
        while b"\r\n\r\n" not in self.buf:
            c = self.s.recv(65536)
            if not c:
                raise ConnectionError("closed")
            if t_first is None:
                t_first = time.perf_counter()
            self.buf += c
        head, _, rest = self.buf.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        clen = 0
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                clen = int(v)
        while len(rest) < clen:
            c = self.s.recv(65536)
            if not c:
                raise ConnectionError("closed")
            rest += c
        self.buf = rest[clen:]
        return status, t_first

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def client_ctx(groups, ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(str(ca))
    ctx.set_groups(groups)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def new_conn_request(ctx, port):
    t0 = time.perf_counter()
    c = Conn(ctx, port)
    t_hs = time.perf_counter()
    status, t_first = c.request()
    t1 = time.perf_counter()
    c.close()
    return status, (t_hs - t0) * 1e3, (t_first - t0) * 1e3, (t1 - t0) * 1e3


def latency_new(ctx, port, n, warm):
    for _ in range(warm):
        new_conn_request(ctx, port)
    hs, ttfb, tot = [], [], []
    for _ in range(n):
        s, a, b, c = new_conn_request(ctx, port)
        assert s == 200, s
        hs.append(a); ttfb.append(b); tot.append(c)
    return {"handshake": summary(hs), "ttfb": summary(ttfb), "total": summary(tot)}


def latency_keepalive(ctx, port, n, warm):
    c = Conn(ctx, port)
    for _ in range(warm):
        c.request()
    xs = []
    for _ in range(n):
        t0 = time.perf_counter()
        s, _ = c.request()
        xs.append((time.perf_counter() - t0) * 1e3)
    c.close()
    return summary(xs)


def throughput(ctx, port, conc, seconds, mode, procs):
    stop_at = [0.0]
    lat, errs = [], [0]
    lock = threading.Lock()
    done = [0]

    def worker():
        conn = None
        local = []
        e = 0
        while time.perf_counter() < stop_at[0]:
            t0 = time.perf_counter()
            try:
                if mode == "new_conn":
                    s, *_ = new_conn_request(ctx, port)
                else:
                    if conn is None:
                        conn = Conn(ctx, port)
                    s, _ = conn.request()
                if s != 200:
                    e += 1
                else:
                    local.append((time.perf_counter() - t0) * 1e3)
            except Exception:
                e += 1
                if conn:
                    conn.close()
                conn = None
        if conn:
            conn.close()
        with lock:
            lat.extend(local)
            errs[0] += e

    samples = []
    ps = [psutil.Process(p) for p in procs]
    for p in ps:
        p.cpu_percent(None)
    stop_at[0] = time.perf_counter() + seconds
    ths = [threading.Thread(target=worker) for _ in range(conc)]
    t0 = time.perf_counter()
    for t in ths:
        t.start()
    while time.perf_counter() < stop_at[0]:
        time.sleep(0.25)
        samples.append({"cpu": sum(p.cpu_percent(None) for p in ps),
                        "rss_mb": sum(p.memory_info().rss for p in ps) / 2**20})
    for t in ths:
        t.join()
    el = time.perf_counter() - t0
    return {"concurrency": conc, "mode": mode, "seconds": el, "requests": len(lat), "errors": errs[0],
            "rps": len(lat) / el, "latency_ms": summary(lat),
            "proxy_cpu_percent_mean": st.mean(s["cpu"] for s in samples) if samples else None,
            "proxy_rss_mb_max": max(s["rss_mb"] for s in samples) if samples else None}


CONFIGS = [
    # label, via_proxy, mode, cert, client groups
    ("direct", False, None, None, "*X25519:secp256r1"),
    ("proxy-classical", True, "permissive", "ecdsa-p256", "*X25519:secp256r1"),
    ("proxy-hybrid", True, "permissive", "ecdsa-p256", "*X25519MLKEM768:*X25519"),
    ("proxy-hybrid-strict", True, "strict", "ecdsa-p256", "*X25519MLKEM768:*X25519"),
    ("proxy-hybrid-rsa", True, "permissive", "rsa-2048", "*X25519MLKEM768:*X25519"),
    ("proxy-hybrid-mldsa44", True, "permissive", "mldsa44", "*X25519MLKEM768:*X25519"),
    ("proxy-hybrid-mldsa65", True, "permissive", "mldsa65", "*X25519MLKEM768:*X25519"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--n-keepalive", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=30)
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--concurrency", default="1,8,32")
    ap.add_argument("--port", type=int, default=28443)
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default=str(ROOT / "results" / "e2e.json"))
    a = ap.parse_args()
    concs = [int(x) for x in a.concurrency.split(",")]
    backend = start_backend(port=9443)
    out = []
    try:
        for label, via, mode, cert, groups in CONFIGS:
            if a.only and label not in a.only.split(","):
                continue
            proxy = None
            if via:
                cfg = write_config(LAB / f"e2e_{label}.json", mode=mode, cert_algs=(cert,), port=a.port,
                                   mgmt_port=a.port + 1, session_log=f"logs/e2e_{label}.jsonl",
                                   extra={"max_connections": 256, "http": {"max_requests_per_connection": 1000000}})
                proxy = start_proxy(cfg, port=a.port, management=False)
                port, ca, procs = a.port, CERTS / cert / "ca.crt", [proxy.pid]
            else:
                port, ca, procs = 9443, CERTS / "legacy" / "ca.crt", [backend.pid]
            ctx = client_ctx(groups, ca)
            try:
                rec = {"label": label, "via_proxy": via, "mode": mode, "cert": cert, "client_groups": groups,
                       "new_connection": latency_new(ctx, port, a.n, a.warmup),
                       "keepalive": latency_keepalive(ctx, port, a.n_keepalive, a.warmup),
                       "throughput": []}
                idle = psutil.Process(procs[0]).memory_info().rss / 2**20
                rec["idle_rss_mb"] = idle
                for mode_t in ("new_conn", "keepalive"):
                    for c in concs:
                        r = throughput(ctx, port, c, a.seconds, mode_t, procs)
                        rec["throughput"].append(r)
                        print(f"{label:22s} {mode_t:9s} C={c:3d} rps={r['rps']:8.1f} p50={r['latency_ms']['p50']:.2f} "
                              f"p99={r['latency_ms']['p99']:.2f} err={r['errors']} cpu={r['proxy_cpu_percent_mean']:.0f}% "
                              f"rss={r['proxy_rss_mb_max']:.1f}MB", flush=True)
                nc = rec["new_connection"]["total"]
                print(f"{label:22s} new-conn total p50={nc['p50']:.3f} p95={nc['p95']:.3f} p99={nc['p99']:.3f} ms | "
                      f"keepalive p50={rec['keepalive']['p50']:.3f} ms", flush=True)
                out.append(rec)
            finally:
                stop(proxy)
    finally:
        stop(backend)
    Path(a.out).write_text(json.dumps({"method": {"n": a.n, "n_keepalive": a.n_keepalive, "warmup": a.warmup,
                                                  "seconds": a.seconds, "concurrency": concs,
                                                  "response_bytes": 1024, "transport": "loopback"},
                                       "results": out}, indent=2))
    print("wrote", a.out)


if __name__ == "__main__":
    main()

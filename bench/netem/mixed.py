"""E5 mixed workload client (run inside the client namespace): open-loop Poisson arrivals, a mix of
new, resumed and keep-alive requests, heavy-tailed response sizes, up to W concurrent requests.

Response sizes follow the SURGE file-size model of Barford and Crovella (SIGMETRICS 1998,
doi:10.1145/277851.277897, Table 1): with probability 0.93 a lognormal body (mu = 9.357,
sigma = 1.318, restricted to below the 133 KB cut-off), otherwise a Pareto tail (k = 133 KB,
alpha = 1.1), bounded above at --max-size so that a run has finite duration.

The request mix (default 20 % new connections, 30 % resumptions, 50 % keep-alive requests) is a
stated scenario, not an empirical distribution. A resumption uses the ticket of the latest full
handshake; a keep-alive request reuses an idle connection and opens a new one if none is idle
(recorded as such). Response time = completion - scheduled arrival, so queueing is included.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import queue
import random
import socket
import ssl
import sys
import threading
import time

K_TAIL, ALPHA, P_BODY, MU, SIGMA = 133_000, 1.1, 0.93, 9.357, 1.318


def surge_size(rng: random.Random, max_size: int) -> int:
    if rng.random() < P_BODY:
        while True:
            x = rng.lognormvariate(MU, SIGMA)
            if x < K_TAIL:
                return max(1, int(x))
    # bounded Pareto on [K_TAIL, max_size] by inversion
    u = rng.random()
    L, H = K_TAIL, max_size
    x = (-(u * H ** ALPHA - u * L ** ALPHA - H ** ALPHA) / (H ** ALPHA * L ** ALPHA)) ** (-1 / ALPHA)
    return int(x)


def read_response(f) -> int:
    status = f.readline()
    if not status:
        raise ConnectionError("no response")
    length = None
    while True:
        line = f.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v.strip())
    if length is None:
        raise ConnectionError("no Content-Length")
    got = 0
    while got < length:
        b = f.read(min(65536, length - got))
        if not b:
            raise ConnectionError("short body")
        got += len(b)
    if not status.startswith(b"HTTP/1.1 200"):
        raise ConnectionError(status.decode(errors="replace").strip())
    return got


class Conn:
    def __init__(self, ctx, host, port, session, timeout):
        s = socket.create_connection((host, port), timeout)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.tls = ctx.wrap_socket(s, server_hostname="localhost", session=session)
        self.f = self.tls.makefile("rb", buffering=65536)
        self.resumed = bool(self.tls.session_reused)

    def get(self, size, close):
        hdr = f"GET /bytes/{size} HTTP/1.1\r\nHost: localhost\r\n" + ("Connection: close\r\n" if close else "") + "\r\n"
        self.tls.sendall(hdr.encode())
        return read_response(self.f)

    def close(self):
        try:
            self.f.close()
            self.tls.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="10.10.1.2")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--groups", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--rate", type=float, required=True, help="mean arrivals per second (Poisson)")
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--warmup", type=float, default=5, help="seconds of arrivals excluded from the results")
    ap.add_argument("--workers", type=int, default=64)
    ap.add_argument("--mix", default="new:0.2,resumed:0.3,keepalive:0.5")
    ap.add_argument("--max-size", type=int, default=2 * 1024 * 1024)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--timeout", type=float, default=60)
    a = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(a.ca)
    ctx.set_groups(a.groups)
    mix = [(k, float(v)) for k, v in (x.split(":") for x in a.mix.split(","))]
    rng = random.Random(a.seed)

    # Pre-draw the whole arrival schedule so that every configuration sees the same workload.
    sched, t = [], 0.0
    while True:
        t += rng.expovariate(a.rate)
        if t > a.duration:
            break
        r, acc, kind = rng.random(), 0.0, mix[-1][0]
        for k, p in mix:
            acc += p
            if r < acc:
                kind = k
                break
        sched.append((t, kind, surge_size(rng, a.max_size)))

    jobs: queue.Queue = queue.Queue()
    results, lock = [], threading.Lock()
    idle: collections.deque = collections.deque()
    latest = {"session": None}

    def worker():
        while True:
            job = jobs.get()
            if job is None:
                return
            t_sched, kind, size, t0 = job
            t_start = time.perf_counter()
            rec = {"t": t_sched, "kind": kind, "size": size, "queue_ms": (t_start - (t0 + t_sched)) * 1e3}
            c = None
            try:
                if kind == "keepalive":
                    try:
                        c = idle.popleft()
                        rec["actual"] = "keepalive"
                    except IndexError:
                        c = Conn(ctx, a.host, a.port, None, a.timeout)
                        rec["actual"] = "new(no idle)"
                    try:
                        rec["bytes"] = c.get(size, close=False)
                    except (OSError, ssl.SSLError, ConnectionError):
                        if rec["actual"] != "keepalive":
                            raise
                        c.close()                     # idle connection closed by the server meanwhile
                        c = Conn(ctx, a.host, a.port, None, a.timeout)
                        rec["actual"] = "new(stale idle)"
                        rec["bytes"] = c.get(size, close=False)
                    if len(idle) < a.workers:
                        idle.append(c)
                    else:
                        c.close()
                    c = None
                else:
                    sess = latest["session"] if kind == "resumed" else None
                    c = Conn(ctx, a.host, a.port, sess, a.timeout)
                    rec["actual"] = "resumed" if c.resumed else ("new" if kind == "new" else "new(not resumed)")
                    rec["bytes"] = c.get(size, close=True)
                    if not c.resumed and c.tls.session is not None:
                        latest["session"] = c.tls.session
                    c.close()
                    c = None
                rec["resp_ms"] = (time.perf_counter() - (t0 + t_sched)) * 1e3
            except (OSError, ssl.SSLError, ConnectionError, ValueError) as e:
                rec["error"] = f"{type(e).__name__}: {e}"
                if c is not None:
                    c.close()
            with lock:
                results.append(rec)

    # Establish one ticket and a few idle connections before the schedule starts (not recorded).
    c = Conn(ctx, a.host, a.port, None, a.timeout)
    c.get(1024, close=True)
    latest["session"] = c.tls.session
    c.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(a.workers)]
    for th in threads:
        th.start()
    t0 = time.perf_counter()
    for ts, kind, size in sched:
        delay = t0 + ts - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        jobs.put((ts, kind, size, t0))
    for _ in threads:
        jobs.put(None)
    for th in threads:
        th.join(a.timeout * 3)
    while idle:
        idle.popleft().close()
    kept = [r for r in results if r["t"] >= a.warmup]
    json.dump({"rate": a.rate, "duration": a.duration, "warmup": a.warmup, "workers": a.workers, "mix": a.mix,
               "max_size": a.max_size, "seed": a.seed, "scheduled": len(sched),
               "unfinished": len(sched) - len(results), "results": kept}, sys.stdout)


if __name__ == "__main__":
    main()

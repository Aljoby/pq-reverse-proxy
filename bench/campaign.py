"""E4 (R2): confound-controlled, interleaved, randomised end-to-end campaign (R6-5, R6-6).

Pre-registered in work/PLAN.md section E4. One *run* measures every configuration once, in an order drawn
from a seeded RNG; each configuration gets a freshly started proxy (and, for the comparator, a fresh nginx),
so runs are independent replicates. The unit of analysis is the per-run value (throughput, or the median
latency of the run); bench/stats.py does the inference.

Fairness (R6-5): the backend presents ECDSA-P256 (same key type as the proxy's default certificate) in
every configuration except the two pre-declared RSA-backend sensitivity cases. Exactly one variable
changes between configurations that are compared (see FAMILY in stats.py).

Load generation: latency series are sequential from one client thread. Throughput is closed-loop with C
concurrent clients spread over several client processes (C=32 -> 8 processes x 4 threads) so the Python
client is not the bottleneck; client CPU is recorded so this can be checked.

Each run is written to results/r2/campaign/<tag>/run_XX.json as soon as it finishes, so an interrupted
campaign keeps its completed runs (resume with --start).
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import platform
import random
import ssl
import statistics as st
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psutil  # noqa: E402
import e2e  # noqa: E402
from e2e import client_ctx, latency_keepalive, latency_new, new_conn_request, Conn, summary  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402

# Client sockets close with SO_LINGER {on, 0} (abortive close after the response has been read completely).
# Without it, every client-initiated close leaves the port in TIME_WAIT for 2*MSL = 30 s on macOS, and at
# ~3,300 new connections/s the 16,384-port ephemeral range (49152-65535) is exhausted within a 5 s window
# (EADDRNOTAVAIL), which capped the faster configurations and starved the following keep-alive test.
# Widening the port range or shortening MSL needs root; this keeps the client identical for every
# configuration.
_LINGER0 = struct.pack("ii", 1, 0)
_orig_create = socket.create_connection


def _create_linger0(*a, **kw):
    s = _orig_create(*a, **kw)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER0)
    return s


e2e.socket.create_connection = _create_linger0
from lab import CERTS, LAB, ROOT, start_backend, start_proxy, stop, write_config  # noqa: E402

ECDSA_BACKEND, RSA_BACKEND = 9443, 9444
PROXY_PORT = 28443
CLASSICAL = "*X25519:secp256r1"
HYBRID = "*X25519MLKEM768:*X25519"

# label: (kind, mode, proxy cert, client groups, backend port, pool_size)
CONFIGS = {
    "direct":                  ("direct", None, None, CLASSICAL, ECDSA_BACKEND, None),
    "proxy-classical-pool":    ("pqproxy", "permissive", "ecdsa-p256", CLASSICAL, ECDSA_BACKEND, 64),
    "proxy-classical-nopool":  ("pqproxy", "permissive", "ecdsa-p256", CLASSICAL, ECDSA_BACKEND, 0),
    "proxy-hybrid-pool":       ("pqproxy", "permissive", "ecdsa-p256", HYBRID, ECDSA_BACKEND, 64),
    "proxy-hybrid-nopool":     ("pqproxy", "permissive", "ecdsa-p256", HYBRID, ECDSA_BACKEND, 0),
    "proxy-hybrid-strict-pool": ("pqproxy", "strict", "ecdsa-p256", HYBRID, ECDSA_BACKEND, 64),
    "proxy-hybrid-pool-rsa":   ("pqproxy", "permissive", "rsa-2048", HYBRID, ECDSA_BACKEND, 64),
    "proxy-hybrid-pool-mldsa44": ("pqproxy", "permissive", "mldsa44", HYBRID, ECDSA_BACKEND, 64),
    "proxy-hybrid-pool-mldsa65": ("pqproxy", "permissive", "mldsa65", HYBRID, ECDSA_BACKEND, 64),
    "nginx-hybrid-pool":       ("nginx", "permissive", "ecdsa-p256", HYBRID, ECDSA_BACKEND, 64),
    "direct-rsa-backend":      ("direct", None, None, CLASSICAL, RSA_BACKEND, None),
    "proxy-hybrid-pool-rsa-backend": ("pqproxy", "permissive", "ecdsa-p256", HYBRID, RSA_BACKEND, 64),
}


# ---------------------------------------------------------------- multi-process closed-loop throughput
def _tp_child(groups, ca, port, threads, mode, t_start, t_stop, q):
    ctx = client_ctx(groups, ca)
    lat, errs, lock = [], [0], threading.Lock()

    def worker():
        conn, local, e = None, [], 0
        while time.time() < t_start:
            time.sleep(0.0005)
        while time.time() < t_stop:
            t0 = time.perf_counter()
            try:
                if mode == "new_conn":
                    s, *_ = new_conn_request(ctx, port)
                else:
                    if conn is None:
                        conn = Conn(ctx, port)
                    s, _ = conn.request()
                if s == 200:
                    local.append((time.perf_counter() - t0) * 1e3)
                else:
                    e += 1
            except Exception:  # noqa: BLE001
                e += 1
                if conn:
                    conn.close()
                conn = None
        if conn:
            conn.close()
        with lock:
            lat.extend(local)
            errs[0] += e

    cpu0 = time.process_time()
    ths = [threading.Thread(target=worker) for _ in range(threads)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    q.put((lat, errs[0], time.process_time() - cpu0))


def throughput_mp(groups, ca, port, conc, seconds, mode, server_pids):
    nproc = min(conc, 8)
    per = [conc // nproc + (1 if i < conc % nproc else 0) for i in range(nproc)]
    q = mp.get_context("spawn").Queue()
    t_start = time.time() + 1.5          # let the spawned children import and build contexts
    t_stop = t_start + seconds
    ps = [mp.get_context("spawn").Process(target=_tp_child, args=(groups, str(ca), port, n, mode, t_start, t_stop, q))
          for n in per]
    for p in ps:
        p.start()
    srv = [psutil.Process(x) for x in server_pids]
    while time.time() < t_start:
        time.sleep(0.01)
    for s in srv:
        s.cpu_percent(None)
    cpu_samples, rss = [], []
    while time.time() < t_stop:
        time.sleep(0.25)
        try:
            cpu_samples.append(sum(s.cpu_percent(None) for s in srv))
            rss.append(sum(s.memory_info().rss for s in srv) / 2**20)
        except psutil.NoSuchProcess:
            pass
    res = [q.get(timeout=60) for _ in ps]
    for p in ps:
        p.join(10)
    lat = [x for r in res for x in r[0]]
    return {"concurrency": conc, "mode": mode, "seconds": seconds, "client_processes": nproc,
            "requests": len(lat), "errors": sum(r[1] for r in res), "rps": len(lat) / seconds,
            "latency_ms": summary(lat),
            "server_cpu_percent_mean": st.mean(cpu_samples) if cpu_samples else None,
            "server_rss_mb_max": max(rss) if rss else None,
            "client_cpu_percent": 100 * sum(r[2] for r in res) / seconds}


# ---------------------------------------------------------------- per-configuration setup
def start_config(label, run_idx):
    kind, mode, cert, groups, bport, pool = CONFIGS[label]
    if kind == "direct":
        ca = CERTS / "legacy" / "ca.crt"
        return {"port": bport, "ca": ca, "pids": [BACKENDS[bport].pid], "stop": lambda: None}
    if kind == "pqproxy":
        cfg = write_config(LAB / "campaign" / f"{label}.json", mode=mode, cert_algs=(cert,), port=PROXY_PORT,
                           mgmt_port=PROXY_PORT + 1, backend_port=bport,
                           session_log=f"logs/campaign_{label}.jsonl",
                           extra={"max_connections": 256, "http": {"max_requests_per_connection": 1000000},
                                  "backend": {"pool_size": pool}})
        p = start_proxy(cfg, port=PROXY_PORT, management=False)
        return {"port": PROXY_PORT, "ca": CERTS / cert / "ca.crt", "pids": [p.pid], "stop": lambda: stop(p)}
    # nginx comparator (same template as E3; Permissive-equivalent; upstream keepalive = pooling)
    import terminators as T
    T.BACKEND_PORT = bport
    T.PORTS["nginx"] = PROXY_PORT + 10
    t = T.Terminator("nginx", "permissive", cert=cert, tag="_campaign", global_extra="error")
    t.start()
    workers = [c.pid for c in psutil.Process(t.proc.pid).children()]
    return {"port": t.port, "ca": CERTS / cert / "ca.crt", "pids": [t.proc.pid] + workers, "stop": t.stop,
            "nginx_worker_processes": len(workers)}


def machine_state():
    def sh(*cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception as e:  # noqa: BLE001
            return f"unavailable: {e}"
    return {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "loadavg": os.getloadavg(),
            "thermal": sh("pmset", "-g", "therm"), "power": sh("pmset", "-g", "ps").splitlines()[:1],
            "process_count": len(psutil.pids()), "cpu_percent_1s": psutil.cpu_percent(1.0)}


BACKENDS: dict = {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--start", type=int, default=0, help="first run index (resume)")
    ap.add_argument("--seed", type=int, default=20261226)
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--n-keepalive", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=30)
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--concurrency", default="1,32")
    ap.add_argument("--cooldown", type=float, default=2.0)
    ap.add_argument("--only", default="")
    ap.add_argument("--tag", default="main")
    a = ap.parse_args()
    labels = [l for l in CONFIGS if not a.only or l in a.only.split(",")]
    concs = [int(x) for x in a.concurrency.split(",")]
    outdir = ROOT / "results" / "r2" / "campaign" / a.tag
    outdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(a.seed)
    orders = [rng.sample(labels, len(labels)) for _ in range(a.runs)]
    manifest = {"experiment": "E4 campaign", "seed": a.seed, "orders": orders, "configs": CONFIGS,
                "method": {"n": a.n, "n_keepalive": a.n_keepalive, "warmup": a.warmup, "seconds": a.seconds,
                           "concurrency": concs, "cooldown_s": a.cooldown, "response_bytes": 1024,
                           "transport": "loopback"},
                "platform": {"python": sys.version, "openssl": ssl.OPENSSL_VERSION, "machine": platform.machine(),
                             "macos": platform.mac_ver()[0], "cpu_count": os.cpu_count(),
                             "nginx": subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr.strip()}}
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    BACKENDS[ECDSA_BACKEND] = start_backend(port=ECDSA_BACKEND, cert="backend-ecdsa")
    BACKENDS[RSA_BACKEND] = start_backend(port=RSA_BACKEND, cert="backend")
    try:
        for r in range(a.start, a.runs):
            run = {"run": r, "order": orders[r], "state_before": machine_state(), "results": {}}
            t_run = time.time()
            for label in orders[r]:
                h = start_config(label, r)
                try:
                    groups = CONFIGS[label][3]
                    ctx = client_ctx(groups, h["ca"])
                    rec = {"new_connection": latency_new(ctx, h["port"], a.n, a.warmup),
                           "keepalive": latency_keepalive(ctx, h["port"], a.n_keepalive, a.warmup),
                           "throughput": [throughput_mp(groups, h["ca"], h["port"], c, a.seconds, m, h["pids"])
                                          for m in ("new_conn", "keepalive") for c in concs]}
                    if "nginx_worker_processes" in h:
                        rec["nginx_worker_processes"] = h["nginx_worker_processes"]
                    run["results"][label] = rec
                    tp = {f"{t['mode']}@{t['concurrency']}": round(t["rps"]) for t in rec["throughput"]}
                    print(f"run {r:2d} {label:30s} new p50={rec['new_connection']['total']['p50']:.3f} ms "
                          f"ka p50={rec['keepalive']['p50']:.3f} ms {tp} "
                          f"err={sum(t['errors'] for t in rec['throughput'])}", flush=True)
                finally:
                    h["stop"]()
                time.sleep(a.cooldown)
            run["state_after"] = machine_state()
            run["seconds"] = time.time() - t_run
            (outdir / f"run_{r:02d}.json").write_text(json.dumps(run, indent=1))
            print(f"run {r} done in {run['seconds']:.0f} s", flush=True)
    finally:
        stop(*BACKENDS.values())


if __name__ == "__main__":
    main()

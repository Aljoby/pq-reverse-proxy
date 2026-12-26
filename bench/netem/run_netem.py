"""Experiment E5: handshake and first-response time under emulated path conditions (R6-7).

Run as root inside a Linux VM, from a writable copy of the repository:

    sudo PY=$(uv python find 3.15) $PY bench/netem/run_netem.py

Topology and shaping: see netns.sh. The backend and one proxy per server-certificate variant run
for the whole experiment (proxy namespace); for every cell (RTT, loss[, rate]) the client namespace
runs bench/netem/client.py, which interleaves all configurations in a fresh random order per round.
Cells are executed in a seeded random order. Every cell is written to its own JSON file as soon as
it finishes; an existing cell file is not re-run (resume after interruption).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import random
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CERTS = ROOT / "lab" / "certs"
NETNS = ROOT / "bench" / "netem" / "netns.sh"
PY = os.environ.get("PY", sys.executable)
SEED = 20261227

# Server-certificate variants (one proxy each) and client configurations.
CERT_VARIANTS = {   # label: (alg, chain)
    "ecdsa-leaf": ("ecdsa-p256", False), "ecdsa-chain": ("ecdsa-p256", True),
    "mldsa44-leaf": ("mldsa44", False), "mldsa44-chain": ("mldsa44", True),
    "mldsa65-leaf": ("mldsa65", False), "mldsa65-chain": ("mldsa65", True),
    "mldsa87-leaf": ("mldsa87", False), "mldsa87-chain": ("mldsa87", True),
}
GROUPS = {"x25519": "X25519", "hybrid": "X25519MLKEM768:X25519",
          "hybrid-hrr": "X25519:X25519MLKEM768"}      # OpenSSL sends a key share for the first group only
CONFIGS = [  # (label, group key, cert variant)
    ("x25519/ecdsa-leaf", "x25519", "ecdsa-leaf"), ("x25519/ecdsa-chain", "x25519", "ecdsa-chain"),
    ("hybrid/ecdsa-leaf", "hybrid", "ecdsa-leaf"), ("hybrid/ecdsa-chain", "hybrid", "ecdsa-chain"),
    ("hybrid-hrr/ecdsa-leaf", "hybrid-hrr", "ecdsa-leaf"), ("hybrid-hrr/ecdsa-chain", "hybrid-hrr", "ecdsa-chain"),
    ("hybrid/mldsa44-leaf", "hybrid", "mldsa44-leaf"), ("hybrid/mldsa44-chain", "hybrid", "mldsa44-chain"),
    ("hybrid/mldsa65-leaf", "hybrid", "mldsa65-leaf"), ("hybrid/mldsa65-chain", "hybrid", "mldsa65-chain"),
    ("hybrid/mldsa87-leaf", "hybrid", "mldsa87-leaf"), ("hybrid/mldsa87-chain", "hybrid", "mldsa87-chain"),
]
RTTS = [1, 20, 50, 100, 200]
LOSSES = [0, 0.5, 1, 2, 5]
EXTRA_CELLS = [(50, 0, "10mbit")]
BASE_PORT = 9800


def sh(*args, check=True, **kw):
    return subprocess.run(list(args), check=check, capture_output=True, text=True, **kw)


def ns(name, *args, **kw):
    return sh("ip", "netns", "exec", name, *args, **kw)


def wait_listen(nsname, port, timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        if f":{port} " in ns(nsname, "ss", "-ltnH").stdout:
            return
        time.sleep(0.2)
    raise TimeoutError(f"{nsname}:{port} not listening")


def proxy_config(label, alg, chain, port) -> Path:
    L = CERTS / "legacy"
    cert = {"cert": str(CERTS / alg / ("chain-fullchain.crt" if chain else "server.crt")),
            "key": str(CERTS / alg / ("chain-leaf.key" if chain else "server.key"))}
    cfg = {"version": 3, "revision": 1, "workers": 1,
           "listen": {"host": "10.10.1.2", "port": port},
           "external_tls": {"certificates": [cert], "min_tls_version": "TLSv1.3"},
           "enforcement": {"mode": "permissive"},
           "backend": {"url": "https://10.10.2.2:9443", "verify": True, "ca_file": str(L / "ca.crt"),
                       "check_hostname": True, "server_hostname": "localhost"},
           "management": {"enabled": False},
           "logging": {"session_log": f"logs/netem_{label}.jsonl", "audit_log": "logs/netem_audit.jsonl"}}
    p = ROOT / "lab" / "netem" / f"{label}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cfg, indent=2))
    return p


def pcap_cell(out: Path, client_cfgs, rtt=50, loss=0, n=3):
    """Capture n connections per configuration at one loss-free cell and count, per connection, the
    server->client data segments and the client-observed flights before the client's Finished."""
    sh("bash", str(NETNS), "shape", str(rtt), str(loss))
    pcap = out / f"pcap_rtt{rtt}_loss{loss}.pcap"
    cap = subprocess.Popen(["ip", "netns", "exec", "prx", "tcpdump", "-i", "veth-p", "-s", "128", "-w", str(pcap),
                            "tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    by_port = {}
    for c in client_cfgs:
        r = ns("cli", PY, str(ROOT / "bench" / "netem" / "client.py"), "--configs", json.dumps([c]), "-n", str(n),
               "--warmup", "0", "--seed", "1")
        by_port.setdefault(c["port"], []).append(c["label"])
        time.sleep(0.5)
    time.sleep(1.0)
    cap.terminate(); cap.wait(5)
    txt = sh("tcpdump", "-nn", "-tt", "-r", str(pcap)).stdout.splitlines()
    conns: dict = {}
    for line in txt:
        # 1798.1 IP 10.10.1.2.9800 > 10.10.1.1.40000: Flags [P.], seq 1:1449, ack 518, win 63, options [...], length 1448
        try:
            t = float(line.split()[0]); src, dst = line.split()[2], line.split()[4].rstrip(":")
            length = int(line.rsplit("length", 1)[1].split()[0]) if "length" in line else 0
        except (ValueError, IndexError):
            continue
        sport, dport = int(src.rsplit(".", 1)[1]), int(dst.rsplit(".", 1)[1])
        if sport >= BASE_PORT and sport < BASE_PORT + 100:
            key, direction = (sport, dport), "s2c"
        elif dport >= BASE_PORT and dport < BASE_PORT + 100:
            key, direction = (dport, sport), "c2s"
        else:
            continue
        conns.setdefault(key, []).append((t, direction, length))
    rows = []
    order = [c["label"] for c in client_cfgs for _ in range(n)]     # client runs configs sequentially
    for ci, ((sport, cport), pk) in enumerate(sorted(conns.items(), key=lambda kv: kv[1][0][0])):
        data = [(t, d, l) for t, d, l in pk if l > 0]
        c2s = [i for i, (t, d, l) in enumerate(data) if d == "c2s"]
        if len(c2s) < 2:
            rows.append({"label": order[ci] if ci < len(order) else None, "incomplete": True})
            continue
        # server flight = server data segments after the ClientHello and before the client's next data
        # (its Finished, or a second ClientHello after HelloRetryRequest)
        first, second = c2s[0], c2s[1]
        seg = [data[i] for i in range(first + 1, second) if data[i][1] == "s2c"]
        # bursts: groups of server segments separated by a gap > rtt/2
        bursts, last = 0, None
        for t, _, _ in seg:
            if last is None or t - last > rtt / 2000:
                bursts += 1
            last = t
        rows.append({"label": order[ci] if ci < len(order) else None, "server_port": sport,
                     "server_segments": len(seg),
                     "server_bytes": sum(l for _, _, l in seg), "server_bursts": bursts,
                     "max_segment": max((l for _, _, l in seg), default=0)})
    (out / f"pcap_rtt{rtt}_loss{loss}_segments.json").write_text(json.dumps(rows, indent=2))
    return rows


MIXED_CONFIGS = ["x25519/ecdsa-leaf", "hybrid/ecdsa-leaf", "hybrid/mldsa44-leaf", "hybrid/mldsa44-chain"]
MIXED_CELL = (50, 0.5)


def run_mixed(out: Path, client_cfgs, a):
    """Mixed workload (bench/netem/mixed.py) at one path condition; every (configuration, rate,
    repetition) is a separate client run, executed in a seeded random order. The arrival schedule
    depends only on (rate, repetition), so all configurations see identical workloads."""
    md = out / "mixed"
    md.mkdir(exist_ok=True)
    sh("bash", str(NETNS), "shape", str(MIXED_CELL[0]), str(MIXED_CELL[1]))
    by = {c["label"]: c for c in client_cfgs}
    rates = [float(x) for x in a.mixed_rates.split(",")]
    runs = [(lab, r, k) for lab in MIXED_CONFIGS for r in rates for k in range(a.mixed_reps)]
    random.Random(SEED + 7).shuffle(runs)
    for lab, rate, k in runs:
        f = md / f"{lab.replace('/', '_')}_r{rate:g}_rep{k}.json"
        if f.exists():
            continue
        c = by[lab]
        t0 = time.time()
        r = ns("cli", PY, str(ROOT / "bench" / "netem" / "mixed.py"), "--port", str(c["port"]), "--groups", c["groups"],
               "--ca", c["ca"], "--rate", f"{rate:g}", "--duration", f"{a.mixed_duration:g}",
               "--seed", str(SEED + 100 * k + int(rate)), check=False)
        if r.returncode:
            raise RuntimeError(f"mixed client failed ({lab}, {rate}): {r.stderr[-800:]}")
        d = json.loads(r.stdout)
        d.update({"config": lab, "rep": k, "cell": {"rtt_ms": MIXED_CELL[0], "loss_pct": MIXED_CELL[1]},
                  "qdisc": sh("bash", str(NETNS), "show").stdout})
        f.write_text(json.dumps(d))
        errs = sum(1 for x in d["results"] if "error" in x)
        print(f"mixed {lab:24s} rate={rate:5g} rep={k} {time.time() - t0:6.1f}s n={len(d['results'])} "
              f"errors={errs} unfinished={d['unfinished']}", flush=True)


def environment() -> dict:
    def cat(p):
        try:
            return Path(p).read_text().strip()
        except OSError:
            return None
    env = {"kernel": platform.release(), "os": cat("/etc/os-release"), "python": sys.version,
           "openssl": __import__("ssl").OPENSSL_VERSION, "nproc": os.cpu_count(),
           "date": time.strftime("%Y-%m-%d %H:%M:%S %z")}
    for k in ["net.ipv4.tcp_congestion_control", "net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_no_metrics_save",
              "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem", "net.ipv4.tcp_early_retrans", "net.ipv4.tcp_sack",
              "net.ipv4.tcp_syn_retries", "net.ipv4.tcp_frto", "net.core.default_qdisc"]:
        env[k] = {n: ns(n, "sysctl", "-n", k, check=False).stdout.strip() for n in ("cli", "prx")}
    env["routes"] = {n: ns(n, "ip", "route", "show").stdout for n in ("cli", "prx")}   # no initcwnd/initrwnd -> kernel default (10 segments)
    env["links"] = {n: ns(n, "ip", "-d", "link", "show").stdout for n in ("cli", "prx")}
    env["offloads"] = {"cli/veth-c": ns("cli", "ethtool", "-k", "veth-c", check=False).stdout,
                       "prx/veth-p": ns("prx", "ethtool", "-k", "veth-p", check=False).stdout}
    return env


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "results" / "r2" / "netem"))
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--n-slow", type=int, default=100, help="N when RTT >= 100 ms")
    ap.add_argument("--rtts", default=",".join(map(str, RTTS)))
    ap.add_argument("--losses", default=",".join(map(str, LOSSES)))
    ap.add_argument("--no-extra", action="store_true")
    ap.add_argument("--pcap-only", action="store_true")
    ap.add_argument("--mixed-only", action="store_true", help="run only the mixed workload (after the grid)")
    ap.add_argument("--mixed-rates", default="20,50,100")
    ap.add_argument("--mixed-reps", type=int, default=3)
    ap.add_argument("--mixed-duration", type=float, default=60)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (ROOT / "logs").mkdir(exist_ok=True)

    sh("bash", str(NETNS), "teardown", check=False)
    sh("bash", str(NETNS), "setup")
    procs = []
    try:
        L = CERTS / "legacy"
        procs.append(subprocess.Popen(["ip", "netns", "exec", "be", PY, "-m", "pqproxy.legacy_backend", "--host", "10.10.2.2",
                                       "--port", "9443", "--cert", str(L / "backend.crt"), "--key", str(L / "backend.key")],
                                      cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_listen("be", 9443)
        ports = {}
        for i, (label, (alg, chain)) in enumerate(CERT_VARIANTS.items()):
            port = BASE_PORT + i
            cfg = proxy_config(label, alg, chain, port)
            procs.append(subprocess.Popen(["ip", "netns", "exec", "prx", PY, "-m", "pqproxy", "run", "-c", str(cfg),
                                           "--no-management"], cwd=ROOT, stdout=subprocess.DEVNULL,
                                          stderr=open(ROOT / "logs" / f"netem_{label}.stderr", "w"),
                                          env=dict(os.environ, PYTHONPATH=str(ROOT))))
            wait_listen("prx", port)
            ports[label] = port
        client_cfgs = [{"label": lab, "port": ports[cv], "groups": GROUPS[g],
                        "ca": str(CERTS / CERT_VARIANTS[cv][0] / "ca.crt")} for lab, g, cv in CONFIGS]
        envdir = out / "mixed" if a.mixed_only else out
        envdir.mkdir(parents=True, exist_ok=True)
        (envdir / "environment.json").write_text(json.dumps(environment(), indent=2))
        (envdir / "configs.json").write_text(json.dumps({"configs": CONFIGS, "groups": GROUPS,
                                                      "cert_variants": CERT_VARIANTS, "client": client_cfgs}, indent=2))

        if a.mixed_only:
            run_mixed(out, client_cfgs, a)
            return
        rows = pcap_cell(out, client_cfgs)
        print("pcap:", json.dumps(rows)[:300], flush=True)
        if a.pcap_only:
            return
        cells = [(float(r), float(l), None) for r in a.rtts.split(",") for l in a.losses.split(",")]
        if not a.no_extra:
            cells += [(float(r), float(l), rate) for r, l, rate in EXTRA_CELLS]
        random.Random(SEED).shuffle(cells)
        for idx, (rtt, loss, rate) in enumerate(cells):
            name = f"cell_rtt{rtt:g}_loss{loss:g}" + (f"_{rate}" if rate else "")
            f = out / f"{name}.json"
            if f.exists():
                print(f"skip {name} (exists)", flush=True)
                continue
            sh("bash", str(NETNS), "shape", f"{rtt:g}", f"{loss:g}", *( [rate] if rate else [] ))
            qdisc = sh("bash", str(NETNS), "show").stdout
            n = a.n_slow if rtt >= 100 else a.n
            seed = SEED + 1000 + idx
            t0 = time.time()
            r = ns("cli", PY, str(ROOT / "bench" / "netem" / "client.py"), "--configs", json.dumps(client_cfgs),
                   "-n", str(n), "--seed", str(seed), check=False)
            if r.returncode:
                raise RuntimeError(f"client failed in {name}: {r.stderr[-800:]}")
            data = json.loads(r.stdout)
            data.update({"cell": {"rtt_ms": rtt, "loss_pct": loss, "rate": rate}, "qdisc": qdisc,
                         "order_index": idx, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0))})
            f.write_text(json.dumps(data))
            errs = sum(1 for v in data["raw"].values() for x in v if "error" in x)
            print(f"{name:32s} n={n} {time.time() - t0:7.1f}s errors={errs}", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        sh("bash", str(NETNS), "teardown", check=False)


if __name__ == "__main__":
    main()

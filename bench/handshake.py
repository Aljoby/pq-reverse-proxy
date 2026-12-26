"""TLS 1.3 handshake benchmark *through the proxy's external interface*.

For each (key-exchange group, server-certificate algorithm) configuration the
proxy is restarted with that certificate and N fresh TCP+TLS handshakes are
performed after W warm-up handshakes. The client drives the handshake through
an ssl.MemoryBIO so that exact byte counts on the wire are known:

  clienthello_bytes   first client flight (ClientHello, incl. key shares)
  server_flight_bytes everything the server sent before the handshake completed
                      (ServerHello, EncryptedExtensions, Certificate,
                      CertificateVerify, Finished; plus HRR if any)
  round_trips         number of client waits for server data (2 => HRR)

We also record the proxy process's CPU time per handshake (psutil), which is
the server-side cost that actually scales with connection rate. In TLS 1.3
server authentication the *server signs* (CertificateVerify) and the *client
verifies*, so the proxy pays signing time, not verification time.
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import statistics as st
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psutil  # noqa: E402
from lab import CERTS, LAB, ROOT, start_backend, start_proxy, stop, write_config  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p * (len(xs) - 1) + 0.5))]


def summary(xs):
    return {"n": len(xs), "mean": st.mean(xs), "sd": st.stdev(xs), "median": st.median(xs),
            "p95": pct(xs, .95), "p99": pct(xs, .99), "min": min(xs), "max": max(xs)}


def handshake_once(ctx: ssl.SSLContext, port: int) -> dict:
    sock = socket.create_connection(("127.0.0.1", port), 10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname="localhost")
    sent = recv = rtt = 0
    ch = None
    t0 = time.perf_counter()
    while True:
        try:
            obj.do_handshake()
            break
        except ssl.SSLWantReadError:
            data = out.read()
            if data:
                if ch is None:
                    ch = len(data)
                sock.sendall(data)
                sent += len(data)
                rtt += 1
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("server closed during handshake")
            recv += len(chunk)
            inc.write(chunk)
    fin = out.read()
    if fin:
        sock.sendall(fin)
        sent += len(fin)
    t1 = time.perf_counter()
    info = {"ms": (t1 - t0) * 1e3, "clienthello_bytes": ch, "client_bytes": sent,
            "server_flight_bytes": recv, "round_trips": rtt, "group": obj.group(),
            "server_sigalg": obj.server_sigalg() if hasattr(obj, "server_sigalg") else None}
    sock.close()
    return info


def client_ctx(groups: str, ca: Path | None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if ca:
        ctx.load_verify_locations(str(ca))
        ctx.check_hostname = True
    else:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_groups(groups)
    return ctx


def run_config(label, cert_alg, client_groups, n, warmup, port, mode="permissive", chain=False):
    cfg = write_config(LAB / f"hs_{label}.json", mode=mode, cert_algs=(cert_alg,), port=port,
                       mgmt_port=port + 1, session_log=f"logs/hs_{label}.jsonl")
    if chain:   # serve leaf + intermediate (root -> intermediate -> leaf), as a real deployment would
        c = json.loads(Path(cfg).read_text())
        c["external_tls"]["certificates"] = [{"cert": str(CERTS / cert_alg / "chain-fullchain.crt"),
                                               "key": str(CERTS / cert_alg / "chain-leaf.key")}]
        Path(cfg).write_text(json.dumps(c, indent=2))
    p = start_proxy(cfg, port=port, management=False)
    proc = psutil.Process(p.pid)
    try:
        ctx = client_ctx(client_groups, CERTS / cert_alg / "ca.crt")
        for _ in range(warmup):
            handshake_once(ctx, port)
        cpu0 = sum(proc.cpu_times()[:2])
        rs = [handshake_once(ctx, port) for _ in range(n)]
        time.sleep(0.2)
        cpu1 = sum(proc.cpu_times()[:2])
    finally:
        stop(p)
    first = rs[0]
    return {"label": label, "cert_alg": cert_alg, "client_groups": client_groups, "mode": mode, "chain": chain,
            "negotiated_group": first["group"], "server_sigalg": first["server_sigalg"],
            "latency_ms": summary([r["ms"] for r in rs]),
            "proxy_cpu_ms_per_handshake": (cpu1 - cpu0) * 1e3 / n,
            "clienthello_bytes": first["clienthello_bytes"],
            "server_flight_bytes": st.median(r["server_flight_bytes"] for r in rs),
            "round_trips": first["round_trips"],
            "leaf_der_bytes": (CERTS / cert_alg / "server.der").stat().st_size,
            "intermediate_der_bytes": (CERTS / cert_alg / "int.der").stat().st_size if chain else 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--warmup", type=int, default=30)
    ap.add_argument("--port", type=int, default=18443)
    ap.add_argument("--out", default=str(ROOT / "results" / "handshake.json"))
    a = ap.parse_args()
    b = start_backend()
    results = []
    group_sweep = [("x25519", "*X25519"), ("secp256r1", "*secp256r1"),
                   ("X25519MLKEM768", "*X25519MLKEM768:*X25519"),
                   ("X25519MLKEM768-HRR", "*X25519:X25519MLKEM768"),
                   ("SecP256r1MLKEM768", "*SecP256r1MLKEM768"),
                   ("SecP384r1MLKEM1024", "*SecP384r1MLKEM1024")]
    # SLH-DSA has no TLS 1.3 SignatureScheme codepoint in OpenSSL 3.5, so it cannot be
    # used as a TLS server certificate; it is evaluated at primitive level only.
    cert_sweep = ["ecdsa-p256", "ed25519", "rsa-2048", "mldsa44", "mldsa65", "mldsa87"]
    try:
        for lab, grp in group_sweep:
            r = run_config(f"grp_{lab}", "ecdsa-p256", grp, a.n, a.warmup, a.port)
            r["sweep"] = "group"
            results.append(r)
            print(f"{r['label']:28s} {r['negotiated_group']:20s} p50={r['latency_ms']['median']:.3f}ms "
                  f"cpu={r['proxy_cpu_ms_per_handshake']:.3f}ms CH={r['clienthello_bytes']}B "
                  f"SF={r['server_flight_bytes']}B rt={r['round_trips']}", flush=True)
        for alg in cert_sweep:
            r = run_config(f"cert_{alg}", alg, "*X25519MLKEM768:*X25519", a.n if not alg.startswith("slh") else max(60, a.n // 5),
                           a.warmup // 2 if alg.startswith("slh") else a.warmup, a.port)
            r["sweep"] = "certificate"
            results.append(r)
            print(f"{r['label']:28s} {r['server_sigalg']:24s} p50={r['latency_ms']['median']:.3f}ms "
                  f"cpu={r['proxy_cpu_ms_per_handshake']:.3f}ms SF={r['server_flight_bytes']}B", flush=True)
        for alg in ["ecdsa-p256", "rsa-2048", "mldsa44", "mldsa65", "mldsa87"]:
            r = run_config(f"chain_{alg}", alg, "*X25519MLKEM768:*X25519", a.n, a.warmup, a.port, chain=True)
            r["sweep"] = "chain"
            results.append(r)
            print(f"{r['label']:28s} {r['server_sigalg']:24s} p50={r['latency_ms']['median']:.3f}ms "
                  f"cpu={r['proxy_cpu_ms_per_handshake']:.3f}ms SF={r['server_flight_bytes']}B", flush=True)
        r = run_config("strict_X25519MLKEM768", "ecdsa-p256", "*X25519MLKEM768:*X25519", a.n, a.warmup, a.port, mode="strict")
        r["sweep"] = "mode"
        results.append(r)
        print(f"{r['label']:28s} p50={r['latency_ms']['median']:.3f}ms cpu={r['proxy_cpu_ms_per_handshake']:.3f}ms")
    finally:
        stop(b)
    Path(a.out).write_text(json.dumps({"method": {"n": a.n, "warmup": a.warmup, "transport": "loopback"},
                                       "results": results}, indent=2))
    print("wrote", a.out)


if __name__ == "__main__":
    main()

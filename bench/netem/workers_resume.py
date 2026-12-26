"""Resumption across worker processes on Linux (completes case c2 of bench/resumption.py, which on
macOS could not be measured because the kernel delivered every connection to one worker).

A proxy with --workers 4 shares its listening port via SO_REUSEPORT. One full handshake yields a
ticket; the client then makes N resumption attempts with that same ticket, each on a new connection.
For every attempt we record whether it was resumed and which worker process served it (from the
session log). Output: results/r2/netem/workers_resume.json (or --out).
"""
from __future__ import annotations

import argparse
import json
import platform
import socket
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab import CERTS, LAB, start_backend, start_proxy, stop, write_config  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def connect(ctx, port, session=None):
    s = socket.create_connection(("127.0.0.1", port), 10)
    t = ctx.wrap_socket(s, server_hostname="localhost", session=session)
    t.sendall(b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    while t.recv(65536):
        pass
    reused, sess = bool(t.session_reused), t.session
    t.close()
    return reused, sess


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("-n", type=int, default=200)
    ap.add_argument("--port", type=int, default=8943)
    ap.add_argument("--out", default=str(ROOT / "results" / "r2" / "netem" / "workers_resume.json"))
    a = ap.parse_args()
    log = "logs/workers_resume.jsonl"                      # relative paths resolve against the config's folder
    logf = LAB / log
    logf.parent.mkdir(parents=True, exist_ok=True)
    logf.unlink(missing_ok=True)
    b = start_backend(port=9443)
    cfg = write_config(LAB / "workers_resume.json", port=a.port, mgmt_port=a.port + 1, session_log=log,
                       workers=a.workers)
    p = start_proxy(cfg, port=a.port, management=False)
    try:
        time.sleep(2.0)                                   # let every worker bind
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(CERTS / "ecdsa-p256" / "ca.crt")
        ctx.set_groups("X25519MLKEM768:X25519")
        _, ticket = connect(ctx, a.port)
        attempts = [connect(ctx, a.port, ticket)[0] for _ in range(a.n)]
        time.sleep(0.5)
        recs = [json.loads(l) for l in logf.read_text().splitlines()]
    finally:
        stop(p, b)
    # Use the server-side records only (no matching by order: four processes share the log file,
    # and the readiness probe of start_proxy also leaves a record). The issuing handshake is the
    # served connection without a PSK offer; every attempt is a served connection with one.
    served = sorted((r for r in recs if r.get("outcome") == "served"), key=lambda r: r["ts"])
    full = [r for r in served if not r.get("psk_offered")]
    tries = [r for r in served if r.get("psk_offered")]
    pid = lambda r: r["conn"].split("-")[0]
    issuer = pid(full[0]) if len(full) == 1 else None
    out = {"platform": platform.platform(), "python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION,
           "workers": a.workers, "attempts": a.n, "resumed_client_side": sum(attempts),
           "server_records": {"served": len(served), "full_without_psk": len(full), "with_psk": len(tries),
                              "other": len(recs) - len(served)},
           "issuing_pid": issuer,
           "resumed_server_side": sum(1 for r in tries if r.get("resumed")),
           "attempts_on_issuing_worker": sum(1 for r in tries if pid(r) == issuer),
           "resumed_on_issuing_worker": sum(1 for r in tries if r.get("resumed") and pid(r) == issuer),
           "attempts_on_other_workers": sum(1 for r in tries if pid(r) != issuer),
           "resumed_on_other_workers": sum(1 for r in tries if r.get("resumed") and pid(r) != issuer),
           "per_pid": {q: {"attempts": sum(1 for r in tries if pid(r) == q),
                           "resumed": sum(1 for r in tries if r.get("resumed") and pid(r) == q)}
                       for q in sorted({pid(r) for r in served})}}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()

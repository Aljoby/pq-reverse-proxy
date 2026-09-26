"""Shared helpers for tests and benchmarks: spawn the legacy backend and the
proxy as separate processes, and TLS client profiles that emulate the client
populations of the PQC transition."""
from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
CERTS = LAB / "certs"
PY = sys.executable

# Client profiles. OpenSSL 3.5 group-list syntax: '*' = send a key share.
PROFILES = {
    # Chrome >= 131 / Firefox >= 132 style: hybrid + X25519 key shares
    "pqc_browser": {"groups": "*X25519MLKEM768:*X25519:secp256r1", "max": "TLSv1.3"},
    # Supports ML-KEM but sends only a classical key share -> needs HelloRetryRequest
    "pqc_no_keyshare": {"groups": "*X25519:X25519MLKEM768:secp256r1", "max": "TLSv1.3"},
    # Up-to-date TLS 1.3 client without PQC
    "classical_tls13": {"groups": "*X25519:secp256r1", "max": "TLSv1.3"},
    # Legacy TLS 1.2-only client
    "classical_tls12": {"groups": "X25519:secp256r1", "max": "TLSv1.2"},
    # Pure ML-KEM (no classical component)
    "mlkem_pure": {"groups": "*MLKEM768", "max": "TLSv1.3"},
}


def client_context(profile: str, ca_file: str | None = None, sigalgs: str | None = None) -> ssl.SSLContext:
    p = PROFILES[profile]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ca_file:
        ctx.load_verify_locations(ca_file)
        ctx.check_hostname = True
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = getattr(ssl.TLSVersion, p["max"].replace("v1.", "v1_"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_groups(p["groups"])
    if sigalgs:
        ctx.set_client_sigalgs(sigalgs)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def wait_port(port: int, host="127.0.0.1", timeout=20.0):
    t = time.time()
    while time.time() - t < timeout:
        try:
            socket.create_connection((host, port), 0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port {port} not listening")


def start_backend(port=9443, mtls=False, cert="backend"):
    L = CERTS / "legacy"
    args = [PY, "-m", "pqproxy.legacy_backend", "--port", str(port),
            "--cert", str(L / f"{cert}.crt"), "--key", str(L / f"{cert}.key")]
    if mtls:
        args += ["--ca", str(L / "ca.crt"), "--require-client-cert"]
    p = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_port(port)
    return p


def write_config(path: Path, *, mode="permissive", cert_algs=("ecdsa-p256",), port=8443, mgmt_port=8080,
                 backend_port=9443, backend_mtls=False, min_tls="TLSv1.3", token_hash=None,
                 session_log="logs/sessions.jsonl", workers=1, extra=None) -> Path:
    L = CERTS / "legacy"
    cfg = {
        "version": 3, "revision": 1, "workers": workers,
        "listen": {"host": "127.0.0.1", "port": port},
        "external_tls": {
            "certificates": [{"cert": str(CERTS / a / "server.crt"), "key": str(CERTS / a / "server.key")}
                             for a in cert_algs],
            "min_tls_version": min_tls,
        },
        "enforcement": {"mode": mode},
        "backend": {"url": f"https://127.0.0.1:{backend_port}", "verify": True, "ca_file": str(L / "ca.crt"),
                    "check_hostname": True, "server_hostname": "localhost",
                    "client_cert": str(L / "proxy-client.crt") if backend_mtls else None,
                    "client_key": str(L / "proxy-client.key") if backend_mtls else None},
        "management": {"enabled": True, "host": "127.0.0.1", "port": mgmt_port, "token_sha256": token_hash},
        "logging": {"session_log": session_log, "audit_log": "logs/audit.jsonl"},
    }
    if extra:
        from pqproxy.config import _deep_merge
        cfg = _deep_merge(cfg, extra)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg, indent=2))
    return path


def start_proxy(cfg_path: Path, port=8443, management=True, python=PY, env=None):
    args = [python, "-m", "pqproxy", "run", "-c", str(cfg_path)]
    if not management:
        args.append("--no-management")
    e = dict(os.environ, **(env or {}))
    e["PYTHONPATH"] = str(ROOT)
    p = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=e)
    wait_port(port)
    return p


def stop(*procs):
    for p in procs:
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


def https_request(ctx, port, method="GET", path="/echo", body=b"", host="localhost", headers=None):
    """One request on a fresh connection. Returns dict with tls info and response."""
    s = socket.create_connection(("127.0.0.1", port), 10)
    t0 = time.perf_counter()
    tls = ctx.wrap_socket(s, server_hostname=host)
    t_hs = time.perf_counter()
    h = {"Host": host, "Connection": "close", **(headers or {})}
    if body or method in ("POST", "PUT", "PATCH"):
        h["Content-Length"] = str(len(body))
    req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    tls.sendall(req.encode() + body)
    data = b""
    while True:
        try:
            c = tls.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not c:
            break
        data += c
    t_end = time.perf_counter()
    info = {"group": tls.group(), "version": tls.version(), "cipher": tls.cipher()[0],
            "server_sigalg": tls.server_sigalg() if hasattr(tls, "server_sigalg") else None,
            "handshake_ms": (t_hs - t0) * 1e3, "total_ms": (t_end - t0) * 1e3}
    tls.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head else None
    return {**info, "status": status, "head": head.decode("latin-1"), "body": payload}

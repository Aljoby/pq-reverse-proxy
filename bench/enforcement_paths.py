"""E1 (R2): Strict-mode enforcement per runtime/enforcement path, with packet evidence.

For every proxy interpreter given, the proxy runs in Strict mode and a classical-only
TLS 1.3 client (x25519) connects and *immediately* writes an HTTP request after its
handshake returns, exactly as a browser or curl does. The loopback interface is captured
with tshark; the client writes an NSS key log so that tshark can decrypt the capture.

Per path we record:
  * whether the handshake completed at the client,
  * the client->proxy TLS records after the ServerHello (count, sizes),
  * whether the decrypted capture contains the client's HTTP request line
    (=> application data left the client under classical-only keys),
  * the proxy's session-log record (outcome, enforcement level).

A PQC client is run as a control. Raw output: results/r2/enforcement_paths.json
and the pcaps/keylogs under results/r2/pcap/.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab import LAB, PROFILES, ROOT, client_context, https_request, start_backend, start_proxy, stop, write_config  # noqa: E402

OUT = ROOT / "results" / "r2"
PCAP = OUT / "pcap"
TSHARK = shutil.which("tshark") or "/opt/homebrew/bin/tshark"
REQ = b"GET /echo?secret=HNDL-CANARY HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"


def py_info(py: str) -> dict:
    out = subprocess.run([py, "-c", "import ssl,sys,json;print(json.dumps({'python':sys.version.split()[0],"
                          "'openssl':ssl.OPENSSL_VERSION,'native':hasattr(ssl.SSLSocket,'group') and "
                          "hasattr(ssl.SSLContext,'set_groups')}))"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def client(port: int, groups: str, keylog: Path) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(groups)
    ctx.keylog_filename = str(keylog)
    r = {"groups_offered": groups, "handshake": None, "group": None, "request_sent": False,
         "response_bytes": 0, "error": None}
    s = socket.create_connection(("127.0.0.1", port), 5)
    try:
        t = ctx.wrap_socket(s, server_hostname="localhost")
        r["handshake"], r["group"] = "completed", t.group()
        try:
            t.sendall(REQ)                       # immediately after the handshake, like a real client
            r["request_sent"] = True
            t.settimeout(3)
            while True:
                d = t.recv(65536)
                if not d:
                    break
                r["response_bytes"] += len(d)
        except (ssl.SSLError, OSError) as e:
            r["error"] = f"after handshake: {type(e).__name__}: {e}"[:200]
        t.close()
    except (ssl.SSLError, OSError) as e:
        r["handshake"], r["error"] = "failed", f"{type(e).__name__}: {e}"[:200]
        s.close()
    return r


def analyse(pcap: Path, keylog: Path, port: int) -> dict:
    """Client->proxy TLS records and the decrypted application payload."""
    base = [TSHARK, "-r", str(pcap), "-o", f"tls.keylog_file:{keylog}", "-d", f"tcp.port=={port},tls"]
    fields = subprocess.run(base + ["-Y", f"tls && tcp.dstport=={port}", "-T", "fields",
                                    "-e", "frame.number", "-e", "tls.record.content_type",
                                    "-e", "tls.record.length", "-e", "tls.handshake.type"],
                            capture_output=True, text=True).stdout
    recs = []
    for line in fields.strip().splitlines():
        parts = line.split("\t") + ["", "", "", ""]
        recs.append({"frame": parts[0], "content_types": parts[1], "lengths": parts[2], "hs_types": parts[3]})
    dec = subprocess.run(base + ["-Y", f"tcp.dstport=={port}", "-x"], capture_output=True, text=True).stdout
    http = subprocess.run(base + ["-Y", f"http.request && tcp.dstport=={port}", "-T", "fields",
                                  "-e", "http.request.method", "-e", "http.request.uri"],
                          capture_output=True, text=True).stdout.strip()
    return {"client_to_proxy_tls_frames": recs,
            "decrypted_http_request": http or None,
            "canary_in_decrypted_capture": "HNDL-CANARY" in dec or "HNDL-CANARY" in http}


def matrix(py: str, label: str, port: int, method: str, mode: str) -> dict:
    """Enforcement matrix for the 5 client profiles (Permissive with min TLS 1.2, as in Table 5)."""
    log = f"logs/e1m_{label}_{mode}.jsonl"
    (LAB / log).unlink(missing_ok=True)
    cfg = write_config(LAB / f"e1m_{label}_{mode}.json", mode=mode, port=port, mgmt_port=port + 1, session_log=log,
                       min_tls="TLSv1.2", extra={"enforcement": {"legacy_runtime_method": method,
                                                                 "accept_post_handshake_strict": True}})
    proxy = start_proxy(cfg, port=port, management=False, python=py)
    rows = {}
    try:
        time.sleep(0.3)
        for prof in PROFILES:
            try:
                r = https_request(client_context(prof), port)
                rows[prof] = {"result": "served" if r["status"] == 200 else f"http {r['status']}",
                              "client_group": r["group"], "version": r["version"]}
            except (ssl.SSLError, OSError) as e:
                rows[prof] = {"result": "refused", "error": str(e)[:120]}
    finally:
        time.sleep(0.4)
        stop(proxy)
    p = LAB / log
    recs = [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []
    recs = [r for r in recs if r.get("client_offer") != "unknown"]
    for prof, rec in zip(PROFILES, recs):
        rows[prof]["proxy_log"] = {k: rec.get(k) for k in ("group", "group_source", "pqc_status", "outcome", "reason",
                                                           "enforcement_path", "enforcement_level")}
    return rows


def run_path(py: str, label: str, port: int, method: str, mode="strict") -> dict:
    info = py_info(py)
    log = f"logs/e1_{label}.jsonl"
    (LAB / log).unlink(missing_ok=True)
    cfg = write_config(LAB / f"e1_{label}.json", mode=mode, port=port, mgmt_port=port + 1, session_log=log,
                       extra={"enforcement": {"legacy_runtime_method": method, "accept_post_handshake_strict": True}})
    proxy = start_proxy(cfg, port=port, management=False, python=py)
    res = {"label": label, "runtime": info, "method_requested": method, "mode": mode, "cases": []}
    try:
        time.sleep(0.3)
        for name, groups in (("classical_x25519", "X25519:secp256r1"), ("pqc_control", "X25519MLKEM768:X25519")):
            pc, kl = PCAP / f"{label}_{name}.pcapng", PCAP / f"{label}_{name}.keylog"
            for f in (pc, kl):
                f.unlink(missing_ok=True)
            cap = subprocess.Popen([TSHARK, "-i", "lo0", "-f", f"tcp port {port}", "-w", str(pc), "-q"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            c = client(port, groups, kl)
            time.sleep(1.0)
            cap.terminate()
            cap.wait(5)
            a = analyse(pc, kl, port) if kl.exists() else {"note": "no keylog (handshake did not reach key derivation)"}
            res["cases"].append({"case": name, "client": c, "capture": a, "pcap": str(pc.relative_to(ROOT))})
    finally:
        time.sleep(0.5)
        stop(proxy)
    p = LAB / log
    res["session_log"] = [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []
    res["proxy_stderr_tail"] = (proxy.stderr.read().decode(errors="replace")[-1500:] if proxy.stderr else "")
    res["matrix"] = {m: matrix(py, label, port + 3, method, m) for m in ("permissive", "strict")}
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", action="append", required=True,
                    help="label=python[,method] e.g. native=.venv315/bin/python or ph=python3.13,post-handshake")
    ap.add_argument("--port", type=int, default=8643)
    ap.add_argument("--out", default=str(OUT / "enforcement_paths.json"))
    a = ap.parse_args()
    PCAP.mkdir(parents=True, exist_ok=True)
    b = start_backend(port=9443)
    results = []
    try:
        for i, spec in enumerate(a.path):
            label, rest = spec.split("=", 1)
            py, *m = rest.split(",")
            results.append(run_path(py, label, a.port + 10 * i, m[0] if m else "openssl-conf"))
            r = results[-1]
            for mode, rows in r["matrix"].items():
                print(f"  {label} {mode:10s} " + " | ".join(f"{k}:{v.get('client_group') or v['result']}" for k, v in rows.items()))
            for c in r["cases"]:
                print(f"{label:28s} {c['case']:18s} hs={c['client']['handshake']:9s} group={c['client']['group']} "
                      f"canary_decrypted={c['capture'].get('canary_in_decrypted_capture')} "
                      f"http={c['capture'].get('decrypted_http_request')}")
    finally:
        stop(b)
    Path(a.out).write_text(json.dumps({"experiment": "E1 enforcement paths", "results": results}, indent=2))


if __name__ == "__main__":
    main()

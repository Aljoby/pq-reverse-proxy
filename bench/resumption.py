"""E2 (R2): TLS 1.3 session resumption, tickets and PSK modes across policy transitions.

Clients: OpenSSL s_client (-sess_out/-sess_in), Python ssl (SSLSession), and tlslite-ng for a
client that offers *only* psk_ke (no fresh key exchange), which neither OpenSSL nor Python can
be made to send. Every case records what the client observed and the proxy's session record.

Cases
  f   tickets issued per full handshake (count of NewSessionTicket messages)
  a   ticket from a degraded Permissive session, resumed after a runtime switch to Strict
  b   ticket from a full_pqc session, resumed by a client that now offers only classical groups
      (b1 Permissive, b2 Strict)
  e   psk_ke-only resumption (tlslite-ng), Permissive and Strict
  c1  resumption across a hot reload that does not change the policy
  c2  resumption across worker processes (--workers 4)
  g   0-RTT early data offered with a resumed session
  d   what group()/session log report on resumed handshakes (all cases)
  cost  full vs resumed handshake latency, bytes and proxy CPU (ECDSA-P256 and ML-DSA-44)

Usage: python bench/resumption.py [--proxy-python PY] [--label native-3.15.3]
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psutil  # noqa: E402
from handshake import summary  # noqa: E402
from lab import CERTS, LAB, ROOT, start_backend, start_proxy, stop, wait_port, write_config  # noqa: E402
from pqproxy.config import hash_token  # noqa: E402

OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
TOKEN = "resumption-bench-token"
TMP = LAB / "resumption"


# --------------------------------------------------------------------------- helpers
def api(port, path, method="GET", body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def wait_mode(mport, mode, timeout=25):
    t = time.time()
    while time.time() - t < timeout:
        try:
            if api(mport, "/api/status").get("mode") == mode:
                return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


def s_client(port, groups, sess_in=None, sess_out=None, extra=()):
    args = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost", "-tls1_3",
            "-groups", groups, "-ign_eof", "-msg"]
    if sess_in:
        args += ["-sess_in", str(sess_in)]
    if sess_out:
        args += ["-sess_out", str(sess_out)]
    args += list(extra)
    req = b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    r = subprocess.run(args, input=req, capture_output=True, timeout=20)
    out = (r.stdout + r.stderr).decode(errors="replace")
    neg = [l.split(":", 1)[1].strip() for l in out.splitlines() if "Negotiated TLS1.3 group" in l]
    failed = "Cipher is (NONE)" in out or "handshake failure" in out
    ok = not failed and ("New, TLSv1.3" in out or "Reused, TLSv1.3" in out)
    return {"established": ok,
            "reused": ok and "Reused, TLSv1.3" in out,
            "negotiated_group": (neg[0] if neg else None) if ok else None,
            "tickets_received": out.count("NewSessionTicket"),
            "http_200": "HTTP/1.1 200" in out,
            "early_data": [l.strip() for l in out.splitlines() if "Early data" in l][:1],
            "alert": [l.strip() for l in out.splitlines() if "alert" in l.lower()][:1]}


def last_record(log):
    p = LAB / log
    recs = [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []
    recs = [r for r in recs if r.get("client_offer") != "unknown"]
    if not recs:
        return None
    r = recs[-1]
    return {k: r.get(k) for k in ("group", "group_source", "pqc_status", "outcome", "reason", "resumed",
                                  "psk_mode", "mode", "enforcement_level", "client_offer", "psk_offered",
                                  "psk_modes_offered", "early_data_offered", "conn")}


def tlslite_full_then_resume(port, first_groups, psk_modes, resume_groups, key_shares=None):
    """Full handshake with tlslite-ng, then a resumption offering only `psk_modes`."""
    from tlslite import HandshakeSettings, TLSConnection

    def hs(groups, shares, modes):
        h = HandshakeSettings()
        h.minVersion = h.maxVersion = (3, 4)
        h.eccCurves = list(groups)
        h.keyShares = list(shares)
        h.psk_modes = list(modes)
        return h

    def one(settings, session=None):
        s = socket.create_connection(("127.0.0.1", port), 10)
        c = TLSConnection(s)
        res = {"established": False}
        try:
            c.handshakeClientCert(settings=settings, session=session, serverName="localhost")
            res.update(established=True, resumed=bool(c.resumed))
            c.write(b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            data = b""
            try:
                while True:
                    d = c.read()
                    if not d:
                        break
                    data += d
            except Exception:
                pass
            res["http_200"] = b"HTTP/1.1 200" in data
            sess = c.session
        except Exception as e:  # noqa: BLE001
            res["error"] = f"{type(e).__name__}: {e}"[:160]
            sess = None
        finally:
            try:
                c.close()
            except Exception:
                pass
        return res, sess

    first, sess = one(hs(first_groups, first_groups[:1], ["psk_dhe_ke", "psk_ke"]))
    has_ticket = bool(sess is not None and getattr(sess, "tickets", None))
    if not has_ticket:
        return {"first": first, "resume": {"skipped": "no ticket received"}}
    second, _ = one(hs(resume_groups, key_shares if key_shares is not None else resume_groups[:1], psk_modes), sess)
    return {"first": first, "tickets_in_session": len(sess.tickets), "resume": second}


# --------------------------------------------------------------------------- cost
def py_handshake(ctx, port, session=None):
    sock = socket.create_connection(("127.0.0.1", port), 10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname="localhost", session=session)
    sent = recv = 0
    t0 = time.perf_counter()
    while True:
        try:
            obj.do_handshake()
            break
        except ssl.SSLWantReadError:
            d = out.read()
            if d:
                sock.sendall(d)
                sent += len(d)
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed during handshake")
            recv += len(chunk)
            inc.write(chunk)
    fin = out.read()
    if fin:
        sock.sendall(fin)
        sent += len(fin)
    t1 = time.perf_counter()
    # collect the post-handshake NewSessionTicket(s) so that obj.session carries a ticket
    sock.settimeout(0.2)
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            inc.write(chunk)
            try:
                obj.read(1)
            except ssl.SSLWantReadError:
                pass
            if obj.session is not None and obj.session.has_ticket:
                break
    except (socket.timeout, TimeoutError, ssl.SSLError):
        pass
    r = {"ms": (t1 - t0) * 1e3, "client_bytes": sent, "server_flight_bytes": recv,
         "reused": obj.session_reused, "group": obj.group(), "session": obj.session}
    sock.close()
    return r


def cost(port, cert, n, warmup, python):
    cfg = write_config(LAB / f"res_cost_{cert}.json", cert_algs=(cert,), port=port, mgmt_port=port + 1,
                       session_log=f"logs/res_cost_{cert}.jsonl")
    p = start_proxy(cfg, port=port, management=False, python=python)
    proc = psutil.Process(p.pid)
    out = {}
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(str(CERTS / cert / "ca.crt"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_groups("*X25519MLKEM768:*X25519")
        for kind in ("full", "resumed"):
            sess = None
            for _ in range(warmup):
                r = py_handshake(ctx, port, sess if kind == "resumed" else None)
                if kind == "resumed" and sess is None:
                    sess = r["session"]
            if kind == "resumed":
                sess = py_handshake(ctx, port)["session"]      # fresh ticket for the measured series
            cpu0 = sum(proc.cpu_times()[:2])
            rs = []
            for _ in range(n):
                r = py_handshake(ctx, port, sess if kind == "resumed" else None)
                if kind == "resumed":
                    sess = r["session"] if r["session"] is not None and r["session"].has_ticket else sess
                rs.append(r)
            time.sleep(0.2)
            cpu1 = sum(proc.cpu_times()[:2])
            out[kind] = {"latency_ms": summary([r["ms"] for r in rs]),
                         "proxy_cpu_ms_per_handshake": (cpu1 - cpu0) * 1e3 / n,
                         "client_bytes_median": sorted(r["client_bytes"] for r in rs)[n // 2],
                         "server_flight_bytes_median": sorted(r["server_flight_bytes"] for r in rs)[n // 2],
                         "resumed_fraction": sum(r["reused"] for r in rs) / n,
                         "groups": sorted({r["group"] for r in rs})}
    finally:
        stop(p)
    return out


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy-python", default=sys.executable)
    ap.add_argument("--label", default="native")
    ap.add_argument("--port", type=int, default=8743)
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--warmup", type=int, default=30)
    ap.add_argument("--skip-cost", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    TMP.mkdir(parents=True, exist_ok=True)
    port, mport = a.port, a.port + 1
    py = a.proxy_python
    b = start_backend(port=9463)
    R = {"label": a.label, "openssl_client": subprocess.run([OPENSSL, "version"], capture_output=True,
                                                            text=True).stdout.strip(), "cases": {}}
    pinfo = subprocess.run([py, "-c", "import sys,ssl;print(sys.version.split()[0],'|',ssl.OPENSSL_VERSION)"],
                           capture_output=True, text=True).stdout.strip()
    R["proxy_runtime"] = pinfo

    def proxy(name, mode="permissive", workers=1, management=True):
        log = f"logs/res_{a.label}_{name}.jsonl"
        (LAB / log).unlink(missing_ok=True)
        cfg = write_config(LAB / f"res_{a.label}_{name}.json", mode=mode, port=port, mgmt_port=mport,
                           session_log=log, token_hash=hash_token(TOKEN), workers=workers,
                           extra={"backend": {"url": "https://127.0.0.1:9463"}})
        p = start_proxy(cfg, port=port, management=management, python=py)
        if management:
            time.sleep(0.5)
        return p, log

    try:
        # ---- f + a + b1 + c1: one Permissive proxy with management -------------------------
        p, log = proxy("perm")
        try:
            t_deg, t_pq = TMP / f"{a.label}_deg.sess", TMP / f"{a.label}_pq.sess"
            f_deg = s_client(port, "X25519", sess_out=t_deg)
            R["cases"]["f_tickets_degraded"] = {"client": f_deg, "proxy": last_record(log)}
            f_pq = s_client(port, "X25519MLKEM768", sess_out=t_pq)
            R["cases"]["f_tickets_full_pqc"] = {"client": f_pq, "proxy": last_record(log)}
            R["cases"]["d_resume_same_ctx_classical"] = {"client": s_client(port, "X25519", sess_in=t_deg),
                                                         "proxy": last_record(log)}
            R["cases"]["b1_pq_ticket_classical_client_permissive"] = {
                "client": s_client(port, "X25519", sess_in=t_pq), "proxy": last_record(log)}
            R["cases"]["d_resume_same_ctx_pqc"] = {"client": s_client(port, "X25519MLKEM768", sess_in=t_pq),
                                                   "proxy": last_record(log)}
            # g: 0-RTT early data with a resumed session
            ed = TMP / "early.txt"
            ed.write_bytes(b"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n")
            t_pq2 = TMP / f"{a.label}_pq2.sess"
            s_client(port, "X25519MLKEM768", sess_out=t_pq2)
            R["cases"]["g_early_data"] = {"client": s_client(port, "X25519MLKEM768", sess_in=t_pq2,
                                                             extra=("-early_data", str(ed))),
                                          "proxy": last_record(log)}
            # e (Permissive): psk_ke only
            R["cases"]["e_psk_ke_only_permissive"] = {
                "client": tlslite_full_then_resume(port, ["x25519"], ["psk_ke"], ["x25519"]),
                "proxy": last_record(log)}
            R["cases"]["e_psk_ke_only_no_keyshare_permissive"] = {
                "client": tlslite_full_then_resume(port, ["x25519"], ["psk_ke"], ["x25519"], key_shares=[]),
                "proxy": last_record(log)}
            # c1: hot reload with unchanged policy (irrelevant setting changed)
            t_c1 = TMP / f"{a.label}_c1.sess"
            s_client(port, "X25519MLKEM768", sess_out=t_c1)
            rev0 = api(mport, "/api/status")["revision"]
            api(mport, "/api/config", "PATCH", {"http": {"idle_timeout": 14.0}})
            time.sleep(1.5)
            R["cases"]["c1_resume_across_hot_reload_same_policy"] = {
                "revision_before": rev0, "revision_after": api(mport, "/api/status")["revision"],
                "client": s_client(port, "X25519MLKEM768", sess_in=t_c1), "proxy": last_record(log)}
            # a: runtime switch to Strict, then resume the degraded ticket
            t_deg2, t_pq3 = TMP / f"{a.label}_deg2.sess", TMP / f"{a.label}_pq3.sess"
            s_client(port, "X25519", sess_out=t_deg2)
            s_client(port, "X25519MLKEM768", sess_out=t_pq3)
            api(mport, "/api/mode", "PUT", {"mode": "strict"})
            R["cases"]["a_switch_reached_strict"] = wait_mode(mport, "strict")
            time.sleep(1.0)
            R["cases"]["a_degraded_ticket_after_switch_classical_client"] = {
                "client": s_client(port, "X25519", sess_in=t_deg2), "proxy": last_record(log)}
            R["cases"]["a_degraded_ticket_after_switch_pqc_client"] = {
                "client": s_client(port, "X25519MLKEM768:X25519", sess_in=t_deg2), "proxy": last_record(log)}
            R["cases"]["a_pq_ticket_after_switch_pqc_client"] = {
                "client": s_client(port, "X25519MLKEM768", sess_in=t_pq3), "proxy": last_record(log)}
        finally:
            time.sleep(0.3)
            stop(p)

        # ---- b2 + e (Strict) -----------------------------------------------------------------
        p, log = proxy("strict", mode="strict")
        try:
            t = TMP / f"{a.label}_strict_pq.sess"
            s_client(port, "X25519MLKEM768", sess_out=t)
            R["cases"]["b2_pq_ticket_classical_client_strict"] = {"client": s_client(port, "X25519", sess_in=t),
                                                                  "proxy": last_record(log)}
            R["cases"]["d_resume_strict_pqc"] = {"client": s_client(port, "X25519MLKEM768", sess_in=t),
                                                 "proxy": last_record(log)}
            R["cases"]["e_psk_ke_only_strict"] = {
                "client": tlslite_full_then_resume(port, ["x25519mlkem768"], ["psk_ke"], ["x25519mlkem768"]),
                "proxy": last_record(log)}
            R["cases"]["e_psk_ke_only_no_keyshare_strict"] = {
                "client": tlslite_full_then_resume(port, ["x25519mlkem768"], ["psk_ke"], ["x25519mlkem768"],
                                                   key_shares=[]),
                "proxy": last_record(log)}
            R["cases"]["e_psk_ke_only_classical_resume_strict"] = {
                "client": tlslite_full_then_resume(port, ["x25519mlkem768"], ["psk_ke"], ["x25519"]),
                "proxy": last_record(log)}
        finally:
            time.sleep(0.3)
            stop(p)

        # ---- c2: workers ------------------------------------------------------------------------
        p, log = proxy("workers", workers=4, management=False)
        try:
            time.sleep(1.0)
            tw = TMP / f"{a.label}_w.sess"
            s_client(port, "X25519MLKEM768", sess_out=tw)
            tries = [s_client(port, "X25519MLKEM768", sess_in=tw)["reused"] for _ in range(40)]
            time.sleep(0.5)
            pids = [json.loads(l)["conn"].split("-")[0] for l in (LAB / log).read_text().splitlines()]
            R["cases"]["c2_resume_across_4_workers"] = {"attempts": len(tries), "resumed": sum(tries),
                                                        "platform": sys.platform,
                                                        "distinct_serving_pids": len(set(pids))}
        finally:
            time.sleep(0.3)
            stop(p)

        if not a.skip_cost:
            R["cost"] = {c: cost(port + 20, c, a.n, a.warmup, py) for c in ("ecdsa-p256", "mldsa44")}
    finally:
        stop(b)
    out = Path(a.out or ROOT / "results" / "r2" / f"resumption_{a.label}.json")
    out.write_text(json.dumps(R, indent=2, default=str))
    for k, v in R["cases"].items():
        if isinstance(v, dict) and "client" in v:
            c = v["client"]
            c = c.get("resume", c) if isinstance(c, dict) else c
            print(f"{k:52s} client={json.dumps(c)[:110]}  proxy={json.dumps(v.get('proxy'))[:150]}")
        else:
            print(k, v)
    if "cost" in R:
        for c, d in R["cost"].items():
            print(c, {k: (round(x["latency_ms"]["median"], 3), round(x["proxy_cpu_ms_per_handshake"], 3),
                          x["server_flight_bytes_median"], x["resumed_fraction"]) for k, x in d.items()})


if __name__ == "__main__":
    main()

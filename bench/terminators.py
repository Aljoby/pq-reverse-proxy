"""E3 (R2): equivalent-configuration comparison with existing TLS terminators.

nginx, HAProxy and Caddy are configured as closely as their documented directives allow to
pqproxy's Permissive mode (prefer ML-KEM, via HelloRetryRequest if needed; classical fallback)
and Strict mode (ML-KEM groups only). Templates and the documentation each directive was
checked against are in baselines/. For every system and mode the script measures

  matrix        the 5 client profiles of Table 5: negotiated group or refusal (client view) and
                the X-PQC-* headers the backend actually received
  downgrade     the key-share-stripping relay of bench/downgrade.py
  resumption    tickets issued; Strict + full_pqc ticket + classical-only client; Permissive
                degraded ticket resumed after a reload to Strict; psk_ke-only client (tlslite-ng)
  observability what the operator's logs contain for a served session and for a Strict refusal
                (offered groups, negotiated group, reason)
  switch        how the policy is changed at runtime and whether in-flight state survives
  mldsa         whether an ML-DSA-44 server certificate can be served

Raw output: results/r2/terminators.json (+ rendered configs and logs under lab/terminators/).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import resumption as RS  # noqa: E402
from downgrade import mitm  # noqa: E402
from lab import CERTS, LAB, PROFILES, ROOT, client_context, https_request, start_backend, stop, wait_port  # noqa: E402

BASE = ROOT / "baselines"
RUNROOT = LAB / "terminators"
BACKEND_PORT = 9473
P = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
C = ["X25519", "prime256v1", "secp384r1"]

GROUPS = {
    "nginx": {"permissive": ":".join(P) + " / " + ":".join(C), "strict": ":".join(P)},
    "haproxy": {"permissive": ":".join(P) + "/" + ":".join(C), "strict": ":".join(P)},
    "caddy": {"permissive": "x25519mlkem768 x25519 secp256r1 secp384r1", "strict": "x25519mlkem768"},
}
PORTS = {"nginx": 9601, "haproxy": 9611, "caddy": 9621}


def version(system):
    cmd = {"nginx": ["nginx", "-V"], "haproxy": ["haproxy", "-vv"], "caddy": ["caddy", "version"]}[system]
    out = subprocess.run(cmd, capture_output=True, text=True)
    txt = out.stdout + out.stderr
    lines = [l for l in txt.splitlines() if re.search(r"version|OpenSSL|built with|^v\d", l, re.I)]
    return lines[:4]


class Terminator:
    def __init__(self, system, mode, cert="ecdsa-p256", tag="", global_extra=""):
        self.system, self.mode, self.cert, self.global_extra = system, mode, cert, global_extra
        self.port = PORTS[system]
        self.run = RUNROOT / f"{system}_{mode}{tag}"
        shutil.rmtree(self.run, ignore_errors=True)
        self.run.mkdir(parents=True)
        self.proc = None

    def render(self, mode=None):
        mode = mode or self.mode
        d = CERTS / self.cert
        key = d / "server.key"
        if self.system == "caddy" and self.cert.startswith("mldsa"):
            # Go's x509 parser rejects ML-DSA keys that carry both seed and expanded key and asks for a
            # seed-only encoding (same key, different serialisation); convert a copy.
            key = self.run / "server-seedonly.key"
            subprocess.run([RS.OPENSSL, "pkey", "-in", str(d / "server.key"), "-out", str(key),
                            "-provparam", "ml-dsa.output_formats=seed-only"], check=True, capture_output=True)
        pem = self.run / "server.pem"
        pem.write_text((d / "server.crt").read_text() + key.read_text())
        subs = {"{MODE}": mode, "{RUN}": str(self.run), "{PORT}": str(self.port),
                "{BACKEND_PORT}": str(BACKEND_PORT), "{BACKEND_CA}": str(CERTS / "legacy" / "ca.crt"),
                "{CERT}": str(d / "server.crt"), "{KEY}": str(key), "{GLOBAL_EXTRA}": self.global_extra,
                "{ERRLEVEL}": self.global_extra or "info", "{PEM}": str(pem),
                "{GROUPS}": GROUPS[self.system][mode], "{ADMIN_PORT}": str(self.port + 5),
                "{PROTOCOLS}": "TLSv1.2 TLSv1.3" if mode == "permissive" else "TLSv1.3",
                "{MINVER}": {"nginx": "", "haproxy": "TLSv1.2" if mode == "permissive" else "TLSv1.3",
                             "caddy": "tls1.2" if mode == "permissive" else "tls1.3"}[self.system]}
        tmpl = {"nginx": "nginx.conf.tmpl", "haproxy": "haproxy.cfg.tmpl", "caddy": "Caddyfile.tmpl"}[self.system]
        text = (BASE / tmpl).read_text()
        for k, v in subs.items():
            text = text.replace(k, v)
        out = self.run / {"nginx": "nginx.conf", "haproxy": "haproxy.cfg", "caddy": "Caddyfile"}[self.system]
        out.write_text(text)
        return out

    def start(self):
        conf = self.render()
        if self.system == "nginx":
            cmd = ["nginx", "-p", str(self.run), "-c", str(conf)]
        elif self.system == "haproxy":
            cmd = ["haproxy", "-W", "-db", "-f", str(conf)]
        else:
            cmd = ["caddy", "run", "--config", str(conf), "--adapter", "caddyfile"]
        self.stdout = open(self.run / "stdout.log", "wb")
        env = dict(os.environ, HOME=str(self.run), XDG_DATA_HOME=str(self.run), XDG_CONFIG_HOME=str(self.run))
        self.proc = subprocess.Popen(cmd, stdout=self.stdout, stderr=subprocess.STDOUT, env=env, cwd=self.run)
        try:
            wait_port(self.port, timeout=15)
        except TimeoutError:
            self.stop()
            raise RuntimeError(f"{self.system} did not start: " + (self.run / "stdout.log").read_text()[-800:])
        time.sleep(0.3)

    def switch(self, mode):
        """Change the policy the way an operator of this system would."""
        conf = self.render(mode)
        t0 = time.time()
        if self.system == "nginx":
            r = subprocess.run(["nginx", "-p", str(self.run), "-c", str(conf), "-s", "reload"],
                               capture_output=True, text=True)
            how = "nginx -s reload (configuration file rewrite + graceful reload)"
        elif self.system == "haproxy":
            os.kill(self.proc.pid, signal.SIGUSR2)          # master-worker reload
            r = None
            how = "SIGUSR2 to the master process (configuration file rewrite + graceful reload)"
        else:
            r = subprocess.run(["caddy", "reload", "--config", str(conf), "--adapter", "caddyfile",
                                "--address", f"127.0.0.1:{self.port + 5}"], capture_output=True, text=True,
                               env=dict(os.environ, HOME=str(self.run)))
            how = "caddy reload via the admin API (configuration file rewrite)"
        time.sleep(2.0)
        return {"mechanism": how, "seconds": round(time.time() - t0, 2),
                "error": (r.stderr[-300:] if r is not None and r.returncode else None)}

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.system == "nginx":
            pid = self.run / "nginx.pid"
            if pid.exists():
                try:
                    os.kill(int(pid.read_text()), signal.SIGQUIT)
                except (ProcessLookupError, ValueError):
                    pass

    def logs(self):
        out = {}
        for name in ("access.log", "error.log", "stdout.log", "caddy.log"):
            p = self.run / name
            if p.exists():
                out[name] = p.read_text(errors="replace").splitlines()
        return out


def matrix(t: Terminator) -> dict:
    rows = {}
    for prof in PROFILES:
        try:
            r = https_request(client_context(prof), t.port)
            hdr = {}
            if r["status"] == 200:
                try:
                    hdr = {k.lower(): v for k, v in json.loads(r["body"])["headers"].items()}
                except (ValueError, KeyError):
                    pass
            rows[prof] = {"result": "served" if r["status"] == 200 else f"http {r['status']}",
                          "client_group": r["group"], "version": r["version"],
                          "backend_X-PQC-Group": hdr.get("x-pqc-group"), "backend_X-PQC-Status": hdr.get("x-pqc-status"),
                          "backend_X-PQC-TLS-Version": hdr.get("x-pqc-tls-version")}
        except (ssl.SSLError, OSError) as e:
            rows[prof] = {"result": "refused", "error": str(e)[:100]}
        time.sleep(0.1)
    return rows


def downgrade(t: Terminator) -> dict:
    res = {}
    ready = threading.Event()
    mport = t.port + 7
    th = threading.Thread(target=mitm, args=(mport, t.port, res, ready), daemon=True)
    th.start()
    ready.wait()
    try:
        s = client_context("pqc_browser").wrap_socket(socket.create_connection(("127.0.0.1", mport), 5),
                                                      server_hostname="localhost")
        res["client_result"] = f"completed group={s.group()} (SILENT DOWNGRADE)"
        s.close()
    except Exception as e:  # noqa: BLE001
        res["client_result"] = f"aborted: {type(e).__name__}: {str(e)[:90]}"
    th.join(3)
    return res


def observability(t: Terminator, before: dict) -> dict:
    """New log lines produced by one served full_pqc session and (Strict) one refused classical client."""
    after = t.logs()
    return {k: v[len(before.get(k, [])):][-6:] for k, v in after.items()}


def run_system(system: str, tmp: Path) -> dict:
    out = {"system": system, "version": version(system), "groups_config": GROUPS[system]}
    for mode in ("permissive", "strict"):
        t = Terminator(system, mode)
        try:
            t.start()
        except RuntimeError as e:
            out[mode] = {"start_error": str(e)}
            continue
        try:
            r = {"matrix": matrix(t)}
            base = t.logs()
            https_request(client_context("pqc_browser"), t.port)
            try:
                https_request(client_context("classical_tls13"), t.port)
            except (ssl.SSLError, OSError):
                pass
            time.sleep(0.5)
            r["observability_new_log_lines"] = observability(t, base)
            r["downgrade"] = downgrade(t)
            sess = tmp / f"{system}_{mode}_pq.sess"
            first = RS.s_client(t.port, "X25519MLKEM768", sess_out=sess)
            r["tickets_full_pqc_handshake"] = first["tickets_received"]
            r["resume_pq_ticket_pqc_client"] = RS.s_client(t.port, "X25519MLKEM768", sess_in=sess)
            r["resume_pq_ticket_classical_client"] = RS.s_client(t.port, "X25519", sess_in=sess)
            r["psk_ke_only"] = RS.tlslite_full_then_resume(
                t.port, ["x25519mlkem768"], ["psk_ke"], ["x25519mlkem768"]).get("resume")
            ed = tmp / "ed.txt"
            ed.write_bytes(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            s2 = tmp / f"{system}_{mode}_pq2.sess"
            RS.s_client(t.port, "X25519MLKEM768", sess_out=s2)
            r["early_data"] = RS.s_client(t.port, "X25519MLKEM768", sess_in=s2, extra=("-early_data", str(ed)))["early_data"]
            if mode == "permissive":
                deg = tmp / f"{system}_deg.sess"
                RS.s_client(t.port, "X25519", sess_out=deg)
                before_switch = t.logs()
                r["switch_to_strict"] = t.switch("strict")
                r["switch_log_lines"] = {k: v[len(before_switch.get(k, [])):][:200] for k, v in t.logs().items()}  # every line the switch produced
                r["after_switch_degraded_ticket_classical_client"] = RS.s_client(t.port, "X25519", sess_in=deg)
                r["after_switch_degraded_ticket_pqc_client"] = RS.s_client(t.port, "X25519MLKEM768:X25519", sess_in=deg)
                r["after_switch_matrix"] = {p: v for p, v in matrix(t).items() if p in ("classical_tls13", "pqc_browser")}
            out[mode] = r
        finally:
            time.sleep(0.3)
            t.stop()
            time.sleep(0.5)
    # ML-DSA-44 server certificate
    t = Terminator(system, "permissive", cert="mldsa44", tag="_mldsa")
    try:
        t.start()
        r = https_request(client_context("pqc_browser"), t.port)
        out["mldsa44_certificate"] = {"served": r["status"] == 200, "server_sigalg": r["server_sigalg"]}
    except Exception as e:  # noqa: BLE001
        out["mldsa44_certificate"] = {"served": False, "error": str(e)[:300]}
    finally:
        t.stop()
        time.sleep(0.5)
    # Is a Strict refusal visible to the operator at the default log level, and at a verbose one?
    levels = {"nginx": [("default (error)", "error"), ("info", "info")],
              "haproxy": [("error-log-format configured", "")],
              "caddy": [("default (info)", ""), ("debug", "debug")]}[system]
    out["strict_refusal_logging"] = {}
    for label, extra in levels:
        t = Terminator(system, "strict", tag="_log" + (extra or "default"), global_extra=extra)
        try:
            t.start()
            base = t.logs()
            try:
                https_request(client_context("classical_tls13"), t.port)
            except (ssl.SSLError, OSError):
                pass
            time.sleep(0.5)
            new = observability(t, base)
            out["strict_refusal_logging"][label] = [l for v in new.values() for l in v
                                                    if re.search(r"handshake|key share|key exchange|error", l, re.I)]
        finally:
            t.stop()
            time.sleep(0.5)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", default="nginx,haproxy,caddy")
    ap.add_argument("--out", default=str(ROOT / "results" / "r2" / "terminators.json"))
    a = ap.parse_args()
    tmp = RUNROOT / "sessions"
    tmp.mkdir(parents=True, exist_ok=True)
    b = start_backend(port=BACKEND_PORT)
    res = []
    try:
        for s in a.systems.split(","):
            res.append(run_system(s, tmp))
            r = res[-1]
            for mode in ("permissive", "strict"):
                m = r.get(mode, {})
                if "matrix" in m:
                    print(f"{s:8s} {mode:10s} " + " | ".join(f"{k}:{v.get('client_group') or v['result']}" for k, v in m["matrix"].items()))
                    print(f"{'':8s} {'':10s} downgrade: {m['downgrade'].get('client_result')}  tickets={m['tickets_full_pqc_handshake']}"
                          f"  classical-resume-est={m['resume_pq_ticket_classical_client']['established']}"
                          f"  psk_ke={m['psk_ke_only']}")
                else:
                    print(s, mode, m)
            print(f"{'':8s} mldsa44: {r['mldsa44_certificate']}")
    finally:
        stop(b)
    Path(a.out).write_text(json.dumps({"experiment": "E3 terminators", "results": res}, indent=2, default=str))


if __name__ == "__main__":
    main()

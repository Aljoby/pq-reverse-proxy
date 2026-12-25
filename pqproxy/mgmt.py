"""Authenticated management interface (Layer 3).

Security properties:
* Bearer-token authentication on every /api/* call. Only the SHA-256 of the
  token is stored; comparison is constant-time (hmac.compare_digest). If no
  token is configured a random one is generated at start-up and printed once.
* Tokens travel only in the Authorization header, never in cookies, so the
  API is not exposed to cross-site request forgery.
* Loopback bind by default; a non-loopback bind is refused by config
  validation unless TLS and a token are configured.
* Host-header allow-list on loopback (defeats DNS-rebinding).
* Failed-authentication rate limiting per client IP.
* Every accepted change is validated *before* commit (including a trial load of
  certificates into a fresh SSLContext), persisted atomically, and appended to
  an audit log with the old and new revision numbers.
"""
from __future__ import annotations

import copy
import hmac
import hashlib
import json
import logging
import secrets
import ssl
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from . import config as cfgmod
from . import enforcement
from .logs import JsonlLog, summarise
from .tls import build_external_context, runtime_capabilities, group_preference, groups_string

log = logging.getLogger("pqproxy.mgmt")
UI = (Path(__file__).parent / "ui.html").read_text(encoding="utf-8")
STARTED = time.time()


class MgmtState:
    def __init__(self, rt):
        self.rt = rt
        raw = cfgmod.load(rt.cfg_path)
        self.token_hash = raw["management"]["token_sha256"]
        if not self.token_hash:
            tok = secrets.token_urlsafe(32)
            self.token_hash = cfgmod.hash_token(tok)
            print(f"[pqproxy] management token (shown once): {tok}", file=sys.stderr, flush=True)
        self.fail = defaultdict(deque)
        self.lock = threading.Lock()
        c = rt.snapshot["cfg"]
        self.audit = JsonlLog(c["logging"]["audit_log"])
        self.port = c["management"]["port"]
        self.host = c["management"]["host"]


def _apply_patch(raw: dict, patch: dict) -> dict:
    forbidden = {"version", "revision"}
    if forbidden & set(patch):
        raise cfgmod.ConfigError("version/revision cannot be set by clients")
    if "management" in patch and "token_sha256" in patch["management"]:
        raise cfgmod.ConfigError("token rotation is only possible via the CLI")
    return cfgmod._deep_merge(raw, patch)


def make_handler(st: MgmtState):
    class H(BaseHTTPRequestHandler):
        server_version = "pqproxy-mgmt"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        # ---------- helpers ----------
        def _send(self, code: int, obj=None, ctype="application/json", raw: bytes | None = None):
            body = raw if raw is not None else json.dumps(obj, indent=2, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            if st.host not in ("127.0.0.1", "::1", "localhost"):
                return True
            h = (self.headers.get("Host") or "").lower()
            return h.split(":")[0] in ("127.0.0.1", "localhost", "[::1]")

        def _auth(self) -> bool:
            ip = self.client_address[0]
            now = time.time()
            with st.lock:
                q = st.fail[ip]
                while q and now - q[0] > 60:
                    q.popleft()
                limit = st.rt.snapshot["cfg"]["management"]["max_failed_auth_per_minute"]
                if len(q) >= limit:
                    self._send(429, {"error": "too many failed attempts"})
                    return False
            hdr = self.headers.get("Authorization") or ""
            tok = hdr[7:] if hdr.startswith("Bearer ") else ""
            ok = hmac.compare_digest(hashlib.sha256(tok.encode()).hexdigest(), st.token_hash)
            if not ok:
                with st.lock:
                    st.fail[ip].append(now)
                st.audit.write({"event": "auth_failed", "ip": ip, "path": self.path})
                self._send(401, {"error": "unauthorized"})
            return ok

        def _json_body(self):
            if (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
                raise cfgmod.ConfigError("Content-Type must be application/json")
            n = int(self.headers.get("Content-Length") or 0)
            if n > 256 * 1024:
                raise cfgmod.ConfigError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def _commit(self, new_raw: dict, event: str, detail=None):
            old = cfgmod.load(st.rt.cfg_path)
            new_raw = copy.deepcopy(new_raw)
            new_raw["revision"] = int(old.get("revision", 0)) + 1
            validated = cfgmod.validate(new_raw)
            # trial build: certificates must load and groups must be accepted by OpenSSL
            resolved = cfgmod.resolve(validated, st.rt.base_dir)
            build_external_context(resolved)
            # Strict mode with post-handshake enforcement only is refused here as at start-up.
            # (On the openssl-conf path a policy change triggers a re-exec and stays in-handshake.)
            if not enforcement.needs_reexec(resolved):
                enforcement.check_allowed(resolved, enforcement.effective(resolved))
            cfgmod.save_atomic(st.rt.cfg_path, validated)
            st.rt.reload(force=True)
            try:
                old_resolved = cfgmod.resolve(cfgmod.validate(copy.deepcopy(old)), st.rt.base_dir)
                old_mode, old_fp = old_resolved["enforcement"]["mode"], enforcement.policy_fingerprint(old_resolved)
            except Exception:                    # an unreadable previous file must not block the audit
                old_mode = old_fp = None
            st.audit.write({"event": event, "ip": self.client_address[0], "old_revision": old.get("revision"),
                            "new_revision": validated["revision"], "detail": detail,
                            "old_mode": old_mode, "new_mode": resolved["enforcement"]["mode"],
                            "old_policy": old_fp, "new_policy": enforcement.policy_fingerprint(resolved)})
            return validated

        # ---------- routes ----------
        def do_GET(self):
            if not self._host_ok():
                return self._send(421, {"error": "misdirected request"})
            u = urlsplit(self.path)
            if u.path in ("/", "/index.html"):
                return self._send(200, raw=UI.encode(), ctype="text/html; charset=utf-8")
            if not u.path.startswith("/api/"):
                return self._send(404, {"error": "not found"})
            if not self._auth():
                return
            c = st.rt.snapshot["cfg"]
            if u.path == "/api/status":
                mode = c["enforcement"]["mode"]
                caps = runtime_capabilities(c)
                eff_groups = (groups_string(group_preference(c["external_tls"], mode))
                              if caps["enforcement_path"] != "post-handshake" else "OpenSSL built-in default")
                return self._send(200, {
                    "runtime": caps, "uptime_s": round(time.time() - STARTED),
                    "revision": c.get("revision"), "mode": mode,
                    "enforcement_level": caps["enforcement_level"], "enforcement_path": caps["enforcement_path"],
                    "server_groups": eff_groups,
                    "configured_groups": groups_string(group_preference(c["external_tls"], mode)),
                    "min_tls_version": "TLSv1.3" if mode == "strict" else c["external_tls"]["min_tls_version"],
                    "backend": c["backend"]["url"], "backend_mtls": bool(c["backend"]["client_cert"])})
            if u.path == "/api/config":
                raw = cfgmod.load(st.rt.cfg_path)
                raw["management"]["token_sha256"] = "***"
                return self._send(200, raw)
            if u.path == "/api/sessions":
                n = min(int(parse_qs(u.query).get("limit", ["100"])[0]), 5000)
                return self._send(200, JsonlLog(c["logging"]["session_log"]).tail(n))
            if u.path == "/api/metrics":
                n = min(int(parse_qs(u.query).get("window", ["10000"])[0]), 100000)
                return self._send(200, summarise(JsonlLog(c["logging"]["session_log"]).tail(n)))
            return self._send(404, {"error": "not found"})

        def do_PUT(self):
            self._mutate("PUT")

        def do_PATCH(self):
            self._mutate("PATCH")

        def _mutate(self, verb):
            if not self._host_ok():
                return self._send(421, {"error": "misdirected request"})
            u = urlsplit(self.path)
            if not self._auth():
                return
            try:
                body = self._json_body()
                raw = cfgmod.load(st.rt.cfg_path)
                if u.path == "/api/mode" and verb == "PUT":
                    new = _apply_patch(raw, {"enforcement": {"mode": body.get("mode")}})
                    v = self._commit(new, "mode_changed", body.get("mode"))
                elif u.path == "/api/config" and verb == "PATCH":
                    v = self._commit(_apply_patch(raw, body), "config_patched", sorted(body))
                elif u.path == "/api/certificate" and verb == "PUT":
                    v = self._cert(raw, body)
                else:
                    return self._send(404, {"error": "not found"})
                return self._send(200, {"ok": True, "revision": v["revision"]})
            except (cfgmod.ConfigError, enforcement.EnforcementError, ssl.SSLError, ValueError, KeyError, OSError) as e:
                st.audit.write({"event": "change_rejected", "ip": self.client_address[0], "error": str(e)[:300]})
                return self._send(400, {"ok": False, "error": str(e)[:300]})

        def _cert(self, raw, body):
            cert_pem, key_pem = body.get("cert_pem", ""), body.get("key_pem", "")
            slot = int(body.get("slot", 0))
            if "BEGIN CERTIFICATE" not in cert_pem or "PRIVATE KEY" not in key_pem:
                raise cfgmod.ConfigError("cert_pem / key_pem must be PEM encoded")
            with tempfile.TemporaryDirectory() as td:          # validate before writing anything
                cp, kp = Path(td) / "c.pem", Path(td) / "k.pem"
                cp.write_text(cert_pem)
                kp.write_text(key_pem)
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cp, kp)   # key must match cert
            d = st.rt.base_dir / "certs" / "uploaded" / time.strftime("%Y%m%d-%H%M%S")
            cfgmod.write_file_atomic(d / "server.crt", cert_pem.encode(), 0o644)
            cfgmod.write_file_atomic(d / "server.key", key_pem.encode(), 0o600)
            certs = raw["external_tls"]["certificates"]
            entry = {"cert": str(d / "server.crt"), "key": str(d / "server.key")}
            if slot < len(certs):
                certs[slot] = entry
            else:
                certs.append(entry)
            return self._commit(raw, "certificate_replaced", {"slot": slot})

    return H


def start_management(rt) -> ThreadingHTTPServer:
    st = MgmtState(rt)
    c = rt.snapshot["cfg"]["management"]
    srv = ThreadingHTTPServer((c["host"], int(c["port"])), make_handler(st))
    if c["tls_cert"]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(c["tls_cert"], c["tls_key"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True, name="mgmt").start()
    log.info("management interface on %s://%s:%s", "https" if c["tls_cert"] else "http", c["host"], c["port"])
    return srv

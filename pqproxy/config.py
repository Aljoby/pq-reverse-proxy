"""Configuration model, validation and crash-safe persistence.

The configuration is a single JSON document. Every write goes through
``save_atomic`` (write temp file in the same directory -> fsync -> os.replace
-> fsync directory), so a reader always sees either the complete old or the
complete new document, even under power loss.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path

from .tlsinfo import NAME_TO_CODE, is_pqc_group, group_category

SCHEMA_VERSION = 3

DEFAULTS: dict = {
    "version": SCHEMA_VERSION,
    "revision": 0,
    "listen": {"host": "0.0.0.0", "port": 8443},
    "workers": 1,
    "max_connections": 512,
    "external_tls": {
        # One or more certificate/key pairs. OpenSSL keeps one per key type, so
        # an ML-DSA and an ECDSA certificate can be served side by side and the
        # client's signature_algorithms decides which one is used.
        "certificates": [{"cert": "certs/ecdsa-p256/server.crt", "key": "certs/ecdsa-p256/server.key"}],
        "pqc_groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"],
        "classical_groups": ["X25519", "secp256r1", "secp384r1"],
        "tls13_ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
        "min_tls_version": "TLSv1.3",      # Permissive only; Strict always uses TLSv1.3
        "tls12_ciphers": "ECDHE+AESGCM:ECDHE+CHACHA20",
        "session_tickets": 2,
        "handshake_timeout": 10.0,
    },
    "enforcement": {
        "mode": "permissive",                # "permissive" | "strict"
        # Python < 3.15 only: "openssl-conf" enforces the group policy inside the handshake via a
        # generated OPENSSL_CONF (process re-exec); "post-handshake" closes non-PQC sessions after
        # the handshake (weaker, see docs/ENFORCEMENT.md).
        "legacy_runtime_method": "openssl-conf",
        # Strict mode refuses to start when only post-handshake enforcement is available,
        # unless the operator explicitly accepts the weaker guarantee.
        "accept_post_handshake_strict": False,
    },
    "backend": {
        "url": "https://127.0.0.1:9443",
        "verify": True,
        "ca_file": None,
        "check_hostname": False,
        "server_hostname": None,
        "client_cert": None,               # proxy -> legacy mutual TLS (optional)
        "client_key": None,
        "min_tls_version": "TLSv1.2",
        "timeout": 15.0,
        "pool_size": 64,                   # idle persistent backend connections kept; 0 = no pooling
        "ecdh_curve": "prime256v1",        # internal-channel group on the openssl-conf path
    },
    "http": {
        "allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "max_body_bytes": 10 * 1024 * 1024,
        "max_header_bytes": 32 * 1024,
        "max_headers": 100,
        "idle_timeout": 15.0,
        "max_requests_per_connection": 1000,
        "add_forwarded_headers": True,
        "forward_pqc_status_header": True,
    },
    "management": {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 8080,
        "token_sha256": None,              # sha256 hex of the bearer token
        "tls_cert": None,
        "tls_key": None,
        "max_failed_auth_per_minute": 10,
    },
    "logging": {
        "session_log": "logs/sessions.jsonl",
        "audit_log": "logs/audit.jsonl",
        "level": "INFO",
    },
}

TLS_VERSION_NAMES = {"TLSv1.2", "TLSv1.3"}
BACKEND_TLS_VERSIONS = {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


class ConfigError(ValueError):
    pass


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate(cfg: dict) -> dict:
    """Validate and normalise a configuration. Raises ConfigError."""
    c = _deep_merge(DEFAULTS, cfg)
    err = []

    def need(cond, msg):
        if not cond:
            err.append(msg)

    need(c["version"] == SCHEMA_VERSION, f"unsupported config version {c['version']}")
    need(isinstance(c["listen"]["port"], int) and 1 <= c["listen"]["port"] <= 65535, "listen.port invalid")
    need(isinstance(c["workers"], int) and 1 <= c["workers"] <= 256, "workers must be 1..256")
    need(isinstance(c["max_connections"], int) and c["max_connections"] >= 1, "max_connections invalid")

    t = c["external_tls"]
    need(isinstance(t["certificates"], list) and len(t["certificates"]) >= 1,
         "external_tls.certificates must list at least one cert/key pair")
    for p in t.get("certificates", []):
        need(isinstance(p, dict) and p.get("cert") and p.get("key"), "each certificate needs 'cert' and 'key'")
    need(len(t["pqc_groups"]) >= 1, "external_tls.pqc_groups must not be empty")
    for g in t["pqc_groups"]:
        need(is_pqc_group(g), f"'{g}' is not a standardised ML-KEM group")
    for g in t["classical_groups"]:
        need(group_category(g) == "classical", f"'{g}' is not a classical group")
    for g in t["pqc_groups"] + t["classical_groups"]:
        need(g.lower() in NAME_TO_CODE, f"unknown group '{g}'")
    need(t["min_tls_version"] in TLS_VERSION_NAMES, "external_tls.min_tls_version must be TLSv1.2 or TLSv1.3")

    m = c["enforcement"]["mode"]
    need(m in ("permissive", "strict"), "enforcement.mode must be 'permissive' or 'strict'")
    need(c["enforcement"]["legacy_runtime_method"] in ("openssl-conf", "post-handshake"),
         "enforcement.legacy_runtime_method must be 'openssl-conf' or 'post-handshake'")
    need(isinstance(c["enforcement"]["accept_post_handshake_strict"], bool),
         "enforcement.accept_post_handshake_strict must be a boolean")
    need(isinstance(t["session_tickets"], int) and 0 <= t["session_tickets"] <= 16,
         "external_tls.session_tickets must be 0..16")

    b = c["backend"]
    need(isinstance(b["url"], str) and b["url"].split("://")[0] in ("http", "https"),
         "backend.url must start with http:// or https://")
    need(b["min_tls_version"] in BACKEND_TLS_VERSIONS, "backend.min_tls_version invalid")
    need(isinstance(b["pool_size"], int) and 0 <= b["pool_size"] <= 4096, "backend.pool_size must be 0..4096")
    need(b["ecdh_curve"] in ("prime256v1", "secp384r1", "secp521r1", "X25519"),
         "backend.ecdh_curve must be prime256v1, secp384r1, secp521r1 or X25519")
    need(bool(b["client_cert"]) == bool(b["client_key"]),
         "backend.client_cert and backend.client_key must be set together")

    h = c["http"]
    need(set(h["allowed_methods"]) <= METHODS, f"http.allowed_methods must be a subset of {sorted(METHODS)}")
    need(h["max_body_bytes"] >= 0 and h["max_header_bytes"] >= 1024, "http limits invalid")

    mg = c["management"]
    need(1 <= mg["port"] <= 65535, "management.port invalid")
    loopback = mg["host"] in ("127.0.0.1", "::1", "localhost")
    if mg["enabled"] and not loopback:
        need(bool(mg["tls_cert"]) and bool(mg["tls_key"]) and bool(mg["token_sha256"]),
             "management on a non-loopback address requires tls_cert, tls_key and token_sha256")

    if err:
        raise ConfigError("; ".join(err))
    return c


def resolve(cfg: dict, base_dir: Path) -> dict:
    """Return a copy of cfg with relative file paths resolved against base_dir."""
    c = copy.deepcopy(cfg)

    def r(p):
        if not p:
            return p
        pp = Path(p)
        return str(pp if pp.is_absolute() else (base_dir / pp))

    for pair in c["external_tls"]["certificates"]:
        pair["cert"], pair["key"] = r(pair["cert"]), r(pair["key"])
    for k in ("ca_file", "client_cert", "client_key"):
        c["backend"][k] = r(c["backend"][k])
    for k in ("tls_cert", "tls_key"):
        c["management"][k] = r(c["management"][k])
    for k in ("session_log", "audit_log"):
        c["logging"][k] = r(c["logging"][k])
    return c


def load(path: str | os.PathLike) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return validate(json.load(f))


def save_atomic(path: str | os.PathLike, cfg: dict) -> None:
    """Crash-safe write: temp file in same dir, fsync, os.replace, fsync dir."""
    path = Path(path)
    data = json.dumps(validate(cfg), indent=2, sort_keys=False).encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        try:
            dfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def write_file_atomic(path: str | os.PathLike, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise

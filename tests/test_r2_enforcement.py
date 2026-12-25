"""R2 tests: enforcement paths per runtime, refusal of weak Strict mode, resumption policy,
backend pooling switch. Integration tests spawn real processes over loopback."""
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT))
from lab import CERTS, LAB, client_context, https_request, start_backend, start_proxy, stop, write_config  # noqa: E402
from pqproxy import config as cfgmod  # noqa: E402
from pqproxy import enforcement  # noqa: E402
from pqproxy.config import hash_token  # noqa: E402
from pqproxy.tls import build_external_context  # noqa: E402

TOKEN = "r2-test-token"
NEEDS_315 = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="needs Python >= 3.15 client")


def legacy_python():
    """A Python 3.10-3.14 interpreter linked against OpenSSL >= 3.5 (no native group API)."""
    for cand in (os.environ.get("PQPROXY_PY313"), shutil.which("python3.13"), shutil.which("python3.14"),
                 str(Path.home() / ".local/bin/python3.13")):
        if not cand or not Path(cand).exists():
            continue
        r = subprocess.run([cand, "-c", "import ssl;print(ssl.OPENSSL_VERSION_INFO>=(3,5,0,0,0) and "
                                        "not hasattr(ssl.SSLContext,'set_groups'))"], capture_output=True, text=True)
        if r.stdout.strip() == "True":
            return cand
    return None


PY_LEGACY = legacy_python()
NEEDS_LEGACY = pytest.mark.skipif(PY_LEGACY is None, reason="no Python 3.10-3.14 with OpenSSL >= 3.5")


# ------------------------------------------------------------------ unit
def _cfg(mode="strict"):
    c = cfgmod.validate({"version": 3, "enforcement": {"mode": mode}})
    return c


def test_policy_groups_string_and_fingerprint():
    s, p = _cfg("strict"), _cfg("permissive")
    assert enforcement.policy_groups_string(s["external_tls"], "strict") == \
        "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
    assert enforcement.policy_groups_string(p["external_tls"], "permissive") == \
        "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:secp256r1:secp384r1"
    assert enforcement.policy_fingerprint(s) != enforcement.policy_fingerprint(p)


def test_openssl_conf_text_contains_only_policy_groups():
    t = enforcement.openssl_conf_text(_cfg("strict"))
    assert "system_default = pqproxy_system_default" in t
    assert "Groups = X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024\n" in t
    assert "Options" not in t                      # never enables AllowNoDHEKEX or anything else


def test_check_allowed_refuses_post_handshake_strict(monkeypatch):
    monkeypatch.delenv("PQPROXY_ACCEPT_POST_HANDSHAKE_STRICT", raising=False)
    eff = {"path": "post-handshake", "level": "post-handshake", "note": "test"}
    with pytest.raises(enforcement.EnforcementError):
        enforcement.check_allowed(_cfg("strict"), eff)
    enforcement.check_allowed(_cfg("permissive"), eff)                 # permissive is fine
    c = _cfg("strict")
    c["enforcement"]["accept_post_handshake_strict"] = True
    enforcement.check_allowed(c, eff)                                  # explicit acceptance
    enforcement.check_allowed(_cfg("strict"), {"path": "native", "level": "in-handshake", "note": ""})


def test_new_config_options_validated():
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.validate({"version": 3, "enforcement": {"legacy_runtime_method": "magic"}})
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.validate({"version": 3, "backend": {"pool_size": -1}})
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.validate({"version": 3, "external_tls": {"session_tickets": 99}})
    assert cfgmod.validate({"version": 3})["backend"]["pool_size"] == 64


def test_external_context_refuses_psk_ke():
    c = cfgmod.resolve(cfgmod.validate({"version": 3, "external_tls": {"certificates": [
        {"cert": str(CERTS / "ecdsa-p256" / "server.crt"), "key": str(CERTS / "ecdsa-p256" / "server.key")}]}}), ROOT)
    ctx = build_external_context(c)
    assert not ctx.options & enforcement.SSL_OP_ALLOW_NO_DHE_KEX
    c["external_tls"]["session_tickets"] = 0
    ctx = build_external_context(c)
    assert ctx.num_tickets == 0 and ctx.options & ssl.OP_NO_TICKET


# ------------------------------------------------------------------ integration
@pytest.fixture(scope="module")
def backend():
    b = start_backend(port=9453)
    yield b
    stop(b)


def _write(name, **kw):
    log = f"logs/{name}.jsonl"
    (LAB / log).unlink(missing_ok=True)
    return write_config(LAB / f"{name}.json", session_log=log, backend_port=9453, **kw), log


def _records(log):
    p = LAB / log
    return [r for r in (json.loads(l) for l in p.read_text().splitlines()) if r.get("client_offer") != "unknown"] \
        if p.exists() else []


@NEEDS_LEGACY
def test_refuses_to_start_strict_with_post_handshake_only():
    cfg, _ = _write("r2_refuse", mode="strict", port=8471, mgmt_port=8472,
                    extra={"enforcement": {"legacy_runtime_method": "post-handshake"}})
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop("PQPROXY_ACCEPT_POST_HANDSHAKE_STRICT", None)
    r = subprocess.run([PY_LEGACY, "-m", "pqproxy", "run", "-c", str(cfg), "--no-management"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 2
    assert "only post-handshake enforcement" in r.stderr


@NEEDS_LEGACY
@NEEDS_315
def test_accept_flag_allows_post_handshake_strict(backend):
    cfg, log = _write("r2_accept", mode="strict", port=8473, mgmt_port=8474,
                      extra={"enforcement": {"legacy_runtime_method": "post-handshake"}})
    p = subprocess.Popen([PY_LEGACY, "-m", "pqproxy", "run", "-c", str(cfg), "--no-management",
                          "--accept-post-handshake-strict"], cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT)),
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        from lab import wait_port
        wait_port(8473)
        assert https_request(client_context("pqc_browser"), 8473)["status"] == 200
        r = https_request(client_context("classical_tls13"), 8473)            # completes, then closed
        assert r["status"] is None
    finally:
        time.sleep(0.3)
        stop(p)
    recs = _records(log)
    cls = [x for x in recs if x["client_offer"] == "classical_only"][0]
    assert cls["outcome"] == "closed_after_handshake" and cls["enforcement_level"] == "post-handshake"


@NEEDS_LEGACY
@NEEDS_315
@pytest.mark.parametrize("mode", ["permissive", "strict"])
def test_openssl_conf_path_enforces_in_handshake(backend, mode):
    cfg, log = _write(f"r2_conf_{mode}", mode=mode, port=8475, mgmt_port=8476, min_tls="TLSv1.2")
    p = start_proxy(cfg, port=8475, management=False, python=PY_LEGACY)
    try:
        assert https_request(client_context("pqc_browser"), 8475)["group"] == "X25519MLKEM768"
        assert https_request(client_context("pqc_no_keyshare"), 8475)["group"] == "X25519MLKEM768"   # HRR
        if mode == "strict":
            with pytest.raises(ssl.SSLError):
                https_request(client_context("classical_tls13"), 8475)
        else:
            assert https_request(client_context("classical_tls13"), 8475)["group"] == "x25519"
    finally:
        time.sleep(0.3)
        stop(p)
    recs = _records(log)
    assert all(r["enforcement_path"] == "openssl-conf" and r["enforcement_level"] == "in-handshake" for r in recs)
    if mode == "strict":
        cls = [r for r in recs if r["client_offer"] == "classical_only"][0]
        assert cls["outcome"] == "closed_in_handshake"
    # the internal channel still reached the classical-only backend
    assert all(r.get("http_status", {}).get("200") == 1 for r in recs if r["pqc_status"] != "rejected")


def _api(path, method="GET", body=None, port=8478):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


@NEEDS_LEGACY
@NEEDS_315
def test_runtime_mode_switch_on_openssl_conf_path_reexecs(backend):
    cfg, log = _write("r2_switch", mode="permissive", port=8477, mgmt_port=8478, token_hash=hash_token(TOKEN))
    p = start_proxy(cfg, port=8477, management=True, python=PY_LEGACY)
    try:
        time.sleep(0.5)
        st, j = _api("/api/status")
        assert st == 200 and j["enforcement_level"] == "in-handshake" and j["enforcement_path"] == "openssl-conf"
        pid_before = p.pid
        assert https_request(client_context("classical_tls13"), 8477)["status"] == 200
        assert _api("/api/mode", "PUT", {"mode": "strict"})[0] == 200
        deadline = time.time() + 20                  # drain + re-exec under the new policy
        while time.time() < deadline:
            time.sleep(0.5)
            try:
                if _api("/api/status")[1].get("mode") == "strict":
                    break
            except OSError:
                pass
        assert _api("/api/status")[1]["mode"] == "strict"
        assert p.pid == pid_before and p.poll() is None          # exec keeps the PID
        with pytest.raises(ssl.SSLError):
            https_request(client_context("classical_tls13"), 8477)
        assert https_request(client_context("pqc_browser"), 8477)["status"] == 200
    finally:
        time.sleep(0.3)
        stop(p)
    cls = [r for r in _records(log) if r["client_offer"] == "classical_only" and r["mode"] == "strict"]
    assert cls and cls[-1]["outcome"] == "closed_in_handshake"


@NEEDS_315
def test_native_status_reports_in_handshake(backend):
    cfg, _ = _write("r2_status", mode="strict", port=8479, mgmt_port=8480, token_hash=hash_token(TOKEN))
    p = start_proxy(cfg, port=8479, management=True)
    try:
        time.sleep(0.5)
        st, j = _api("/api/status", port=8480)
        assert j["enforcement_level"] == "in-handshake" and j["enforcement_path"] == "native"
        assert j["runtime"]["psk_ke_allowed"] is False and j["runtime"]["early_data"] is False
    finally:
        stop(p)


@NEEDS_315
@pytest.mark.parametrize("pool,expect_same", [(64, True), (0, False)])
def test_backend_pool_switch(backend, pool, expect_same):
    cfg, _ = _write(f"r2_pool{pool}", port=8481, mgmt_port=8482, extra={"backend": {"pool_size": pool}})
    p = start_proxy(cfg, port=8481, management=False)
    try:
        ports = [json.loads(https_request(client_context("pqc_browser"), 8481)["body"])["peer_port"] for _ in range(4)]
    finally:
        stop(p)
    assert (len(set(ports)) == 1) == expect_same

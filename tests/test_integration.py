"""Integration tests: real processes, real TLS over loopback.

Requires Python >= 3.15 for the test client (SSLContext.set_groups / SSLSocket.group)
and the lab PKI (scripts/gen_certs.sh lab/certs)."""
import json
import shutil
import ssl
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab import (CERTS, LAB, PROFILES, client_context, https_request, start_backend, start_proxy,  # noqa: E402
                 stop, write_config)
from pqproxy.config import hash_token  # noqa: E402

pytestmark = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="needs Python >= 3.15 client")
TOKEN = "test-token-please-change"

EXPECTED = {  # profile -> (permissive result, strict result)
    "pqc_browser": ("X25519MLKEM768", "X25519MLKEM768"),
    "pqc_no_keyshare": ("X25519MLKEM768", "X25519MLKEM768"),
    "classical_tls13": ("x25519", None),
    "classical_tls12": ("x25519", None),
}


@pytest.fixture(scope="module")
def backend():
    b = start_backend(port=9443)
    yield b
    stop(b)


def _log(name):
    p = LAB / "logs" / name
    recs = [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []
    return [r for r in recs if r.get("client_offer") != "unknown"]   # drop TCP port probes


def _proxy(tmpname, python=None, **kw):
    mgmt = kw.pop("mgmt", False)
    log = f"logs/{tmpname}.jsonl"
    (LAB / log).unlink(missing_ok=True)
    cfg = write_config(LAB / f"{tmpname}.json", session_log=log, **kw)
    return start_proxy(cfg, port=kw.get("port", 8443), management=mgmt,
                       **({"python": python} if python else {})), log


@pytest.mark.parametrize("mode", ["permissive", "strict"])
def test_enforcement_matrix(backend, mode):
    p, log = _proxy(f"it_{mode}", mode=mode, min_tls="TLSv1.2")
    try:
        for prof, exp in EXPECTED.items():
            want = exp[0] if mode == "permissive" else exp[1]
            if want is None:
                with pytest.raises(ssl.SSLError):
                    https_request(client_context(prof), 8443)
            else:
                r = https_request(client_context(prof), 8443)
                assert r["group"].lower() == want.lower(), prof
                assert r["status"] == 200
                seen = json.loads(r["body"])["headers"]
                assert seen["X-PQC-Status"] == ("full_pqc" if "MLKEM" in want else "degraded")
    finally:
        time.sleep(0.3)
        stop(p)
    recs = _log(f"it_{mode}.jsonl")
    assert len(recs) == len(EXPECTED)
    for r in recs:
        if r["pqc_status"] in ("full_pqc", "degraded"):
            assert r["group_source"] == "native"
        if mode == "strict" and r["client_offer"] == "classical_only":
            assert r["pqc_status"] == "rejected" and r["outcome"] == "closed_in_handshake"


def test_inferred_detection_agrees_with_native(backend):
    """Run the proxy on Python 3.13 (no SSLSocket.group) and check that the
    ClientHello-based inference matches the group the client actually got."""
    import os, subprocess
    py313 = os.environ.get("PQPROXY_PY313") or shutil.which("python3.13")
    if not py313:
        pytest.skip("python3.13 not installed")
    probe = subprocess.run([py313, "-c", "import ssl; print(ssl.OPENSSL_VERSION_INFO >= (3,5,0,0,0))"],
                           capture_output=True, text=True)
    if probe.stdout.strip() != "True":
        pytest.skip(f"{py313} is not linked to OpenSSL >= 3.5 (set PQPROXY_PY313 to a suitable interpreter)")
    p, log = _proxy("it_inferred", python=py313, mode="permissive", min_tls="TLSv1.2")
    observed = {}
    try:
        for prof in EXPECTED:
            observed[prof] = https_request(client_context(prof), 8443)["group"].lower()
    finally:
        time.sleep(0.3)
        stop(p)
    recs = _log("it_inferred.jsonl")
    assert all(r["group_source"] == "inferred" for r in recs)
    assert sorted(r["group"].lower() for r in recs) == sorted(observed.values())


@pytest.mark.parametrize("method,body,status", [("GET", b"", 200), ("POST", b"x" * 70000, 201), ("PUT", b"{}", 200),
                                                ("PATCH", b"a", 200), ("DELETE", b"", 200), ("HEAD", b"", 200),
                                                ("OPTIONS", b"", 200)])
def test_all_methods_forwarded(backend, method, body, status):
    p, _ = _proxy(f"it_m_{method}")
    try:
        r = https_request(client_context("pqc_browser"), 8443, method, "/echo", body)
        assert r["status"] == status
        if method != "HEAD":
            j = json.loads(r["body"])
            assert j["method"] == method and j["body_len"] == len(body)
        assert r["head"].count("Set-Cookie") == 2           # duplicate headers preserved
    finally:
        stop(p)


def test_method_allowlist_and_chunked_response(backend):
    p, _ = _proxy("it_allow", extra={"http": {"allowed_methods": ["GET"]}})
    try:
        assert https_request(client_context("pqc_browser"), 8443, "POST", "/echo", b"x")["status"] == 405
        r = https_request(client_context("pqc_browser"), 8443, "GET", "/chunked/50000")
        assert r["status"] == 200 and "chunked" in r["head"].lower()
    finally:
        stop(p)


def test_backend_mutual_tls(backend):
    b2 = start_backend(port=9444, mtls=True)
    try:
        p, _ = _proxy("it_mtls", backend_port=9444, backend_mtls=True)
        try:
            j = json.loads(https_request(client_context("pqc_browser"), 8443)["body"])
            assert j["client_cert_subject"]["commonName"] == "proxy-client"
        finally:
            stop(p)
        p, _ = _proxy("it_nomtls", backend_port=9444, backend_mtls=False)
        try:
            assert https_request(client_context("pqc_browser"), 8443)["status"] == 502   # backend refuses proxy
        finally:
            stop(p)
    finally:
        stop(b2)


def _api(path, method="GET", body=None, token=TOKEN, port=8080):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_management_auth_hot_reload_and_cert_validation(backend):
    p, _ = _proxy("it_mgmt", mgmt=True, token_hash=hash_token(TOKEN))
    try:
        time.sleep(0.5)
        assert _api("/api/status", token="wrong")[0] == 401
        assert _api("/api/status")[1]["mode"] == "permissive"
        # classical client accepted, then switch to strict at runtime without restart
        assert https_request(client_context("classical_tls13"), 8443)["status"] == 200
        st, j = _api("/api/mode", "PUT", {"mode": "strict"})
        assert st == 200
        time.sleep(1.5)
        with pytest.raises(ssl.SSLError):
            https_request(client_context("classical_tls13"), 8443)
        assert https_request(client_context("pqc_browser"), 8443)["status"] == 200
        # invalid changes are rejected before commit
        assert _api("/api/config", "PATCH", {"external_tls": {"pqc_groups": ["X25519Kyber768Draft00"]}})[0] == 400
        assert _api("/api/config", "PATCH", {"revision": 99})[0] == 400
        mismatched = {"cert_pem": (CERTS / "mldsa44" / "server.crt").read_text(),
                      "key_pem": (CERTS / "ecdsa-p256" / "server.key").read_text()}
        assert _api("/api/certificate", "PUT", mismatched)[0] == 400
        good = {"cert_pem": (CERTS / "mldsa44" / "server.crt").read_text(),
                "key_pem": (CERTS / "mldsa44" / "server.key").read_text()}
        assert _api("/api/certificate", "PUT", good)[0] == 200
        time.sleep(1.5)
        r = https_request(client_context("pqc_browser"), 8443)
        assert r["server_sigalg"] == "mldsa44"
        # brute force is throttled
        for _ in range(12):
            _api("/api/status", token="bad")
        assert _api("/api/status", token="bad")[0] == 429
        audit = [json.loads(l) for l in (LAB / "logs" / "audit.jsonl").read_text().splitlines()]
        assert any(a["event"] == "mode_changed" for a in audit)
        mc = [a for a in audit if a["event"] == "mode_changed"][-1]
        assert mc["old_mode"] != mc["new_mode"] and mc["old_policy"] != mc["new_policy"]   # R2: policy in audit
    finally:
        stop(p)


def test_dual_certificate_selection(backend):
    """ML-DSA and ECDSA certificates side by side: PQ-capable clients get
    ML-DSA, others get ECDSA (selection by the client's signature_algorithms)."""
    p, _ = _proxy("it_dual", cert_algs=("mldsa44", "ecdsa-p256"))
    try:
        assert https_request(client_context("pqc_browser"), 8443)["server_sigalg"] == "mldsa44"
        ctx = client_context("pqc_browser")
        ctx.set_server_sigalgs("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256")   # algorithms the client accepts from the server
        assert https_request(ctx, 8443)["server_sigalg"] == "ecdsa_secp256r1_sha256"
    finally:
        stop(p)

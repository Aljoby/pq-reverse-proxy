"""R2 tests: TLS 1.3 resumption never bypasses the current group policy.

* Strict: a ticket (even from a full_pqc session) is never resumed without a fresh ML-KEM share.
* A runtime policy change invalidates every outstanding ticket (new SSLContext, new ticket key).
* psk_ke (resumption without a fresh key exchange) is refused; checked with tlslite-ng, the only
  readily available client that can offer psk_ke alone.
* Tickets carry no early-data allowance (0-RTT is never accepted)."""
import json
import os
import shutil
import ssl
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT))
from lab import LAB, start_backend, start_proxy, stop, write_config  # noqa: E402
from pqproxy.config import hash_token  # noqa: E402

pytestmark = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="needs Python >= 3.15 client")
import resumption as R  # noqa: E402

HAVE_OPENSSL_CLI = Path(R.OPENSSL).exists() or shutil.which(R.OPENSSL)
try:
    import tlslite  # noqa: F401
    HAVE_TLSLITE = True
except ImportError:
    HAVE_TLSLITE = False

PORT, MPORT = 8491, 8492


@pytest.fixture(scope="module")
def backend():
    b = start_backend(port=9463)
    yield b
    stop(b)


def _proxy(name, mode):
    log = f"logs/{name}.jsonl"
    (LAB / log).unlink(missing_ok=True)
    cfg = write_config(LAB / f"{name}.json", mode=mode, port=PORT, mgmt_port=MPORT, session_log=log,
                       token_hash=hash_token(R.TOKEN), extra={"backend": {"url": "https://127.0.0.1:9463"}})
    p = start_proxy(cfg, port=PORT, management=True)
    time.sleep(0.5)
    return p, log


def _py_session(groups):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(groups)
    return ctx


@pytest.mark.skipif(not HAVE_OPENSSL_CLI, reason="OpenSSL >= 3.5 CLI not found")
def test_strict_never_resumes_without_fresh_mlkem(backend, tmp_path):
    p, log = _proxy("r2_res_strict", "strict")
    try:
        t = tmp_path / "pq.sess"
        first = R.s_client(PORT, "X25519MLKEM768", sess_out=t)
        assert first["established"] and first["tickets_received"] == 2
        classical = R.s_client(PORT, "X25519", sess_in=t)
        assert not classical["established"]
        assert R.last_record(log)["outcome"] == "closed_in_handshake"
        pq = R.s_client(PORT, "X25519MLKEM768", sess_in=t)
        assert pq["reused"] and pq["negotiated_group"] == "X25519MLKEM768"
        rec = R.last_record(log)
        assert rec["resumed"] and rec["psk_mode"] == "psk_dhe_ke" and rec["pqc_status"] == "full_pqc"
    finally:
        stop(p)


@pytest.mark.skipif(not HAVE_OPENSSL_CLI, reason="OpenSSL >= 3.5 CLI not found")
def test_policy_change_invalidates_tickets(backend, tmp_path):
    p, log = _proxy("r2_res_switch", "permissive")
    try:
        t = tmp_path / "deg.sess"
        assert R.s_client(PORT, "X25519", sess_out=t)["established"]
        assert R.s_client(PORT, "X25519", sess_in=t)["reused"]                 # same context: resumes
        R.api(MPORT, "/api/mode", "PUT", {"mode": "strict"})
        assert R.wait_mode(MPORT, "strict")
        time.sleep(1.0)
        assert not R.s_client(PORT, "X25519", sess_in=t)["established"]        # refused in handshake
        again = R.s_client(PORT, "X25519MLKEM768:X25519", sess_in=t)
        assert again["established"] and not again["reused"]                  # full handshake, ML-KEM
        assert again["negotiated_group"] == "X25519MLKEM768"
    finally:
        stop(p)


@pytest.mark.skipif(not HAVE_OPENSSL_CLI, reason="OpenSSL >= 3.5 CLI not found")
def test_no_early_data_allowance(backend, tmp_path):
    p, log = _proxy("r2_res_0rtt", "permissive")
    try:
        t = tmp_path / "s.sess"
        R.s_client(PORT, "X25519MLKEM768", sess_out=t)
        ed = tmp_path / "ed.txt"
        ed.write_bytes(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        r = R.s_client(PORT, "X25519MLKEM768", sess_in=t, extra=("-early_data", str(ed)))
        assert r["early_data"] == ["Early data was not sent"]
        assert R.last_record(log)["early_data_offered"] is False
    finally:
        stop(p)


@pytest.mark.skipif(not HAVE_TLSLITE, reason="tlslite-ng not installed")
@pytest.mark.parametrize("mode,first,resume,expect", [
    ("permissive", ["x25519"], ["x25519"], "full_handshake"),
    ("strict", ["x25519mlkem768"], ["x25519mlkem768"], "full_handshake"),
    ("strict", ["x25519mlkem768"], ["x25519"], "refused"),
])
def test_psk_ke_only_is_refused(backend, mode, first, resume, expect):
    p, log = _proxy(f"r2_res_pskke_{mode}_{resume[0]}", mode)
    try:
        r = R.tlslite_full_then_resume(PORT, first, ["psk_ke"], resume)
        rec = R.last_record(log)
        assert rec["psk_offered"] and rec["psk_modes_offered"] == ["psk_ke"]
        if expect == "full_handshake":
            assert r["resume"]["established"] and not r["resume"]["resumed"]
            assert rec["resumed"] is False
        else:
            assert not r["resume"]["established"] and rec["outcome"] == "closed_in_handshake"
    finally:
        stop(p)

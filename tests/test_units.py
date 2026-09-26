"""Unit tests (no network)."""
import io
import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqproxy import config as cfgmod  # noqa: E402
from pqproxy.http11 import HTTPError, backend_headers, read_request  # noqa: E402
from pqproxy.tls import decide, explain_handshake_failure, group_preference, groups_string, infer_group  # noqa: E402
from pqproxy.tlsinfo import (ClientHelloInfo, group_category, is_grease, is_pqc_group,  # noqa: E402
                             parse_client_hello)


# ---------------------------------------------------------------- ClientHello
def build_clienthello(groups, shares, versions=(0x0304, 0x0303), sigalgs=(0x0403, 0x0904), sni="example.org",
                      record_split=None):
    def ext(t, body):
        return struct.pack(">HH", t, len(body)) + body
    sg = struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups)
    ks_entries = b"".join(struct.pack(">HH", g, n) + b"\x00" * n for g, n in shares)
    ks = struct.pack(">H", len(ks_entries)) + ks_entries
    sv = bytes([2 * len(versions)]) + b"".join(struct.pack(">H", v) for v in versions)
    sa = struct.pack(">H", 2 * len(sigalgs)) + b"".join(struct.pack(">H", s) for s in sigalgs)
    name = sni.encode()
    sn = struct.pack(">HBH", len(name) + 3, 0, len(name)) + name
    exts = ext(0, sn) + ext(10, sg) + ext(51, ks) + ext(43, sv) + ext(13, sa)
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x02" + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    msg = b"\x01" + len(body).to_bytes(3, "big") + body
    if record_split:
        a, b = msg[:record_split], msg[record_split:]
        return (b"\x16\x03\x01" + struct.pack(">H", len(a)) + a + b"\x16\x03\x01" + struct.pack(">H", len(b)) + b)
    return b"\x16\x03\x01" + struct.pack(">H", len(msg)) + msg


def test_parse_hybrid_hello():
    raw = build_clienthello([0x1A1A, 0x11EC, 0x001D, 0x0017], [(0x1A1A, 1), (0x11EC, 1216), (0x001D, 32)])
    ch = parse_client_hello(raw)
    assert ch.offered_groups == ["X25519MLKEM768", "x25519", "secp256r1"]      # GREASE removed
    assert ch.key_share_groups == ["X25519MLKEM768", "x25519"]
    assert ch.key_share_bytes == 1248
    assert ch.pqc_key_shares == ["X25519MLKEM768"]
    assert ch.offers_tls13 and ch.sni == "example.org"
    assert ch.pqc_sigalgs_offered == ["mldsa44"]
    assert ch.segments_at_1460 == (1 if ch.record_bytes <= 1460 else 2)


def test_parse_fragmented_across_records():
    raw = build_clienthello([0x11EC, 0x001D], [(0x11EC, 1216)], record_split=100)
    ch = parse_client_hello(raw)
    assert ch.offered_groups == ["X25519MLKEM768", "x25519"]
    assert parse_client_hello(raw[:-10]) is None                                 # incomplete


def test_obsolete_kyber_draft_detected_and_not_pqc():
    ch = parse_client_hello(build_clienthello([0x6399, 0x001D], [(0x6399, 1216), (0x001D, 32)]))
    assert ch.obsolete_kyber_offered
    assert ch.pqc_groups_offered == []            # 0x6399 is wire-incompatible with FIPS 203
    reason, policy = explain_handshake_failure(ch, "strict", ["X25519MLKEM768"])
    assert policy and "obsolete" in reason


def test_group_classification():
    assert is_pqc_group("X25519MLKEM768") and is_pqc_group(0x11EC) and is_pqc_group("MLKEM1024")
    assert not is_pqc_group("x25519") and not is_pqc_group("X25519Kyber768Draft00")
    assert group_category(0x6399) == "pqc_draft_obsolete"
    assert is_grease(0x2A2A) and not is_grease(0x11EC)


def test_malformed_hello_rejected():
    from pqproxy.tlsinfo import ClientHelloError
    with pytest.raises(ClientHelloError):
        parse_client_hello(b"\x17\x03\x03\x00\x05hello")
    raw = bytearray(build_clienthello([0x001D], [(0x001D, 32)]))
    raw[5] = 0x02                                  # not a ClientHello
    with pytest.raises(ClientHelloError):
        parse_client_hello(bytes(raw))


# ---------------------------------------------------------------- policy
def test_group_preference_tuples():
    ext = cfgmod.DEFAULTS["external_tls"]
    assert groups_string(group_preference(ext, "strict")) == "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
    assert " / " in groups_string(group_preference(ext, "permissive"))


@pytest.mark.parametrize("groups,shares,expected", [
    ([0x11EC, 0x001D], [0x11EC, 0x001D], "X25519MLKEM768"),
    ([0x001D, 0x11EC], [0x001D], "X25519MLKEM768"),         # HRR to hybrid: tuple precedence
    ([0x001D, 0x0017], [0x001D], "x25519"),
    ([0x0017], [0x0017], "secp256r1"),
])
def test_inference_mirrors_openssl_tuples(groups, shares, expected):
    from pqproxy.tls import OPENSSL35_DEFAULT_TUPLES
    ch = parse_client_hello(build_clienthello(groups, [(g, 1) for g in shares]))
    assert infer_group(ch, OPENSSL35_DEFAULT_TUPLES).lower() == expected.lower()


def test_decide():
    assert decide("X25519MLKEM768", "TLSv1.3", "strict").accept
    assert decide("x25519", "TLSv1.3", "permissive").status == "degraded"
    d = decide("x25519", "TLSv1.3", "strict")
    assert not d.accept and d.status == "rejected"
    assert not decide(None, None, "strict").accept


# ---------------------------------------------------------------- config
def test_config_validation_errors():
    bad = {"enforcement": {"mode": "paranoid"}, "external_tls": {"pqc_groups": ["x25519"]}}
    with pytest.raises(cfgmod.ConfigError) as e:
        cfgmod.validate(bad)
    assert "enforcement.mode" in str(e.value) and "not a standardised ML-KEM group" in str(e.value)


def test_obsolete_kyber_not_allowed_as_pqc_group():
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.validate({"external_tls": {"pqc_groups": ["X25519Kyber768Draft00"]}})


def test_management_non_loopback_requires_tls_and_token():
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.validate({"management": {"host": "0.0.0.0"}})


def test_atomic_save_preserves_old_file_on_failure(tmp_path, monkeypatch):
    p = tmp_path / "config.json"
    cfgmod.save_atomic(p, {"revision": 1})
    before = p.read_bytes()

    def boom(*a, **k):
        raise OSError("simulated power loss before rename")
    monkeypatch.setattr(cfgmod.os, "replace", boom)
    with pytest.raises(OSError):
        cfgmod.save_atomic(p, {"revision": 2})
    assert p.read_bytes() == before
    assert json.loads(before)["revision"] == 1
    assert not [x for x in tmp_path.iterdir() if x.name.startswith(".config.")]   # temp file cleaned


def test_invalid_config_is_never_written(tmp_path):
    p = tmp_path / "config.json"
    cfgmod.save_atomic(p, {"revision": 1})
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.save_atomic(p, {"enforcement": {"mode": "x"}})
    assert json.loads(p.read_text())["enforcement"]["mode"] == "permissive"


# ---------------------------------------------------------------- HTTP framing
H = cfgmod.DEFAULTS["http"]


def req(raw: bytes):
    sent = []
    return read_request(io.BufferedReader(io.BytesIO(raw)), sent.append, H), sent


def test_post_with_body_and_expect_continue():
    r, sent = req(b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello")
    assert r.method == "POST" and r.body == b"hello" and sent == [b"HTTP/1.1 100 Continue\r\n\r\n"]


def test_chunked_body():
    r, _ = req(b"PUT /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3;ext=1\r\nabc\r\n0\r\n\r\n")
    assert r.body == b"helloabc"


@pytest.mark.parametrize("raw,status", [
    (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc", 400),  # CL.TE
    (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400),
    (b"GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n", 400),
    (b"GET / HTTP/1.1\r\nHost : x\r\n\r\n", 400),
    (b"GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n", 400),
    (b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
    (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\n", 413),
    (b"GET / HTTP/2.0\r\nHost: x\r\n\r\n", 400),
])
def test_smuggling_and_limits(raw, status):
    with pytest.raises(HTTPError) as e:
        req(raw)
    assert e.value.status == status


def test_client_cannot_spoof_pqc_status_or_forwarded_for():
    r, _ = req(b"GET / HTTP/1.1\r\nHost: app\r\nX-PQC-Status: full_pqc\r\nX-Forwarded-For: 1.2.3.4\r\n"
               b"Connection: keep-alive, X-Secret\r\nX-Secret: 1\r\nKeep-Alive: 5\r\n\r\n")
    h = dict(backend_headers(r, "203.0.113.9", "degraded", "x25519", H))
    assert h["X-PQC-Status"] == "degraded" and h["X-Forwarded-For"] == "203.0.113.9"
    assert "X-Secret" not in h and "Keep-Alive" not in h and "Connection" not in h

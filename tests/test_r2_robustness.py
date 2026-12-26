"""R2 regression: connection-level errors must not stop the accept loop.

Before R2, a client that reset its TCP connection between accept() and the proxy's setsockopt() (or any
non-timeout accept() error) raised out of the acceptor thread: the process stayed up but accepted nothing
more. Found while load-testing with abortive (SO_LINGER 0) client closes in the R2 campaign.
"""
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT))
from lab import LAB, client_context, https_request, start_backend, start_proxy, stop, write_config  # noqa: E402

# The client side (set_groups, SSLSocket.group) needs Python >= 3.15; the CI job on 3.15 runs this test.
pytestmark = pytest.mark.skipif(not hasattr(ssl.SSLContext, "set_groups"), reason="needs Python >= 3.15 client")

PORT, BACKEND = 8495, 9467
LINGER0 = struct.pack("ii", 1, 0)


def _rst_connect(send: bytes = b""):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
    if send:
        s.sendall(send)
        time.sleep(0.01)
    s.close()


def _client_hello() -> bytes:
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = client_context("pqc_browser").wrap_bio(inc, out, server_hostname="localhost")
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def test_reset_connections_do_not_stop_listener():
    b = start_backend(port=BACKEND, cert="backend-ecdsa")
    cfg = write_config(LAB / "test_rst.json", port=PORT, mgmt_port=PORT + 1, backend_port=BACKEND,
                       session_log="logs/test_rst.jsonl")
    p = start_proxy(cfg, port=PORT, management=False)
    try:
        for _ in range(20):                 # bare TCP connect, reset before any TLS byte
            _rst_connect()
        ch = _client_hello()
        assert ch[:1] == b"\x16"            # a TLS handshake record
        for _ in range(10):                 # reset in the middle of the handshake, after the ClientHello
            _rst_connect(ch)
        time.sleep(0.3)
        r = https_request(client_context("pqc_browser"), PORT)
        assert r["status"] == 200 and r["group"] == "X25519MLKEM768"
        assert p.poll() is None
    finally:
        stop(p, b)

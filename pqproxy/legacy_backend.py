"""A stand-in 'legacy' HTTPS service for tests and benchmarks.

Classical TLS only (it deliberately offers no ML-KEM group and allows TLS 1.2),
supports every method, echoes request metadata as JSON, and can require a
client certificate to demonstrate proxy->backend mutual TLS.
Endpoints: /echo (JSON echo), /bytes/<n> (n-byte body), /chunked/<n> (no Content-Length).
"""
from __future__ import annotations

import argparse
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LegacyApp/1.0"
    disable_nagle_algorithm = True     # avoid the 40 ms Nagle/delayed-ACK stall

    def log_message(self, *a):
        pass

    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _handle(self):
        body = self._body()
        p = self.path.split("?")[0]
        if p.startswith("/bytes/"):
            n = int(p.split("/")[2])
            out, ctype = b"x" * n, "application/octet-stream"
        elif p.startswith("/chunked/"):
            n = int(p.split("/")[2])
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            left = n
            while left:
                c = min(left, 8192)
                self.wfile.write(b"%x\r\n" % c + b"y" * c + b"\r\n")
                left -= c
            self.wfile.write(b"0\r\n\r\n")
            return
        else:
            peer = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else None
            out = json.dumps({
                "method": self.command, "path": self.path, "body_len": len(body),
                "body_sha_prefix": body[:32].decode("latin-1"),
                "headers": {k: v for k, v in self.headers.items()},
                "client_cert_subject": dict(x[0] for x in peer["subject"]) if peer else None,
                "backend_tls": self.connection.version() if isinstance(self.connection, ssl.SSLSocket) else None,
                "peer_port": self.client_address[1],     # identifies the internal connection (pooling tests)
            }).encode()
            ctype = "application/json"
        self.send_response(201 if self.command == "POST" else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _handle


def make_server(host, port, cert, key, ca=None, require_client_cert=False):
    srv = ThreadingHTTPServer((host, port), H)
    srv.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    if hasattr(ctx, "set_groups"):
        ctx.set_groups("X25519:secp256r1")       # a legacy stack: no ML-KEM
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(ca)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9443)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--ca")
    ap.add_argument("--require-client-cert", action="store_true")
    a = ap.parse_args()
    make_server(a.host, a.port, a.cert, a.key, a.ca, a.require_client_cert).serve_forever()


if __name__ == "__main__":
    main()

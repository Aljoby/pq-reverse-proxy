"""Minimal, defensive HTTP/1.1 reverse-proxy data path.

Supports all common methods with request bodies (Content-Length or chunked),
persistent connections on both sides, streaming responses, and the framing
rules of RFC 9112 that prevent request smuggling (reject Content-Length +
Transfer-Encoding, reject conflicting Content-Length values, reject obsolete
line folding and whitespace before the colon).
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
from dataclasses import dataclass, field
from urllib.parse import urlsplit

TOKEN_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-connection", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
}
# Headers the proxy sets for the backend; client-supplied copies are removed so
# that a client cannot spoof its own PQC status or origin to the legacy server.
PROXY_SET = {"x-pqc-status", "x-pqc-group", "x-forwarded-for", "x-forwarded-proto",
             "x-forwarded-host", "forwarded"}

REASONS = {400: "Bad Request", 405: "Method Not Allowed", 408: "Request Timeout",
           411: "Length Required", 413: "Content Too Large", 414: "URI Too Long",
           431: "Request Header Fields Too Large", 501: "Not Implemented",
           502: "Bad Gateway", 504: "Gateway Timeout"}


class HTTPError(Exception):
    def __init__(self, status: int, msg: str = "", close: bool = True):
        super().__init__(msg or REASONS.get(status, ""))
        self.status, self.close = status, close


@dataclass
class Request:
    method: str
    target: str
    version: str
    headers: list = field(default_factory=list)   # [(name, value)] preserving order/case
    body: bytes = b""
    keep_alive: bool = True

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None


def _readline(rfile, limit: int) -> bytes:
    line = rfile.readline(limit + 1)
    if len(line) > limit:
        raise HTTPError(431, "header line too long")
    return line


def read_request(rfile, wfile_send, hcfg: dict) -> Request | None:
    """Read one request. Returns None on clean EOF before a request line."""
    max_hdr = int(hcfg["max_header_bytes"])
    line = rfile.readline(8192 + 1)
    if not line:
        return None
    if len(line) > 8192:
        raise HTTPError(414)
    if line in (b"\r\n", b"\n"):          # tolerate one leading empty line (RFC 9112 2.2)
        line = rfile.readline(8192 + 1)
        if not line:
            return None
    parts = line.rstrip(b"\r\n").split(b" ")
    if len(parts) != 3:
        raise HTTPError(400, "malformed request line")
    method, target, version = parts
    if not TOKEN_RE.match(method):
        raise HTTPError(400, "invalid method token")
    if version not in (b"HTTP/1.1", b"HTTP/1.0"):
        raise HTTPError(400, "unsupported HTTP version")
    if not target.startswith(b"/"):
        raise HTTPError(400, "only origin-form request targets are accepted")
    req = Request(method.decode("ascii"), target.decode("latin-1"), version.decode("ascii"))
    total = len(line)
    while True:
        h = _readline(rfile, max_hdr)
        total += len(h)
        if total > max_hdr:
            raise HTTPError(431)
        if h in (b"\r\n", b"\n", b""):
            break
        if h[:1] in (b" ", b"\t"):
            raise HTTPError(400, "obsolete line folding")
        if b":" not in h:
            raise HTTPError(400, "malformed header")
        name, value = h.split(b":", 1)
        if not TOKEN_RE.match(name):
            raise HTTPError(400, "invalid header name")
        req.headers.append((name.decode("latin-1"), value.strip().decode("latin-1")))
        if len(req.headers) > int(hcfg["max_headers"]):
            raise HTTPError(431, "too many headers")

    conn_tokens = {t.strip().lower() for v in [req.header("connection") or ""] for t in v.split(",")}
    if req.version == "HTTP/1.1":
        req.keep_alive = "close" not in conn_tokens
    else:
        req.keep_alive = "keep-alive" in conn_tokens

    te = [v for k, v in req.headers if k.lower() == "transfer-encoding"]
    cl = [v for k, v in req.headers if k.lower() == "content-length"]
    if te and cl:
        raise HTTPError(400, "both Transfer-Encoding and Content-Length")
    max_body = int(hcfg["max_body_bytes"])
    if (req.header("expect") or "").lower() == "100-continue" and (te or cl):
        if cl and cl[0].isdigit() and int(cl[0]) > max_body:
            raise HTTPError(413)
        wfile_send(b"HTTP/1.1 100 Continue\r\n\r\n")
    if te:
        if ",".join(te).strip().lower() != "chunked":
            raise HTTPError(501, "unsupported transfer-coding")
        req.body = _read_chunked(rfile, max_body)
    elif cl:
        vals = {v.strip() for c in cl for v in c.split(",")}
        if len(vals) != 1 or not next(iter(vals)).isdigit():
            raise HTTPError(400, "invalid Content-Length")
        n = int(next(iter(vals)))
        if n > max_body:
            raise HTTPError(413)
        req.body = rfile.read(n)
        if len(req.body) != n:
            raise HTTPError(400, "truncated body")
    return req


def _read_chunked(rfile, limit: int) -> bytes:
    out = bytearray()
    while True:
        line = rfile.readline(1024)
        if not line.endswith(b"\n"):
            raise HTTPError(400, "bad chunk size line")
        size_s = line.split(b";", 1)[0].strip()
        try:
            size = int(size_s, 16)
        except ValueError:
            raise HTTPError(400, "bad chunk size")
        if size == 0:
            while True:                              # discard trailers
                t = rfile.readline(8192)
                if t in (b"\r\n", b"\n", b""):
                    return bytes(out)
        if len(out) + size > limit:
            raise HTTPError(413)
        chunk = rfile.read(size)
        if len(chunk) != size or rfile.read(2) not in (b"\r\n",):
            raise HTTPError(400, "truncated chunk")
        out += chunk


def error_response(status: int, detail: str = "", close: bool = True) -> bytes:
    body = f"{status} {REASONS.get(status, '')}\n".encode()
    hdr = [f"HTTP/1.1 {status} {REASONS.get(status, '')}", "Content-Type: text/plain; charset=utf-8",
           f"Content-Length: {len(body)}", "Cache-Control: no-store"]
    if status == 405 and detail:
        hdr.append(f"Allow: {detail}")
    if close:
        hdr.append("Connection: close")
    return ("\r\n".join(hdr) + "\r\n\r\n").encode("latin-1") + body


class Backend:
    """Shared pool of persistent connections to the legacy backend.

    Connections are reused across client connections (not per thread), so a
    new external TLS session does not force a new internal TLS handshake."""

    def __init__(self, cfg: dict, ctx: ssl.SSLContext | None, pool_size: int | None = None):
        u = urlsplit(cfg["backend"]["url"])
        self.https = u.scheme == "https"
        self.host = u.hostname
        self.port = u.port or (443 if self.https else 80)
        self.base_path = u.path.rstrip("/")
        self.timeout = float(cfg["backend"]["timeout"])
        self.server_hostname = cfg["backend"]["server_hostname"] or self.host
        self.ctx = ctx
        self._idle: list = []
        self._lock = threading.Lock()
        # pool_size = 0 disables pooling: every request opens (and closes) its own internal
        # connection, which is the like-for-like comparison with direct access.
        self.pool_size = int(cfg["backend"].get("pool_size", 64) if pool_size is None else pool_size)

    def _new(self):
        if self.https:
            c = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
            if self.server_hostname != self.host:
                # dial the configured address but send SNI / verify against server_hostname
                def connect(c=c):
                    sock = socket.create_connection((self.host, self.port), self.timeout)
                    c.sock = self.ctx.wrap_socket(sock, server_hostname=self.server_hostname)
                c.connect = connect
        else:
            c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

        def connect_nodelay(c=c, _orig=c.connect):
            _orig()
            c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.connect = connect_nodelay
        return c

    def _acquire(self):
        with self._lock:
            if self._idle:
                return self._idle.pop(), True
        return self._new(), False

    def release(self, conn, reusable: bool):
        if reusable:
            with self._lock:
                if len(self._idle) < self.pool_size:
                    self._idle.append(conn)
                    return
        conn.close()

    def request(self, method: str, path: str, headers: list, body: bytes):
        """Send a request; returns (conn, response). Caller must call release()."""
        conn, reused = self._acquire()
        idempotent = method in ("GET", "HEAD", "OPTIONS", "PUT", "DELETE")
        for attempt in (0, 1):
            try:
                conn.putrequest(method, self.base_path + path, skip_host=True, skip_accept_encoding=True)
                for k, v in headers:
                    conn.putheader(k, v)
                if body or method in ("POST", "PUT", "PATCH"):
                    conn.putheader("Content-Length", str(len(body)))
                conn.endheaders(body if body else None)
                return conn, conn.getresponse()
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError,
                    http.client.CannotSendRequest, http.client.BadStatusLine):
                conn.close()
                if attempt == 0 and reused and idempotent:
                    conn, reused = self._new(), False      # stale pooled connection: retry once
                    continue
                raise


def backend_headers(req: Request, client_ip: str, pqc_status: str, group: str | None, hcfg: dict) -> list:
    listed = {t.strip().lower() for v in [req.header("connection") or ""] for t in v.split(",") if t.strip()}
    out = [(k, v) for k, v in req.headers
           if k.lower() not in HOP_BY_HOP and k.lower() not in listed
           and k.lower() not in PROXY_SET and k.lower() != "content-length" and k.lower() != "expect"]
    host = req.header("host")
    if host is None:
        raise HTTPError(400, "missing Host header")
    if hcfg["add_forwarded_headers"]:
        out.append(("X-Forwarded-For", client_ip))  # client-supplied value dropped: untrusted
        out.append(("X-Forwarded-Proto", "https"))
        out.append(("X-Forwarded-Host", host))
    if hcfg["forward_pqc_status_header"]:
        out.append(("X-PQC-Status", pqc_status))
        out.append(("X-PQC-Group", group or "unknown"))
    return out


def relay_response(send, resp: http.client.HTTPResponse, method: str, keep_alive: bool) -> tuple[int, int]:
    """Stream the backend response to the client. Returns (status, body_bytes)."""
    status = resp.status
    hdrs = [(k, v) for k, v in resp.getheaders() if k.lower() not in HOP_BY_HOP]
    no_body = method == "HEAD" or status in (204, 304) or 100 <= status < 200
    clen = resp.getheader("content-length")
    chunked_out = not no_body and clen is None
    lines = [f"HTTP/1.1 {status} {resp.reason}"] + [f"{k}: {v}" for k, v in hdrs]
    if chunked_out:
        lines.append("Transfer-Encoding: chunked")
    lines.append("Connection: " + ("keep-alive" if keep_alive else "close"))
    send(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    sent = 0
    if no_body:
        resp.read()
        return status, 0
    while True:
        chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
        if not chunk:
            break
        sent += len(chunk)
        send(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked_out else chunk)
    if chunked_out:
        send(b"0\r\n\r\n")
    return status, sent

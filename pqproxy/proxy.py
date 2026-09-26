"""Quantum-safe reverse proxy: data path.

Per connection (see docs/ARCHITECTURE.md for the sequence diagram):

  1. accept()                         raw TCP socket
  2. peek_client_hello()              MSG_PEEK: read offered groups / key shares
                                      / sigalgs without consuming bytes
  3. SSLContext.wrap_socket()         OpenSSL 3.5 performs the TLS 1.3 handshake
                                      with the configured group preference
  4. negotiated_group() + decide()    authoritative group (SSLSocket.group())
                                      -> full_pqc / degraded / rejected
  5. HTTP/1.1 loop                    parse -> validate -> forward over the
                                      internal TLS context -> stream response
  6. session log record               one JSON line per connection

The whole path is one Python process (no subprocess on the request path).
Concurrency: one thread per connection, bounded by max_connections, per process (OpenSSL releases the GIL
during handshakes and record processing) and optionally N worker processes
sharing the port via SO_REUSEPORT.
"""
from __future__ import annotations

import itertools
import logging
import os
import signal
import socket
import ssl
import threading
import time
from pathlib import Path

from . import config as cfgmod
from .http11 import (Backend, HTTPError, backend_headers, error_response, read_request,
                     relay_response)
from .logs import JsonlLog
from .tls import (build_external_context, build_internal_context, classify_offer, decide,
                  explain_handshake_failure, negotiated_group, runtime_capabilities)
from .tlsinfo import peek_client_hello

log = logging.getLogger("pqproxy")


class Runtime:
    """Holds the active configuration and TLS contexts; hot-reloads them when
    the configuration file changes. Each new connection takes a consistent
    snapshot; in-flight connections are never affected by a reload."""

    def __init__(self, cfg_path: str | os.PathLike):
        self.cfg_path = Path(cfg_path).resolve()
        self.base_dir = self.cfg_path.parent
        self._lock = threading.Lock()
        self._mtime = None
        self.snapshot = None
        self.reload(force=True)

    def _build(self):
        raw = cfgmod.load(self.cfg_path)
        cfg = cfgmod.resolve(raw, self.base_dir)
        ext = build_external_context(cfg)
        internal = build_internal_context(cfg)
        return {"cfg": cfg, "ext": ext, "backend": Backend(cfg, internal),
                "session_log": JsonlLog(cfg["logging"]["session_log"])}

    def reload(self, force: bool = False) -> bool:
        try:
            m = self.cfg_path.stat().st_mtime_ns
        except FileNotFoundError:
            return False
        if not force and m == self._mtime:
            return False
        with self._lock:
            if not force and m == self._mtime:
                return False
            try:
                snap = self._build()
            except Exception as e:                 # keep serving with the old snapshot
                if self.snapshot is None:
                    raise
                log.error("configuration reload rejected, keeping revision %s: %s",
                          self.snapshot["cfg"].get("revision"), e)
                self._mtime = m
                return False
            self.snapshot, self._mtime = snap, m
            c = snap["cfg"]
            log.info("configuration revision %s active: mode=%s groups=%s",
                     c.get("revision"), c["enforcement"]["mode"], c["external_tls"]["pqc_groups"])
            return True


_conn_ids = itertools.count(1)


def handle_connection(rt: Runtime, raw: socket.socket, addr) -> None:
    snap = rt.snapshot
    cfg, ext, backend, slog = snap["cfg"], snap["ext"], snap["backend"], snap["session_log"]
    mode = cfg["enforcement"]["mode"]
    tcfg, hcfg = cfg["external_tls"], cfg["http"]
    rec = {"conn": f"{os.getpid()}-{next(_conn_ids)}", "client_ip": addr[0], "mode": mode,
           "revision": cfg.get("revision")}
    t0 = time.perf_counter()
    ch, perr = peek_client_hello(raw, float(tcfg["handshake_timeout"]))
    if ch is not None:
        rec.update(sni=ch.sni, offered_groups=ch.offered_groups, key_share_groups=ch.key_share_groups,
                   clienthello_bytes=ch.record_bytes, clienthello_segments_at_1460=ch.segments_at_1460,
                   obsolete_kyber_offered=ch.obsolete_kyber_offered,
                   client_pqc_sigalgs=ch.pqc_sigalgs_offered, client_offer=classify_offer(ch))
    else:
        rec.update(client_offer="unknown", clienthello_error=perr)
    try:
        tls = ext.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError) as e:
        reason, policy = explain_handshake_failure(ch, mode, tcfg["pqc_groups"])
        err = str(e).upper()
        if not policy and any(k in err for k in ("CERTIFICATE_UNKNOWN", "UNKNOWN_CA", "BAD_CERTIFICATE")):
            reason = "client rejected the server certificate (untrusted CA or name mismatch)"
        status = "rejected" if policy else "handshake_error"
        rec.update(pqc_status=status, outcome="closed_in_handshake", reason=reason, tls_error=str(e)[:200],
                   handshake_ms=round((time.perf_counter() - t0) * 1e3, 3))
        slog.write(rec)
        _close(raw)
        return
    hs_ms = (time.perf_counter() - t0) * 1e3
    group, source = negotiated_group(tls, ch, cfg)
    dec = decide(group, tls.version(), mode)
    rec.update(tls_version=tls.version(), cipher_suite=(tls.cipher() or [None])[0], group=group,
               group_source=source, pqc_status=dec.status, reason=dec.reason,
               handshake_ms=round(hs_ms, 3), resumed=tls.session_reused)
    if hasattr(tls, "server_sigalg"):
        try:
            rec["server_sigalg"] = tls.server_sigalg()
        except Exception:
            pass
    if not dec.accept:                               # defence in depth (post-handshake)
        rec["outcome"] = "closed_after_handshake"
        slog.write(rec)
        _close(tls)
        return

    requests = 0
    status_counts: dict[int, int] = {}
    tls.settimeout(float(hcfg["idle_timeout"]))
    rfile = tls.makefile("rb", buffering=65536)
    send = tls.sendall
    allowed = set(hcfg["allowed_methods"])
    try:
        while requests < int(hcfg["max_requests_per_connection"]):
            try:
                req = read_request(rfile, send, hcfg)
            except HTTPError as e:
                send(error_response(e.status))
                status_counts[e.status] = status_counts.get(e.status, 0) + 1
                break
            except (socket.timeout, TimeoutError):
                break
            if req is None:
                break
            requests += 1
            if req.method not in allowed:
                send(error_response(405, ", ".join(sorted(allowed)), close=False))
                status_counts[405] = status_counts.get(405, 0) + 1
                if not req.keep_alive:
                    break
                continue
            keep = req.keep_alive and requests < int(hcfg["max_requests_per_connection"])
            bconn = None
            try:
                hdrs = backend_headers(req, addr[0], dec.status, group, hcfg)
                bconn, resp = backend.request(req.method, req.target, hdrs, req.body)
                st, _ = relay_response(send, resp, req.method, keep)
                backend.release(bconn, not resp.will_close)
                bconn = None
            except HTTPError as e:
                send(error_response(e.status))
                st, keep = e.status, False
            except (socket.timeout, TimeoutError):
                send(error_response(504))
                st, keep = 504, False
            except (OSError, ssl.SSLError, Exception) as e:  # never leak internals to the client
                log.warning("backend error: %s", e)
                try:
                    send(error_response(502))
                except OSError:
                    pass
                st, keep = 502, False
            finally:
                if bconn is not None:
                    bconn.close()
            status_counts[st] = status_counts.get(st, 0) + 1
            if not keep:
                break
    except (OSError, ssl.SSLError):
        pass
    finally:
        rec.update(outcome="served", requests=requests,
                   http_status={str(k): v for k, v in status_counts.items()},
                   duration_ms=round((time.perf_counter() - t0) * 1e3, 3))
        slog.write(rec)
        try:
            rfile.close()
        except Exception:
            pass
        _close(tls)


def _close(s):
    try:
        if isinstance(s, ssl.SSLSocket):
            s.settimeout(0.5)
            try:
                s.unwrap()
            except Exception:
                pass
        s.close()
    except Exception:
        pass


def make_listener(host: str, port: int, reuse_port: bool) -> socket.socket:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if reuse_port and hasattr(socket, "SO_REUSEPORT"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind((host, port))
    s.listen(1024)
    return s


def serve(rt: Runtime, listener: socket.socket, stop: threading.Event) -> None:
    cfg = rt.snapshot["cfg"]
    maxc = int(cfg["max_connections"])
    sem = threading.BoundedSemaphore(maxc)
    listener.settimeout(1.0)

    def run(conn, addr):
        try:
            handle_connection(rt, conn, addr)
        except Exception:
            log.exception("unhandled error")
            _close(conn)
        finally:
            sem.release()

    while not stop.is_set():
        try:
            conn, addr = listener.accept()
        except (socket.timeout, TimeoutError):
            rt.reload()
            continue
        except OSError:
            if stop.is_set():
                break
            raise
        rt.reload()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if not sem.acquire(timeout=5):
            _close(conn)
            continue
        threading.Thread(target=run, args=(conn, addr), daemon=True).start()


def run(cfg_path: str, workers: int | None = None, management: bool = True) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(process)d %(levelname)s %(message)s")
    rt = Runtime(cfg_path)
    cfg = rt.snapshot["cfg"]
    workers = workers or int(cfg["workers"])
    caps = runtime_capabilities()
    log.info("runtime: %s", caps)
    if caps["detection"] != "native":
        log.warning("Python %s has no SSLSocket.group(); negotiated groups are INFERRED from the "
                    "ClientHello and Strict mode is enforced post-handshake. Use Python >= 3.15 for "
                    "authoritative detection and in-handshake enforcement.", caps["python"])
    host, port = cfg["listen"]["host"], int(cfg["listen"]["port"])
    stop = threading.Event()
    children = []
    if workers > 1:
        for _ in range(workers):
            pid = os.fork()
            if pid == 0:
                signal.signal(signal.SIGTERM, lambda *a: stop.set())
                wrt = Runtime(cfg_path)
                serve(wrt, make_listener(host, port, True), stop)
                os._exit(0)
            children.append(pid)
    else:
        lst = make_listener(host, port, False)
        threading.Thread(target=serve, args=(rt, lst, stop), daemon=True, name="acceptor").start()
    log.info("listening on %s:%s (%d worker%s)", host, port, workers, "s" if workers > 1 else "")
    mgmt_srv = None
    if management and cfg["management"]["enabled"]:
        from .mgmt import start_management
        mgmt_srv = start_management(rt)

    def _term(*_):
        stop.set()
    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    try:
        while not stop.is_set():
            stop.wait(1.0)
            rt.reload()
    finally:
        for pid in children:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        if mgmt_srv:
            mgmt_srv.shutdown()

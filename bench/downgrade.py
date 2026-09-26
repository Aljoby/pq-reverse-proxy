"""Active-downgrade experiment (reviewer comment on passive vs active adversaries).

An on-path relay rewrites the client's ClientHello, deleting every ML-KEM
group from supported_groups and every ML-KEM key share, so that only X25519
remains -- the 'strip the PQC key share' attack. It then relays the rest of the
connection unmodified.

TLS 1.3 binds the full ClientHello into the transcript hash from which the
handshake traffic keys are derived and which the server signs in
CertificateVerify (RFC 8446, Sections 4.4.1, 7.1). A classical attacker who
cannot forge the server's signature or break X25519 in real time therefore
cannot make the downgrade *silent*: the client and the server compute
different transcripts and the handshake must fail. This script demonstrates
that empirically in both enforcement modes and records what each side sees.
"""
from __future__ import annotations

import json
import socket
import struct
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab import LAB, ROOT, client_context, start_backend, start_proxy, stop, write_config  # noqa: E402
from pqproxy.tlsinfo import is_pqc_group, parse_client_hello  # noqa: E402


def strip_pqc(record: bytes) -> bytes:
    """Rewrite a single-record ClientHello without ML-KEM groups/key shares."""
    assert record[0] == 0x16
    msg = record[5:]
    body = msg[4:]
    i = 2 + 32
    i += 1 + body[i]                                   # session id
    i += 2 + struct.unpack(">H", body[i:i + 2])[0]     # cipher suites
    i += 1 + body[i]                                   # compression
    head = body[:i]
    ext_total = struct.unpack(">H", body[i:i + 2])[0]
    exts = body[i + 2:i + 2 + ext_total]
    out = bytearray()
    j = 0
    while j < len(exts):
        et, el = struct.unpack(">HH", exts[j:j + 4])
        ed = exts[j + 4:j + 4 + el]
        j += 4 + el
        if et == 10:        # supported_groups
            gl = [struct.unpack(">H", ed[2 + k:4 + k])[0] for k in range(0, struct.unpack(">H", ed[:2])[0], 2)]
            gl = [g for g in gl if not is_pqc_group(g)]
            ed = struct.pack(">H", 2 * len(gl)) + b"".join(struct.pack(">H", g) for g in gl)
        elif et == 51:      # key_share
            n = struct.unpack(">H", ed[:2])[0]
            k, keep = 2, bytearray()
            while k < 2 + n:
                g, ln = struct.unpack(">HH", ed[k:k + 4])
                if not is_pqc_group(g):
                    keep += ed[k:k + 4 + ln]
                k += 4 + ln
            ed = struct.pack(">H", len(keep)) + bytes(keep)
        out += struct.pack(">HH", et, len(ed)) + ed
    new_body = head + struct.pack(">H", len(out)) + bytes(out)
    new_msg = b"\x01" + len(new_body).to_bytes(3, "big") + new_body
    return record[:3] + struct.pack(">H", len(new_msg)) + new_msg


def mitm(listen_port: int, target_port: int, log: dict, ready: threading.Event):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", listen_port))
    ls.listen()
    ready.set()
    c, _ = ls.accept()
    s = socket.create_connection(("127.0.0.1", target_port))
    hdr = c.recv(5, socket.MSG_WAITALL)
    rec = hdr + c.recv(struct.unpack(">H", hdr[3:5])[0], socket.MSG_WAITALL)
    before = parse_client_hello(rec)
    rewritten = strip_pqc(rec)
    after = parse_client_hello(rewritten)
    log["client_offered"] = before.offered_groups
    log["after_rewrite"] = after.offered_groups
    s.sendall(rewritten)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    t = threading.Thread(target=pipe, args=(s, c), daemon=True)
    t.start()
    pipe(c, s)
    t.join(2)
    ls.close()


def run(mode: str, port=38443, mitm_port=38444):
    cfg = write_config(LAB / f"dg_{mode}.json", mode=mode, port=port, mgmt_port=port + 1,
                       session_log=f"logs/downgrade_{mode}.jsonl")
    Path(ROOT / "lab" / f"logs/downgrade_{mode}.jsonl").unlink(missing_ok=True)
    p = start_proxy(cfg, port=port, management=False)
    res = {"mode": mode}
    try:
        ready = threading.Event()
        th = threading.Thread(target=mitm, args=(mitm_port, port, res, ready), daemon=True)
        th.start()
        ready.wait()
        ctx = client_context("pqc_browser")
        try:
            s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", mitm_port), 5), server_hostname="localhost")
            res["client_result"] = f"handshake completed, group={s.group()}  (SILENT DOWNGRADE)"
            s.close()
        except Exception as e:
            res["client_result"] = f"handshake aborted: {type(e).__name__}: {str(e)[:120]}"
        th.join(3)
    finally:
        stop(p)
    import time
    time.sleep(0.2)
    lines = (ROOT / "lab" / f"logs/downgrade_{mode}.jsonl").read_text().splitlines()
    res["proxy_log"] = json.loads(lines[-1]) if lines else None
    return res


def main():
    b = start_backend()
    try:
        out = [run("permissive"), run("strict")]
    finally:
        stop(b)
    for r in out:
        pl = r["proxy_log"] or {}
        print(f"[{r['mode']}] client offered {r['client_offered']} -> attacker forwarded {r['after_rewrite']}")
        print(f"   client : {r['client_result']}")
        print(f"   proxy  : status={pl.get('pqc_status')} outcome={pl.get('outcome')} group={pl.get('group')} "
              f"reason={pl.get('reason')} err={pl.get('tls_error')}")
    (ROOT / "results" / "downgrade.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

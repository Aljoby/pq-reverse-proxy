"""Passive inspection of the TLS ClientHello and classification of TLS 1.3
key-exchange groups and signature schemes.

In TLS 1.3 the negotiated *cipher suite* (e.g. TLS_AES_256_GCM_SHA384) names
only the AEAD and the HKDF hash. The key-exchange *group* is negotiated in the
``supported_groups`` / ``key_share`` extensions and the authentication
algorithm in ``signature_algorithms`` (RFC 8446, Sections 4.2.3, 4.2.7, 4.2.8).
This module therefore never inspects cipher-suite strings to decide whether a
session is post-quantum: it parses the extensions that actually carry that
information.

The parser is read-only and bounded; malformed input raises ``ClientHelloError``.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field, asdict

# --------------------------------------------------------------------------
# IANA TLS Supported Groups registry (subset relevant to the PQC transition)
# --------------------------------------------------------------------------
GROUPS: dict[int, tuple[str, str]] = {
    # codepoint: (canonical OpenSSL name, category)
    0x0017: ("secp256r1", "classical"),
    0x0018: ("secp384r1", "classical"),
    0x0019: ("secp521r1", "classical"),
    0x001D: ("x25519", "classical"),
    0x001E: ("x448", "classical"),
    0x0100: ("ffdhe2048", "classical"),
    0x0101: ("ffdhe3072", "classical"),
    0x0102: ("ffdhe4096", "classical"),
    # Pure ML-KEM (FIPS 203), draft-ietf-tls-mlkem
    0x0200: ("MLKEM512", "pqc_pure"),
    0x0201: ("MLKEM768", "pqc_pure"),
    0x0202: ("MLKEM1024", "pqc_pure"),
    # Hybrid ECDHE + ML-KEM, draft-ietf-tls-ecdhe-mlkem (final ML-KEM)
    0x11EB: ("SecP256r1MLKEM768", "pqc_hybrid"),
    0x11EC: ("X25519MLKEM768", "pqc_hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "pqc_hybrid"),
    # Pre-standard round-3 Kyber drafts (wire-incompatible with FIPS 203)
    0x6399: ("X25519Kyber768Draft00", "pqc_draft_obsolete"),
    0x639A: ("SecP256r1Kyber768Draft00", "pqc_draft_obsolete"),
}
NAME_TO_CODE = {v[0].lower(): k for k, v in GROUPS.items()}

# Categories that give harvest-now-decrypt-later protection *and* are
# interoperable with standardised ML-KEM.
PQC_CATEGORIES = {"pqc_hybrid", "pqc_pure"}

SIGALGS: dict[int, str] = {
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519", 0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1",
    # draft-ietf-tls-mldsa
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}
PQC_SIGALGS = {"mldsa44", "mldsa65", "mldsa87"}

TLS_VERSIONS = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1.0"}

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_EARLY_DATA = 42
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_KEX_MODES = 45
EXT_PRE_SHARED_KEY = 41
EXT_KEY_SHARE = 51
PSK_MODES = {0: "psk_ke", 1: "psk_dhe_ke"}

MAX_CLIENTHELLO = 64 * 1024  # generous bound; real hybrid hellos are ~1.5-2 KB
TYPICAL_MSS = 1460


class ClientHelloError(ValueError):
    pass


def is_grease(v: int) -> bool:
    """RFC 8701 GREASE values have the form 0x?A?A."""
    return (v & 0x0F0F) == 0x0A0A and ((v >> 8) == (v & 0xFF))


def group_name(code: int) -> str:
    if is_grease(code):
        return "GREASE"
    return GROUPS.get(code, (f"unknown_0x{code:04x}", "unknown"))[0]


def group_category(name_or_code) -> str:
    if isinstance(name_or_code, int):
        if is_grease(name_or_code):
            return "grease"
        return GROUPS.get(name_or_code, ("", "unknown"))[1]
    code = NAME_TO_CODE.get(str(name_or_code).lower())
    return GROUPS[code][1] if code is not None else "unknown"


def is_pqc_group(name_or_code) -> bool:
    return group_category(name_or_code) in PQC_CATEGORIES


@dataclass
class ClientHelloInfo:
    record_bytes: int = 0          # bytes of the TLS record(s) carrying the hello
    handshake_bytes: int = 0       # length of the ClientHello handshake message
    segments_at_1460: int = 0      # ceil(record_bytes / 1460): TCP segments this hello would need on a
                                   # typical 1500-byte-MTU Internet path (an estimate, not observed)
    legacy_version: str = ""
    supported_versions: list = field(default_factory=list)
    sni: str | None = None
    alpn: list = field(default_factory=list)
    offered_groups: list = field(default_factory=list)
    key_share_groups: list = field(default_factory=list)
    key_share_bytes: int = 0
    sigalgs: list = field(default_factory=list)
    psk_modes_offered: list = field(default_factory=list)   # psk_key_exchange_modes (RFC 8446 4.2.9)
    psk_offered: bool = False                               # pre_shared_key extension present (resumption)
    early_data_offered: bool = False                        # early_data extension (0-RTT attempt)

    @property
    def offers_tls13(self) -> bool:
        return "TLSv1.3" in self.supported_versions

    @property
    def pqc_groups_offered(self) -> list:
        return [g for g in self.offered_groups if is_pqc_group(g)]

    @property
    def pqc_key_shares(self) -> list:
        return [g for g in self.key_share_groups if is_pqc_group(g)]

    @property
    def obsolete_kyber_offered(self) -> bool:
        return any(group_category(g) == "pqc_draft_obsolete" for g in self.offered_groups)

    @property
    def pqc_sigalgs_offered(self) -> list:
        return [s for s in self.sigalgs if s in PQC_SIGALGS]

    def as_dict(self) -> dict:
        d = asdict(self)
        d["pqc_groups_offered"] = self.pqc_groups_offered
        d["obsolete_kyber_offered"] = self.obsolete_kyber_offered
        d["pqc_sigalgs_offered"] = self.pqc_sigalgs_offered
        return d


class _Reader:
    __slots__ = ("b", "i", "end")

    def __init__(self, b: bytes, start: int = 0, end: int | None = None):
        self.b, self.i = b, start
        self.end = len(b) if end is None else end

    def take(self, n: int) -> bytes:
        if self.i + n > self.end:
            raise ClientHelloError("truncated ClientHello")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u24(self) -> int:
        a = self.take(3)
        return (a[0] << 16) | (a[1] << 8) | a[2]

    def vec(self, lenbytes: int) -> "_Reader":
        n = {1: self.u8, 2: self.u16, 3: self.u24}[lenbytes]()
        start = self.i
        self.take(n)
        return _Reader(self.b, start, start + n)

    def rest(self) -> bytes:
        return self.b[self.i:self.end]

    def done(self) -> bool:
        return self.i >= self.end


def _records_needed(raw: bytes) -> tuple[bytes | None, int, int]:
    """Walk TLS records in ``raw`` and reassemble the handshake layer.

    Returns (clienthello_msg_or_None, bytes_consumed, bytes_wanted_next).
    """
    hs = bytearray()
    i = 0
    need = None
    while True:
        if len(raw) - i < 5:
            return None, i, i + 5
        ctype = raw[i]
        rlen = struct.unpack(">H", raw[i + 3:i + 5])[0]
        if ctype != 0x16:
            raise ClientHelloError("first record is not a TLS handshake record")
        if rlen == 0 or rlen > 16384 + 2048:
            raise ClientHelloError("invalid TLS record length")
        if len(raw) - i - 5 < rlen:
            return None, i, i + 5 + rlen
        hs += raw[i + 5:i + 5 + rlen]
        i += 5 + rlen
        if need is None and len(hs) >= 4:
            if hs[0] != 0x01:
                raise ClientHelloError("handshake message is not a ClientHello")
            need = 4 + ((hs[1] << 16) | (hs[2] << 8) | hs[3])
            if need > MAX_CLIENTHELLO:
                raise ClientHelloError("ClientHello too large")
        if need is not None and len(hs) >= need:
            return bytes(hs[:need]), i, i


def parse_client_hello(raw: bytes) -> ClientHelloInfo | None:
    """Parse a ClientHello from raw bytes starting at the first TLS record.
    Returns None if ``raw`` does not yet contain the complete message."""
    msg, consumed, _ = _records_needed(raw)
    if msg is None:
        return None
    info = ClientHelloInfo(record_bytes=consumed, handshake_bytes=len(msg),
                           segments_at_1460=-(-consumed // TYPICAL_MSS))
    rd = _Reader(msg, 4)
    info.legacy_version = TLS_VERSIONS.get(rd.u16(), "unknown")
    rd.take(32)   # random
    rd.vec(1)     # legacy_session_id
    rd.vec(2)     # cipher_suites
    rd.vec(1)     # legacy_compression_methods
    if not rd.done():
        exts = rd.vec(2)
        while not exts.done():
            etype = exts.u16()
            body = exts.vec(2)
            if etype == EXT_SUPPORTED_GROUPS:
                lst = body.vec(2)
                while not lst.done():
                    c = lst.u16()
                    if not is_grease(c):
                        info.offered_groups.append(group_name(c))
            elif etype == EXT_KEY_SHARE:
                lst = body.vec(2)
                while not lst.done():
                    c = lst.u16()
                    ke = lst.vec(2)
                    if not is_grease(c):
                        info.key_share_groups.append(group_name(c))
                        info.key_share_bytes += ke.end - ke.i
            elif etype == EXT_SUPPORTED_VERSIONS:
                lst = body.vec(1)
                while not lst.done():
                    v = lst.u16()
                    if not is_grease(v):
                        info.supported_versions.append(TLS_VERSIONS.get(v, f"0x{v:04x}"))
            elif etype == EXT_SIGNATURE_ALGORITHMS:
                lst = body.vec(2)
                while not lst.done():
                    s = lst.u16()
                    if not is_grease(s):
                        info.sigalgs.append(SIGALGS.get(s, f"0x{s:04x}"))
            elif etype == EXT_SERVER_NAME:
                lst = body.vec(2)
                while not lst.done():
                    ntype = lst.u8()
                    name = lst.vec(2)
                    if ntype == 0:
                        info.sni = name.rest().decode("ascii", "replace")
            elif etype == EXT_PSK_KEX_MODES:
                lst = body.vec(1)
                while not lst.done():
                    m = lst.u8()
                    info.psk_modes_offered.append(PSK_MODES.get(m, f"0x{m:02x}"))
            elif etype == EXT_PRE_SHARED_KEY:
                info.psk_offered = True
            elif etype == EXT_EARLY_DATA:
                info.early_data_offered = True
            elif etype == EXT_ALPN:
                lst = body.vec(2)
                while not lst.done():
                    p = lst.vec(1)
                    info.alpn.append(p.rest().decode("ascii", "replace"))
    if not info.supported_versions:
        info.supported_versions = [info.legacy_version]
    return info


def peek_client_hello(sock: socket.socket, timeout: float = 5.0):
    """Read the ClientHello with MSG_PEEK so that the bytes stay in the kernel
    receive buffer for the TLS stack. Returns (info_or_None, error_or_None).

    MSG_WAITALL|MSG_PEEK blocks until the requested number of bytes is queued,
    so a ClientHello split across several TCP segments (typical for hybrid
    PQC key shares) is handled without busy-waiting.
    """
    sock.settimeout(timeout)
    want = 5
    try:
        while True:
            data = sock.recv(want, socket.MSG_PEEK | socket.MSG_WAITALL)
            if len(data) < want:
                return None, "connection closed before complete ClientHello"
            msg, _, nxt = _records_needed(data)
            if msg is not None:
                return parse_client_hello(data), None
            if nxt <= want or nxt > MAX_CLIENTHELLO + 4096:
                return None, "malformed or oversized ClientHello"
            want = nxt
    except ClientHelloError as e:
        return None, str(e)
    except (socket.timeout, TimeoutError):
        return None, "timeout waiting for ClientHello"
    except OSError as e:
        return None, f"socket error: {e}"

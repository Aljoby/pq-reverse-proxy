"""External (PQC) and internal (legacy) TLS contexts, negotiated-group
detection, and the Permissive/Strict enforcement policy.

Two detection paths exist:

* ``native`` (Python >= 3.15): ``SSLSocket.group()`` returns the group that
  OpenSSL actually used for the handshake, and ``SSLContext.set_groups()``
  lets the proxy constrain what the *external* context may negotiate without
  affecting the internal context. This is authoritative.
* ``inferred`` (Python 3.10-3.14 linked against OpenSSL >= 3.5): the group is
  derived from the peeked ClientHello and OpenSSL's documented server
  group-selection rule for the configured preference tuples. The test-suite
  checks that the two paths agree on every client profile.

Strict mode is enforced *inside the handshake* when native control is
available: the external context is given only ML-KEM groups, so a ClientHello
without one cannot complete (``handshake_failure``) and no application data is
ever exchanged. The post-handshake check is kept as defence in depth.
"""
from __future__ import annotations

import os
import ssl
import sys
from dataclasses import dataclass

from . import enforcement
from .enforcement import NATIVE_GROUPS, OPENSSL_HAS_MLKEM, SSL_OP_ALLOW_NO_DHE_KEX
from .tlsinfo import GROUPS, NAME_TO_CODE, ClientHelloInfo, is_pqc_group, group_category

# OpenSSL 3.5 built-in server default (used only for inference when the
# Python runtime cannot set groups explicitly).
OPENSSL35_DEFAULT_TUPLES = [
    ["X25519MLKEM768"], ["x25519", "secp256r1"],
    ["x448", "secp384r1", "secp521r1"], ["ffdhe2048", "ffdhe3072"],
]

_TLS_ENUM = {
    "TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def runtime_capabilities(cfg: dict | None = None) -> dict:
    caps = {
        "python": sys.version.split()[0],
        "openssl": ssl.OPENSSL_VERSION,
        "native_group_api": NATIVE_GROUPS,
        "openssl_mlkem": OPENSSL_HAS_MLKEM,
    }
    if cfg is not None:
        eff = enforcement.effective(cfg)
        caps.update(enforcement_path=eff["path"], enforcement_level=eff["level"],
                    detection=eff["detection"], enforcement_note=eff["note"],
                    session_tickets=effective_tickets(cfg),
                    psk_ke_allowed=False, early_data=False)
    else:
        caps.update(detection="native" if NATIVE_GROUPS else "inferred")
    return caps


def effective_tickets(cfg: dict) -> int:
    """Number of TLS 1.3 session tickets issued per full handshake. Post-handshake Strict
    never issues tickets, since non-PQC sessions are closed after the handshake."""
    n = int(cfg["external_tls"].get("session_tickets", 2))
    if not NATIVE_GROUPS and cfg["enforcement"]["mode"] == "strict" and not enforcement.process_conf_matches(cfg):
        return 0
    return n


def group_preference(ext_cfg: dict, mode: str) -> list[list[str]]:
    """Server group preference as OpenSSL 3.5 tuples.

    Permissive: [PQC groups] / [classical groups] -- the '/' tuple separator
    makes OpenSSL choose a PQC group whenever the client *supports* one, even
    if that costs a HelloRetryRequest because the client sent only a
    classical key share. Classical groups are used only when the client
    supports no ML-KEM group at all.
    Strict: [PQC groups] only.
    """
    pqc = list(ext_cfg["pqc_groups"])
    if mode == "strict":
        return [pqc]
    return [pqc, list(ext_cfg["classical_groups"])]


def groups_string(tuples: list[list[str]]) -> str:
    return " / ".join(":".join(t) for t in tuples)


def build_external_context(cfg: dict) -> ssl.SSLContext:
    ext = cfg["external_tls"]
    mode = cfg["enforcement"]["mode"]
    if not OPENSSL_HAS_MLKEM:
        raise RuntimeError(f"{ssl.OPENSSL_VERSION} has no native ML-KEM; OpenSSL >= 3.5 is required")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if mode == "strict" else _TLS_ENUM[ext["min_tls_version"]]
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE
    # TLS 1.3 resumption must always perform a fresh key exchange under the *current* group
    # policy (psk_dhe_ke). psk_ke (no fresh share) is refused; OpenSSL's default already
    # refuses it, and we clear the option explicitly so that no configuration can enable it.
    ctx.options &= ~SSL_OP_ALLOW_NO_DHE_KEX
    if ctx.options & SSL_OP_ALLOW_NO_DHE_KEX:
        raise RuntimeError("cannot disable SSL_OP_ALLOW_NO_DHE_KEX")
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        ctx.options |= ssl.OP_NO_RENEGOTIATION
    if ctx.minimum_version <= ssl.TLSVersion.TLSv1_2:
        ctx.set_ciphers(ext["tls12_ciphers"])          # TLS 1.2 suites only
    if hasattr(ctx, "set_ciphersuites"):               # TLS 1.3 suites (Python >= 3.15)
        ctx.set_ciphersuites(ext["tls13_ciphersuites"])
    for pair in ext["certificates"]:
        ctx.load_cert_chain(pair["cert"], pair["key"])
    if NATIVE_GROUPS:
        ctx.set_groups(groups_string(group_preference(ext, mode)))
    # (openssl-conf path: the groups come from the process-wide system_default section.)
    tickets = effective_tickets(cfg)
    ctx.num_tickets = tickets
    if tickets == 0:
        ctx.options |= ssl.OP_NO_TICKET
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def build_internal_context(cfg: dict) -> ssl.SSLContext | None:
    b = cfg["backend"]
    if not b["url"].startswith("https://"):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = _TLS_ENUM[b["min_tls_version"]]
    if b["verify"]:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = bool(b["check_hostname"])
        if b["ca_file"]:
            ctx.load_verify_locations(b["ca_file"])
        else:
            ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if b["client_cert"]:
        ctx.load_cert_chain(b["client_cert"], b["client_key"])   # proxy -> backend mTLS
    if not NATIVE_GROUPS and os.environ.get(enforcement.ENV_POLICY):
        # openssl-conf path: the process-wide Groups setting is the *external* policy and would
        # also apply here; give the internal (legacy, classical) channel its own group back.
        ctx.set_ecdh_curve(b.get("ecdh_curve", "prime256v1"))
    return ctx


def infer_group(ch: ClientHelloInfo, tuples: list[list[str]]) -> str | None:
    """Mirror OpenSSL 3.5 server group selection for TLS 1.3: the first tuple
    (in server order) containing any client-supported group wins; inside that
    tuple a group for which the client already sent a key share is preferred
    (avoiding HelloRetryRequest), otherwise the first common group."""
    offered = {g.lower() for g in ch.offered_groups}
    shares = {g.lower() for g in ch.key_share_groups}
    for tup in tuples:
        common = [g for g in tup if g.lower() in offered]
        if not common:
            continue
        with_share = [g for g in common if g.lower() in shares]
        g = (with_share or common)[0]
        code = NAME_TO_CODE.get(g.lower())
        return GROUPS[code][0] if code is not None else g      # canonical OpenSSL spelling
    return None


def negotiated_group(sock: ssl.SSLSocket, ch: ClientHelloInfo | None, cfg: dict) -> tuple[str | None, str]:
    if NATIVE_GROUPS:
        try:
            return sock.group(), "native"
        except Exception:
            pass
    if ch is None:
        return None, "unknown"
    if sock.version() != "TLSv1.3":
        # TLS 1.2 ECDHE: PQC groups are TLS 1.3-only, so this is classical.
        common = [g for g in cfg["external_tls"]["classical_groups"] if g.lower() in {x.lower() for x in ch.offered_groups}]
        return (common[0] if common else "classical"), "inferred"
    # The tuples actually in effect: the configured policy on the openssl-conf path,
    # OpenSSL's built-in default otherwise.
    if enforcement.process_conf_matches(cfg):
        tuples = group_preference(cfg["external_tls"], cfg["enforcement"]["mode"])
    else:
        tuples = OPENSSL35_DEFAULT_TUPLES
    return infer_group(ch, tuples), "inferred"


@dataclass
class Decision:
    status: str            # "full_pqc" | "degraded" | "rejected"
    accept: bool
    reason: str


def decide(group: str | None, tls_version: str | None, mode: str) -> Decision:
    pqc = bool(group) and is_pqc_group(group)
    if pqc:
        return Decision("full_pqc", True, f"negotiated {group}")
    if mode == "strict":
        return Decision("rejected", False, f"strict mode: negotiated {group or 'unknown'} is not ML-KEM")
    return Decision("degraded", True, f"permissive fallback to {group or 'classical'} ({tls_version})")


def explain_handshake_failure(ch: ClientHelloInfo | None, mode: str, server_pqc: list | None = None) -> tuple[str, bool]:
    """Return (reason, is_policy_rejection)."""
    if ch is None:
        return "no parsable ClientHello", False
    if mode == "strict":
        if not ch.offers_tls13:
            return "strict mode: client does not offer TLS 1.3", True
        if not ch.pqc_groups_offered:
            if ch.obsolete_kyber_offered:
                return "strict mode: client offers only the obsolete X25519Kyber768Draft00 (0x6399)", True
            return "strict mode: client offers no ML-KEM group", True
        srv = {g.lower() for g in (server_pqc or [])}
        if srv and not srv & {g.lower() for g in ch.pqc_groups_offered}:
            return "strict mode: no ML-KEM group in common with server policy", True
    return "handshake failed", False


def classify_offer(ch: ClientHelloInfo | None) -> str:
    if ch is None:
        return "unknown"
    if ch.pqc_key_shares:
        return "pqc_keyshare_sent"
    if ch.pqc_groups_offered:
        return "pqc_supported_no_keyshare"
    if ch.obsolete_kyber_offered:
        return "obsolete_kyber_only"
    return "classical_only"


__all__ = [
    "NATIVE_GROUPS", "OPENSSL_HAS_MLKEM", "runtime_capabilities", "group_preference",
    "groups_string", "build_external_context", "build_internal_context", "infer_group",
    "negotiated_group", "decide", "Decision", "explain_handshake_failure", "classify_offer",
    "group_category",
]

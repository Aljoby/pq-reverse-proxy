# Architecture and data flow

## Layers (one process; no subprocess on the request path)

```
 Internet client ──TLS 1.3 (hybrid ML-KEM)──▶ Layer 1: external listener :8443
                                              │  peek ClientHello (MSG_PEEK)
                                              │  SSLContext(OpenSSL 3.5).wrap_socket
                                              │  SSLSocket.group() → policy decision
                                              ▼
                                   Layer 2: HTTP/1.1 forwarder
                                              │  http.client over internal SSLContext
                                              │  (verify legacy CA, optional mTLS)
                                              ▼
                                   Legacy service (unmodified, classical TLS)

 Administrator ──HTTPS/HTTP loopback + bearer token──▶ Layer 3: management :8080
                   validate → trial-build SSLContext → atomic write → audit → hot reload
```

## Sequence of one connection

```mermaid
sequenceDiagram
    participant C as Client
    participant L1 as Layer 1 (external TLS)
    participant P as Policy
    participant L2 as Layer 2 (forwarder)
    participant B as Legacy backend
    C->>L1: TCP SYN / accept()
    C->>L1: ClientHello (supported_groups, key_share, signature_algorithms)
    L1->>L1: recv(MSG_PEEK|MSG_WAITALL): parse offered groups, key shares, size
    L1->>C: [HelloRetryRequest if client supports ML-KEM but sent no ML-KEM share]
    L1->>C: ServerHello(group), {EncryptedExtensions, Certificate, CertificateVerify, Finished}
    C->>L1: {Finished}
    L1->>P: SSLSocket.group(), version()
    alt group is ML-KEM hybrid/pure
        P-->>L1: full_pqc
    else Permissive
        P-->>L1: degraded
    else Strict (only reachable if handshake-level restriction is unavailable)
        P-->>L1: rejected → close
    end
    C->>L1: HTTP request (any allowed method, body)
    L1->>L2: parsed, validated request
    L2->>B: request over internal TLS (+X-Forwarded-*, X-PQC-Status)
    B-->>L2: response
    L2-->>C: streamed response (Content-Length or re-chunked)
    L1->>L1: append JSON session record
```

In Strict mode with Python ≥ 3.15, the external context is created with
`set_groups("X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024")`. A
ClientHello without an ML-KEM group therefore fails inside OpenSSL
(`NO_SUITABLE_KEY_SHARE` → `handshake_failure` alert) before any
application data exists.

In Permissive mode the group string is
`X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:secp256r1:secp384r1`.
The `/` is OpenSSL 3.5 tuple syntax. It makes OpenSSL choose an ML-KEM
group whenever the client supports one, using HelloRetryRequest if
necessary, and choose a classical group only when the client supports no
ML-KEM group at all.

## Why the cipher suite cannot be used for detection

A TLS 1.3 cipher suite (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`,
`TLS_AES_128_GCM_SHA256`) names only the AEAD and the HKDF hash. The key
exchange is negotiated in the `supported_groups` / `key_share` extensions and
reported by `SSL_get_negotiated_group()` (exposed as `SSLSocket.group()` in
Python 3.15). Server authentication is negotiated in `signature_algorithms`
and reported by `SSLSocket.server_sigalg()`. Strings such as
`ECDHE-Kyber768-RSA-AES-256-GCM-SHA384` are not TLS 1.3 cipher suites.

## Hybrid secret

For `X25519MLKEM768` the shared secret fed into the TLS 1.3 key schedule is
`ss = ss_MLKEM768 ‖ ss_X25519` (ML-KEM first, per draft-ietf-tls-ecdhe-mlkem).
It enters as the (EC)DHE input to `HKDF-Extract` for the Handshake Secret
(RFC 8446 §7.1). All traffic keys derive from it together with the
transcript hash.

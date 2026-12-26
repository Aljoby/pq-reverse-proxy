# Where the group policy is enforced

The proxy's security claim depends on *where* the external key-exchange policy is
enforced. Inside the TLS handshake, a client that offers no permitted group never gets a
session, and none of its application data is ever encrypted under a forbidden key. After
the handshake, the session already exists, so the client may already have sent its first
request.

Which of the three paths below is used depends on the Python runtime. The proxy reports
the path in effect at `/api/status` and in every session record, under
`enforcement_path` and `enforcement_level`.

| Path | Runtime | Level | How the negotiated group is known |
|---|---|---|---|
| `native` | Python ≥ 3.15 with OpenSSL ≥ 3.5 | in-handshake | `SSLSocket.group()` |
| `openssl-conf` | Python 3.10–3.14 with OpenSSL ≥ 3.5 | in-handshake | inferred from the ClientHello and the policy |
| `post-handshake` | any other case | post-handshake | inferred |

The code is in `pqproxy/enforcement.py`; `effective()` decides which path applies.

## `native`

`SSLContext.set_groups()` installs the policy on the external context as OpenSSL 3.5
tuples:

- **Permissive:** `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:secp256r1:secp384r1`
- **Strict:** `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`

The `/` separator makes OpenSSL choose a hybrid group whenever the client supports one,
even if that costs a HelloRetryRequest. The internal (backend) context is a separate
`SSLContext` and is unaffected.

## `openssl-conf`

Python 3.10–3.14 cannot set groups per context. OpenSSL does, however, apply the
`system_default` section of its configuration file to every `SSL_CTX` it creates. On
these runtimes the proxy:

1. writes `.pqproxy-openssl-<uid>.cnf` next to the configuration file, with a `Groups`
   directive equal to the policy string above;
2. re-executes itself with `OPENSSL_CONF` pointing at that file, and with
   `PQPROXY_OPENSSL_CONF_POLICY` set to the policy fingerprint;
3. restores a classical group on the internal context with `set_ecdh_curve()`
   (`backend.ecdh_curve`, default `prime256v1`), because the setting is process-wide;
4. runs a loopback self-test before serving. A client that offers only P-256 must fail
   *in the handshake* under Strict and must succeed under Permissive. If the self-test
   fails, the path is downgraded to `post-handshake`.

Whenever the mode or group lists change, the policy fingerprint changes too. The proxy
then drains its connections and re-executes, so a new revision is never served under the
old policy. An `OPENSSL_CONF` supplied by the operator is never overridden. In that case
the path is `post-handshake`.

## `post-handshake`

The handshake runs under OpenSSL's default groups, and the proxy closes a session whose
negotiated group is not permitted once the handshake has finished. Experiment E1
(`bench/enforcement_paths.py`, results in `results/r2/enforcement_paths.json`) shows the
consequence. A classical-only client completed the handshake, sent a 94-byte
application-data record, and that record could be decrypted with the client's key log.
It contained the canary request. Strict mode on this path therefore does **not** protect
a client's first flight against harvest-now-decrypt-later.

For this reason the proxy **refuses to start Strict mode** on this path, unless the
operator accepts the weaker guarantee with one of the following:

- `enforcement.accept_post_handshake_strict = true`;
- `--accept-post-handshake-strict`;
- `PQPROXY_ACCEPT_POST_HANDSHAKE_STRICT=1`.

Strict mode on this path issues no session tickets. TLS 1.2 is still refused, because
Strict sets the minimum version to TLS 1.3.

To force this path on Python < 3.15 (for testing only), set
`enforcement.legacy_runtime_method = "post-handshake"`.

## Session resumption

- **Fresh key exchange on every resumption.** `SSL_OP_ALLOW_NO_DHE_KEX` is cleared and
  checked on the external context. A resumed TLS 1.3 session must therefore use
  `psk_dhe_ke`, with a fresh key exchange under the *current* group policy. `psk_ke`
  (resumption without a fresh share) is never accepted.
- **No 0-RTT.** The Python `ssl` server issues tickets that do not permit early data, so clients do not send any.
- **Ticket keys are per context.** A hot reload builds a new `SSL_CTX`, so tickets issued
  before the reload are not resumed after it; the client falls back to a full handshake.
  Workers do not share ticket keys.

Measured behaviour, from `bench/resumption.py` (results in
`results/r2/resumption_native-3.15.3.json` and `results/r2/resumption_conf-3.13.15.json`).
The results are identical on both in-handshake paths:

| Case | Outcome |
|---|---|
| PQC ticket, PQC client resumes | resumed, `psk_dhe_ke`, X25519MLKEM768 |
| PQC ticket, classical-only client, Permissive | resumed, `psk_dhe_ke`, X25519, marked *degraded* |
| PQC ticket, classical-only client, Strict | handshake failure |
| Client offering only `psk_ke` | not resumed; full handshake under the policy |
| `psk_ke` only, classical-only client, Strict | handshake failure |
| Degraded ticket, after a switch to Strict, classical client | handshake failure |
| Degraded ticket, after a switch to Strict, PQC client | not resumed; full X25519MLKEM768 handshake |
| Resumption across a hot reload with the same policy | not resumed (new ticket key) |
| Client configured to send early data | not sent: tickets do not permit early data; resumed with `psk_dhe_ke` |

On macOS, `SO_REUSEPORT` does not spread connections across workers: in case `c2`, all
40 connections were served by one process. Resumption across workers on Linux is
measured separately (see `docs/REPRODUCIBILITY.md`).

## What the path does not cover

All three paths apply only to the **external** leg (client → proxy). The internal leg
(proxy → legacy backend) remains classical TLS by design. Its confidentiality against a
quantum-capable adversary depends on that network segment being trusted; see the
paper's threat model, §4.

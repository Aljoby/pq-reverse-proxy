# Changelog

All notable changes to this project are recorded here.

## [3.0.0] — 2026-12-27 (second revision of the paper)

The major version changes because Strict mode now refuses to start on runtimes where it
would only be enforced after the handshake. That changes behaviour for existing
configurations.

### Security

- **Fixed: a reset connection could stop the accept loop.** If a client reset its TCP
  connection between `accept()` and `setsockopt(TCP_NODELAY)`, the resulting `OSError`
  ended the acceptor thread. The proxy then stopped accepting connections: an
  unauthenticated, remote denial of service. Per-connection errors are now logged and
  skipped. When file descriptors or buffers run out, the loop backs off for 0.1 s.
  Regression test: `tests/test_r2_robustness.py`.
- **In-handshake Strict on Python 3.10–3.14.** The `openssl-conf` enforcement path
  applies the group policy inside the handshake through a generated `OPENSSL_CONF`,
  checked by a loopback self-test. Before this change, Strict on these runtimes closed
  non-PQC sessions only after the handshake, by which time a client's first request
  could already have been sent under classical keys (experiment E1). See
  `docs/ENFORCEMENT.md`.
- **Strict refuses to start with post-handshake enforcement**, unless the operator sets
  `enforcement.accept_post_handshake_strict`, passes `--accept-post-handshake-strict`, or
  sets `PQPROXY_ACCEPT_POST_HANDSHAKE_STRICT=1`. Strict on this path issues no session
  tickets.
- **Resumption always runs a fresh key exchange.** `SSL_OP_ALLOW_NO_DHE_KEX` is cleared
  and checked, so TLS 1.3 resumption must use `psk_dhe_ke` under the current group
  policy.

### Added

- New `enforcement` configuration section: `mode`, `legacy_runtime_method` and
  `accept_post_handshake_strict`. New `backend.ecdh_curve` setting for the internal leg
  on the `openssl-conf` path.
- `/api/status` and session records report `enforcement_path` and `enforcement_level`.
- Session records log whether the session was resumed, the PSK modes offered, the PSK
  mode used, and whether early data was offered.
- `/api/metrics` counts resumed sessions and sessions per enforcement level.
- Audit records of configuration changes carry the old and new mode, and the old and new
  policy fingerprint.
- Experiment harnesses for the second revision, with raw results in `results/r2/`:
  - E1: `bench/enforcement_paths.py`, enforcement path and first-flight canary;
  - E2: `bench/resumption.py`, resumption and PSK modes;
  - E3: `bench/terminators.py` and `baselines/`, the same policy on nginx, HAProxy and
    Caddy;
  - E4: `bench/campaign.py` and `bench/stats.py`, an interleaved, randomised campaign
    with an analysis plan fixed before the data were collected;
  - E6: `bench/sig_same_platform.py`, ML-DSA and Falcon in the same library.
- `docs/ENFORCEMENT.md`, `LICENSE` (Apache-2.0), CI workflow.
- Tests: `test_r2_enforcement`, `test_r2_resumption`, `test_r2_robustness` and
  `test_r2_metrics`.

### Changed

- **`scripts/run_all.sh` now reproduces the current paper**: it runs `scripts/run_r2.sh` and,
  on Linux as root, the E5 network-emulation measurements, then recomputes every statistic
  and table. `ANALYSIS_ONLY=1` recomputes them from the committed raw results only, applying the
  pre-declared E4 run exclusion; the output is byte-identical to the committed files. The
  first-revision pipeline is kept as `scripts/run_r1.sh`. `run_r2.sh` moves an existing
  `results/r2/campaign/main` aside before a fresh campaign, so old and new runs cannot mix.

- The benchmark client sets `SO_LINGER {1, 0}`. This avoids exhausting ephemeral ports
  through TIME_WAIT on macOS at high connection rates. It affects measurement only.

## [2.1.0] — 2026-09-27

Artefact accompanying the first revision of the paper.

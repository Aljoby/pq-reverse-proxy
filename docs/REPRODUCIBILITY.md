# Reproducibility

The current paper (second revision) is reproduced by `scripts/run_all.sh`; its toolchain, analysis plan
and deviations are in [Second revision](#second-revision-resultsr2) below. `ANALYSIS_ONLY=1 bash
scripts/run_all.sh` recomputes every statistic and table from the committed raw results. The first
sections of this document describe the first revision (`results/`, `scripts/run_r1.sh`).

## First revision: toolchain (R1 Table 4)

| Component | Version |
|---|---|
| Machine | Apple MacBook Pro, Apple M4 Max (12 performance + 4 efficiency cores), 64 GB |
| OS | macOS 15.6 (24G84), arm64 |
| Python | CPython 3.15.0rc2 via `uv`, bundled OpenSSL 3.5.8 (proxy, clients, tests) |
| Inference test | CPython 3.13 via `uv` (bundled OpenSSL 3.5.8), selected with `PQPROXY_PY313` |
| OpenSSL CLI | Homebrew OpenSSL 3.6.4 (certificates, `openssl speed`) |
| Falcon (supplementary) | liboqs 0.16.0 on x86-64 (Intel Xeon 2.8 GHz): `results/supplementary_x86_sandbox/` |

## First revision: macOS quick path

```bash
setopt interactivecomments                     # zsh: allow pasted comments
brew install uv openssl@3 curl
uv python install 3.15 3.13
uv venv -p 3.15 .venv && source .venv/bin/activate && uv pip install pytest psutil
export OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
export PQPROXY_PY313="$(uv python find 3.13)"  # a 3.13 linked to OpenSSL >= 3.5 (python.org builds are not)
ulimit -n 4096
caffeinate -i bash -c 'PY=.venv/bin/python OPENSSL="$OPENSSL" bash scripts/run_r1.sh'
```

To regenerate figures only, use `uv run --no-project ...`: without `--no-project`, uv would replace the
project's `.venv` because the folder contains a `pyproject.toml`.

## First revision: steps

```bash
uv python install 3.15                 # Python >= 3.15 with OpenSSL >= 3.5
# OpenSSL 3.5 CLI (for certificates and `openssl speed`):
curl -LO https://github.com/openssl/openssl/releases/download/openssl-3.5.6/openssl-3.5.6.tar.gz
tar xzf openssl-3.5.6.tar.gz && cd openssl-3.5.6 && ./Configure --prefix=/opt/ossl35 no-docs no-tests && make -j && make install_sw install_ssldirs
# optional, for Falcon:
git clone --depth 1 -b 0.16.0 https://github.com/open-quantum-safe/liboqs && cmake -S liboqs -B liboqs/build \
   -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON -DCMAKE_INSTALL_PREFIX=/opt/liboqs && cmake --build liboqs/build --target install
pip install psutil pytest "liboqs-python @ git+https://github.com/open-quantum-safe/liboqs-python@0.16.0.1"
export OQS_INSTALL_PATH=/opt/liboqs LD_LIBRARY_PATH=/opt/liboqs/lib
PY=python3.15 OPENSSL=/opt/ossl35/bin/openssl bash scripts/run_r1.sh
```

## First revision: methodology

| Experiment | Method |
|---|---|
| Primitives | `openssl speed -mr -seconds 1` × 5 runs (median ± s.d.); liboqs: N = 1000 individually timed calls after 100 warm-up (Falcon N = 250). |
| Handshakes (`bench/handshake.py`) | N = 300 fresh TCP+TLS handshakes after 30 warm-up; client-side `MemoryBIO` byte counts; proxy CPU via psutil. |
| End-to-end (`bench/e2e.py`, `bench/aggregate_e2e.py`) | 1 KiB responses; N = 300 new-connection and 1000 keep-alive requests; closed-loop throughput, C ∈ {1, 8, 32}, 5 s each; three independent runs aggregated to median and [min, max]. |
| Downgrade (`bench/downgrade.py`) | On-path relay strips ML-KEM groups and key shares from the ClientHello. |

## First revision: caveats

- Client, proxy and backend shared one 16-core host over loopback. Re-run on a dedicated proxy host with separate load generators, and on real network paths, for absolute numbers.
- Raw JSON results are in `results/`. Figures and LaTeX table rows are regenerated with `python3 bench/make_figures.py`.

## Second revision (results/r2/)

### Toolchain

| Component | Version |
|---|---|
| Host | Apple M4 Max (12P + 4E cores), 64 GB, macOS 15.6 (24G84), mains power |
| Proxy runtime | CPython 3.15.3 with OpenSSL 3.5.10 (native path) |
| Enforcement-path runtimes (E1) | CPython 3.10.22 (OpenSSL 3.5.9), 3.11.18 and 3.12.16 (3.5.10), 3.13.15 (3.5.8), 3.14.8 (3.6.5) |
| OpenSSL CLI | 3.6.5 (`openssl@3`; certificates, `s_client`, `openssl speed`) |
| Terminators (E3, E4) | nginx 1.31.11 and HAProxy 3.5.2 (both OpenSSL 4.1.1); Caddy 2.11.9 (Go 1.27.3) |
| liboqs (E6) | 0.17.0, Release, Apple clang 17, `-mcpu=native` |
| psk_ke-only client (E2) | tlslite-ng 0.8.2 + kyber-py 1.2.0 |
| Network emulation (E5) | lima VM (Apple Virtualization), Ubuntu 26.04.1, kernel 7.0.0-48, 8 vCPU; CPython 3.15.3 / OpenSSL 3.5.10 inside the VM; cubic; kernel-default initcwnd (10 segments); exact settings in `results/r2/netem/environment.json` |

### E4 campaign: analysis plan and the one exclusion

The configurations, the comparison family, the primary metrics, the TOST margins and the number of runs were committed in `bench/stats.py` before any data were collected (commit 641e52d). In the paper's campaign, run 1 was excluded before analysis, because the test suite was run during it and used the campaign's backend ports. Run 30 replaced it (`bench/campaign.py --runs 31 --start 30`), and the analysis is `bench/stats.py --tag main --exclude 1`.

One change was made after the first analysis. Where SciPy's BCa interval for a median is undefined (a degenerate bootstrap distribution), `bench/stats.py` falls back to the percentile interval and flags it in `stats.json`. This affected three descriptive intervals and none of the comparisons.

The client closes each socket with an immediate reset (`SO_LINGER {1, 0}`) after reading the whole response. Without it, macOS (TIME_WAIT 30 s, 16 384 ephemeral ports) runs out of ports within a 5 s window at about 3 300 connections/s.

### Caveats specific to the second revision

- On macOS, `SO_REUSEPORT` does not spread connections across `--workers` processes, so multi-worker behaviour is measured on Linux.
- With hybrid key exchange, the per-run median handshake time of the proxy varies between about 0.43 and 0.51 ms. The values concentrate near two levels, and we have not identified the cause (see `results/r2/campaign/main/exploratory_spread.json`). Throughput is not affected.

### E5 network emulation: analysis deviations

The hypotheses H5a–H5c and the metrics were declared before the grid ran (see the paper's analysis plan). Two measures were added after the data had been collected, and the paper labels them exploratory:

- **Round trips are counted relative to the measured TCP connect time of the same cell**, not the nominal RTT. The virtualised path adds 3–12 ms to every RTT, which made a one-round-trip handshake look like 1.1–1.3 nominal RTTs. The nominal ratio is still reported in `summary.json`.
- **Loss sensitivity is measured as the share of handshakes delayed by loss:** handshakes slower than the slowest handshake of the same configuration and RTT at 0 % loss. Failed connections would count as delayed; there were none. The pre-declared p90/p99 are in `summary.json` and `table_netem_loss.tex`; at N = 200 they are dominated by single retransmission timeouts.

The mixed-workload analysis was declared descriptive before the runs. The breakdown by response size (`exploratory_fast_by_size`) was added after seeing the data.

`workers_resume.py` derives its result only from the proxy's session-log records (`resumed`, `psk_offered`, worker PID). An earlier version matched client attempts to log lines by order. That mis-attributed the records, because `start_proxy`'s readiness probe also leaves a record. The bug was fixed before any result was reported.


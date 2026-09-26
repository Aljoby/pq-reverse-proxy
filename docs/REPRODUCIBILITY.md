# Reproducibility

## Toolchain used for the paper (Table 4)

| Component | Version |
|---|---|
| Machine | Apple MacBook Pro, Apple M4 Max (12 performance + 4 efficiency cores), 64 GB |
| OS | macOS 15.6 (24G84), arm64 |
| Python | CPython 3.15.0rc2 via `uv`, bundled OpenSSL 3.5.8 (proxy, clients, tests) |
| Inference test | CPython 3.13 via `uv` (bundled OpenSSL 3.5.8), selected with `PQPROXY_PY313` |
| OpenSSL CLI | Homebrew OpenSSL 3.6.4 (certificates, `openssl speed`) |
| Falcon (supplementary) | liboqs 0.16.0 on x86-64 (Intel Xeon 2.8 GHz): `results/supplementary_x86_sandbox/` |

## macOS quick path (as used for the paper)

```bash
setopt interactivecomments                     # zsh: allow pasted comments
brew install uv openssl@3 curl
uv python install 3.15 3.13
uv venv -p 3.15 .venv && source .venv/bin/activate && uv pip install pytest psutil
export OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
export PQPROXY_PY313="$(uv python find 3.13)"  # a 3.13 linked to OpenSSL >= 3.5 (python.org builds are not)
ulimit -n 4096
caffeinate -i bash -c 'PY=.venv/bin/python OPENSSL="$OPENSSL" bash scripts/run_all.sh'
```

To regenerate figures only, use `uv run --no-project ...`: without `--no-project`, uv would replace the
project's `.venv` because the folder contains a `pyproject.toml`.

## Steps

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
PY=python3.15 OPENSSL=/opt/ossl35/bin/openssl bash scripts/run_all.sh
```

## Methodology

| Experiment | Method |
|---|---|
| Primitives | `openssl speed -mr -seconds 1` × 5 runs (median ± s.d.); liboqs: N = 1000 individually timed calls after 100 warm-up (Falcon N = 250). |
| Handshakes (`bench/handshake.py`) | N = 300 fresh TCP+TLS handshakes after 30 warm-up; client-side `MemoryBIO` byte counts; proxy CPU via psutil. |
| End-to-end (`bench/e2e.py`, `bench/aggregate_e2e.py`) | 1 KiB responses; N = 300 new-connection and 1000 keep-alive requests; closed-loop throughput, C ∈ {1, 8, 32}, 5 s each; three independent runs aggregated to median and [min, max]. |
| Downgrade (`bench/downgrade.py`) | On-path relay strips ML-KEM groups and key shares from the ClientHello. |

## Caveats

- Client, proxy and backend shared one 16-core host over loopback. Re-run on a dedicated proxy host with separate load generators, and on real network paths, for absolute numbers.
- Raw JSON results are in `results/`. Figures and LaTeX table rows are regenerated with `python3 bench/make_figures.py`.

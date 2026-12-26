#!/usr/bin/env bash
# Reproduce the experiments of the paper's second revision (results/r2/). Run on macOS or Linux
# with nothing else running; the E4 campaign alone takes about 3 hours.
#
# Prerequisites (versions used in the paper: docs/REPRODUCIBILITY.md):
#   PY      Python >= 3.15 linked to OpenSSL >= 3.5          (proxy, clients; native path)
#   PY313   Python 3.10-3.14 linked to OpenSSL >= 3.5         (openssl-conf / post-handshake paths)
#   OPENSSL OpenSSL >= 3.5 command-line tool                   (test PKI, s_client, openssl speed)
#   tshark  for E1 (decryption of the canary capture)
#   nginx, haproxy, caddy on PATH                              (E3, and nginx for E4)
#   SPEED_SIG  path to liboqs' speed_sig (optional, E6)
# E5 (network emulation) runs as root inside a Linux VM: see bench/netem/run_netem.py.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-python3.15}"; PY313="${PY313:-python3.13}"; export OPENSSL="${OPENSSL:-openssl}"
"$PY" -c 'import ssl,sys; assert hasattr(ssl.SSLContext,"set_groups"), "need Python >= 3.15"; print(sys.version, ssl.OPENSSL_VERSION)'
[ -d lab/certs ] || bash scripts/gen_certs.sh lab/certs
mkdir -p results/r2/tests
ulimit -n 8192 || true

PQPROXY_PY313="$PY313" "$PY" -m pytest -q -rs tests | tee results/r2/tests/pytest.txt
# E1: enforcement path per runtime, with decrypted capture of a canary request
"$PY" bench/enforcement_paths.py --path "native-$("$PY" -c 'import platform;print(platform.python_version())')=$PY" \
    --path "conf-$("$PY313" -c 'import platform;print(platform.python_version())')=$PY313" \
    --path "posths-$("$PY313" -c 'import platform;print(platform.python_version())')=$PY313,post-handshake"
# E2: resumption, tickets and PSK modes (native and openssl-conf paths)
"$PY" bench/resumption.py --label "native-$("$PY" -c 'import platform;print(platform.python_version())')"
"$PY" bench/resumption.py --proxy-python "$PY313" --skip-cost --label "conf-$("$PY313" -c 'import platform;print(platform.python_version())')"
# E3: nginx / HAProxy / Caddy under equivalent configurations
"$PY" bench/terminators.py
# Primitives and handshakes (bytes per direction, chains)
"$PY" bench/primitives.py --openssl "$OPENSSL" --runs 5 --seconds 1 -n 1000 --warmup 100 --out results/r2/primitives.json
"$PY" bench/handshake.py -n 300 --warmup 30 --out results/r2/handshake.json
# E6: ML-DSA vs Falcon in one library (optional)
if [ -n "${SPEED_SIG:-}" ]; then "$PY" bench/sig_same_platform.py --speed-sig "$SPEED_SIG"; fi
# E4: 30 interleaved runs (about 3 h), then the pre-declared analysis and the tables
# A fresh campaign must not mix with the committed one (which has 31 run files, run 1 excluded):
# move any existing results aside first; they remain recoverable from git.
if [ -d results/r2/campaign/main ]; then mv results/r2/campaign/main "results/r2/campaign/main.previous-$(date +%Y%m%d-%H%M%S)"; fi
"$PY" bench/campaign.py --runs 30 --tag main
"$PY" bench/stats.py --tag main
"$PY" bench/explore_spread.py
"$PY" bench/make_tables_r2.py
# E5 analyses (the measurements themselves run in a Linux VM; see README)
if [ -d results/r2/netem ]; then "$PY" bench/netem/analyse_netem.py; fi
if [ -d results/r2/netem/mixed ]; then "$PY" bench/netem/analyse_mixed.py; fi

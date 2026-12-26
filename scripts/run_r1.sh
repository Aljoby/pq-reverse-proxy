#!/usr/bin/env bash
# Reproduce the results of the paper's first revision (results/, R1). For the current paper use run_all.sh.
# Prerequisites: Python >= 3.15 linked to OpenSSL >= 3.5 (e.g. `uv python install 3.15`),
# an OpenSSL >= 3.5 CLI, and optionally liboqs + liboqs-python for Falcon.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-python3.15}"
export OPENSSL="${OPENSSL:-openssl}"
"$PY" -c 'import ssl,sys; assert hasattr(ssl.SSLSocket,"group"), "need Python >= 3.15"; print(sys.version, ssl.OPENSSL_VERSION)'
[ -d lab/certs ] || bash scripts/gen_certs.sh lab/certs
mkdir -p results lab/logs
"$PY" -m pytest -q tests | tee results/tests.txt
"$PY" bench/primitives.py --openssl "$OPENSSL" --runs 5 --seconds 1 -n 1000 --warmup 100
"$PY" bench/handshake.py -n 300 --warmup 30
for i in 1 2 3; do            # three independent runs -> median and range across runs
  "$PY" bench/e2e.py -n 300 --n-keepalive 1000 --seconds 5 --concurrency 1,8,32 --out results/e2e_run$i.json
done
"$PY" bench/downgrade.py | tee results/downgrade.txt
"$PY" bench/aggregate_e2e.py
if python3 -c "import matplotlib" 2>/dev/null; then python3 bench/make_figures.py
else uv run --no-project -p 3.12 --with matplotlib --with numpy python bench/make_figures.py; fi

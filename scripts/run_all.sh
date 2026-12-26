#!/usr/bin/env bash
# Regenerate every result reported in the paper (second revision; raw data in results/r2/).
#
#   bash scripts/run_all.sh                    measure, then recompute every statistic and table
#   ANALYSIS_ONLY=1 bash scripts/run_all.sh    recompute every statistic and table from the committed
#                                              raw results only (minutes, no measurement)
#
# The measurements run through scripts/run_r2.sh (tests, E1-E4, E6) and, for E5 (network emulation),
# bench/netem/. E5 needs Linux network namespaces and root: on Linux run this script as root
# (e.g. `sudo -E PY=... bash scripts/run_all.sh`) and E5 is included; on other systems E5 is skipped
# with a message and its tables are recomputed from the committed raw results. Prerequisites and the
# versions used in the paper: README.md and docs/REPRODUCIBILITY.md. The pipeline of the paper's
# first revision is kept as scripts/run_r1.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
export PY="${PY:-python3.15}"

# E4 run exclusion: the committed campaign excludes run 1, before analysis, because the test suite
# ran during it (docs/REPRODUCIBILITY.md); a fresh campaign from run_r2.sh has no exclusion.
analyses() {
  "$PY" bench/stats.py --tag main --exclude "$E4_EXCLUDE"           # E4: pre-declared analysis
  "$PY" bench/explore_spread.py --exclude "$E4_EXCLUDE"             # E4: exploratory spread analysis
  "$PY" bench/make_tables_r2.py              # LaTeX tables of Section 7
  "$PY" bench/netem/analyse_netem.py         # E5 grid
  "$PY" bench/netem/analyse_mixed.py         # E5 mixed workload
}

if [ "${ANALYSIS_ONLY:-0}" = 1 ]; then
  E4_EXCLUDE="${E4_EXCLUDE-1}"
  analyses
  exit 0
fi

E4_EXCLUDE="${E4_EXCLUDE-}"
bash scripts/run_r2.sh
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ]; then
  "$PY" bench/netem/run_netem.py --out results/r2/netem                 # grid + pcap, about 4 h
  "$PY" bench/netem/run_netem.py --out results/r2/netem --mixed-only    # mixed workload, about 40 min
  "$PY" bench/netem/workers_resume.py                                    # cross-worker resumption
else
  echo "E5 (network emulation) skipped: it needs Linux and root. Its tables are recomputed from" >&2
  echo "the committed raw results in results/r2/netem/." >&2
fi
analyses

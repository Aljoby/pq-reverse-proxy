"""Exploratory (not pre-declared) check of the between-run spread of the handshake median in E4:
ranges per configuration and Spearman rank correlations of the per-run hybrid handshake median with
run-order position, load average before the run, run index, and the other hybrid configuration of
the same run. Output: results/r2/campaign/main/exploratory_spread.json."""
import json
import sys
from pathlib import Path

from scipy import stats as ST

sys.path.insert(0, str(Path(__file__).parent))
import stats as S  # noqa: E402

import argparse  # noqa: E402
ap = argparse.ArgumentParser()
ap.add_argument("--tag", default="main")
ap.add_argument("--exclude", default="", help="comma-separated run indices, as for stats.py")
a = ap.parse_args()
excl = {int(x) for x in a.exclude.split(",") if x}
d, runs, vals = S.load(a.tag, excl)
out = {"note": "exploratory, not pre-declared", "excluded_runs": sorted(excl), "ranges_hs_p50_ms": {}, "spearman": {}}
for lab in vals:
    v = list(vals[lab]["hs_p50_ms"].values())
    out["ranges_hs_p50_ms"][lab] = [min(v), max(v)]
for lab in ["proxy-hybrid-pool", "proxy-hybrid-strict-pool"]:
    hs = [vals[lab]["hs_p50_ms"][r["run"]] for r in runs]
    cov = {"order_position": [r["order"].index(lab) for r in runs],
           "loadavg_1min_before": [r["state_before"]["loadavg"][0] for r in runs],
           "run_index": [r["run"] for r in runs]}
    out["spearman"][lab] = {k: dict(zip(("rho", "p"), map(float, ST.spearmanr(hs, x)))) for k, x in cov.items()}
a = [vals["proxy-hybrid-pool"]["hs_p50_ms"][r["run"]] for r in runs]
b = [vals["proxy-hybrid-strict-pool"]["hs_p50_ms"][r["run"]] for r in runs]
out["spearman"]["permissive_vs_strict_same_run"] = dict(zip(("rho", "p"), map(float, ST.spearmanr(a, b))))
p = d / "exploratory_spread.json"
p.write_text(json.dumps(out, indent=2))
print(json.dumps(out["spearman"], indent=1))

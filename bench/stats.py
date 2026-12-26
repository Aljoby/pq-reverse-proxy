"""E4 (R2) analysis: per-configuration summaries and the pre-declared comparison family (work/PLAN.md, E4).

Unit of analysis: one value per run (throughput in req/s, or the run's median latency in ms).

Primary (pre-registered), for each comparison in FAMILY and each PRIMARY metric:
  * medians with 95 % BCa bootstrap CIs (10,000 resamples)
  * relative difference of medians, B/A - 1, with a 95 % BCa bootstrap CI (independent resampling)
  * Mann-Whitney U (two-sided) and Welch t; Holm correction across the family, per test
  * Cliff's delta and Hedges' g
  * TOST equivalence on log values (Welch) for the comparisons that carry a margin
Secondary (NOT pre-registered; runs are interleaved, so values are paired by run):
  * Wilcoxon signed-rank on per-run log ratios, and the median paired ratio
Descriptive: every configuration x every metric (median, BCa CI, mean, sd, CV).
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
SEED = 20261226
B = 10_000

METRICS = {
    "tp_new_c32": lambda r: _tp(r, "new_conn", 32),
    "tp_new_c1": lambda r: _tp(r, "new_conn", 1),
    "tp_ka_c32": lambda r: _tp(r, "keepalive", 32),
    "tp_ka_c1": lambda r: _tp(r, "keepalive", 1),
    "lat_new_p50_ms": lambda r: r["new_connection"]["total"]["p50"],
    "lat_new_p99_ms": lambda r: r["new_connection"]["total"]["p99"],
    "hs_p50_ms": lambda r: r["new_connection"]["handshake"]["p50"],
    "lat_ka_p50_ms": lambda r: r["keepalive"]["p50"],
    "client_cpu_new_c32": lambda r: _tpf(r, "new_conn", 32, "client_cpu_percent"),
    "server_cpu_new_c32": lambda r: _tpf(r, "new_conn", 32, "server_cpu_percent_mean"),
    "errors": lambda r: sum(t["errors"] for t in r["throughput"]),
}
PRIMARY = ["tp_new_c32", "lat_new_p50_ms"]

# (name, A = reference, B = treatment, TOST margin as a fraction or None) -- fixed before data collection
FAMILY = [
    ("hybrid_vs_classical", "proxy-classical-pool", "proxy-hybrid-pool", 0.03),
    ("strict_vs_permissive", "proxy-hybrid-pool", "proxy-hybrid-strict-pool", 0.02),
    ("mldsa44_vs_ecdsa", "proxy-hybrid-pool", "proxy-hybrid-pool-mldsa44", None),
    ("mldsa44_vs_rsa", "proxy-hybrid-pool-rsa", "proxy-hybrid-pool-mldsa44", None),
    ("mldsa65_vs_mldsa44", "proxy-hybrid-pool-mldsa44", "proxy-hybrid-pool-mldsa65", None),
    ("proxy_nopool_vs_direct", "direct", "proxy-classical-nopool", None),
    ("pool_vs_nopool", "proxy-hybrid-nopool", "proxy-hybrid-pool", None),
    ("nginx_vs_proxy", "proxy-hybrid-pool", "nginx-hybrid-pool", None),
]
SENSITIVITY = [
    ("rsa_backend_direct", "direct", "direct-rsa-backend"),
    ("rsa_backend_proxy", "proxy-hybrid-pool", "proxy-hybrid-pool-rsa-backend"),
    ("classical_pool_vs_nopool", "proxy-classical-nopool", "proxy-classical-pool"),
]


def _tp(r, mode, c):
    return _tpf(r, mode, c, "rps")


def _tpf(r, mode, c, field):
    for t in r["throughput"]:
        if t["mode"] == mode and t["concurrency"] == c:
            return t[field]
    return None


def bca_median(x, rng):
    x = np.asarray(x, float)
    if len(x) < 3 or np.all(x == x[0]):
        return [float(np.median(x))] * 2
    ci = stats.bootstrap((x,), np.median, n_resamples=B, method="BCa", confidence_level=0.95,
                         random_state=rng, vectorized=True, axis=-1).confidence_interval
    if np.isnan(ci.low) or np.isnan(ci.high):
        # BCa is undefined when the bootstrap distribution of the median is degenerate (ties at the
        # observed median); fall back to the percentile interval and flag it (deviation, PLAN.md).
        ci = stats.bootstrap((x,), np.median, n_resamples=B, method="percentile", confidence_level=0.95,
                             random_state=rng, vectorized=True, axis=-1).confidence_interval
        return [float(ci.low), float(ci.high), "percentile"]
    return [float(ci.low), float(ci.high)]


def rel_diff_ci(a, b, rng):
    a, b = np.asarray(a, float), np.asarray(b, float)

    def stat(x, y, axis=-1):
        return np.median(y, axis=axis) / np.median(x, axis=axis) - 1

    ci = stats.bootstrap((a, b), stat, n_resamples=B, method="BCa", confidence_level=0.95, random_state=rng,
                         vectorized=True, axis=-1, paired=False).confidence_interval
    return [float(ci.low), float(ci.high)]


def cliffs_delta(a, b):
    a, b = np.asarray(a), np.asarray(b)
    gt = (b[:, None] > a[None, :]).sum()
    lt = (b[:, None] < a[None, :]).sum()
    return float((gt - lt) / (len(a) * len(b)))


def hedges_g(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    na, nb = len(a), len(b)
    sp = math.sqrt(((na - 1) * a.var(ddof=1) + (nb - 1) * b.var(ddof=1)) / (na + nb - 2))
    if sp == 0:
        return 0.0
    j = 1 - 3 / (4 * (na + nb) - 9)
    return float(j * (b.mean() - a.mean()) / sp)


def tost_log(a, b, margin):
    """Two one-sided Welch tests on log values: H0 ratio <= 1-m or >= 1+m. Returns p and the 90 % CI of
    the ratio of geometric means (Welch-Satterthwaite)."""
    la, lb = np.log(a), np.log(b)
    d = lb.mean() - la.mean()
    va, vb = la.var(ddof=1) / len(la), lb.var(ddof=1) / len(lb)
    se = math.sqrt(va + vb)
    df = (va + vb) ** 2 / (va ** 2 / (len(la) - 1) + vb ** 2 / (len(lb) - 1))
    lo, hi = math.log(1 - margin), math.log(1 + margin)
    p_lower = 1 - stats.t.cdf((d - lo) / se, df)
    p_upper = stats.t.cdf((d - hi) / se, df)
    t90 = stats.t.ppf(0.95, df)
    return {"margin": margin, "p": float(max(p_lower, p_upper)),
            "ratio_gm": float(math.exp(d)), "ratio_ci90": [float(math.exp(d - t90 * se)), float(math.exp(d + t90 * se))],
            "equivalent_at_0.05": bool(max(p_lower, p_upper) < 0.05)}


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, running = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = running
    return adj


def load(tag, exclude=frozenset()):
    d = ROOT / "results" / "r2" / "campaign" / tag
    runs = [json.loads(p.read_text()) for p in sorted(d.glob("run_*.json"))]
    runs = [r for r in runs if r["run"] not in exclude]
    vals: dict = {}
    for run in runs:
        for label, rec in run["results"].items():
            for m, f in METRICS.items():
                vals.setdefault(label, {}).setdefault(m, {})[run["run"]] = f(rec)
    return d, runs, vals


def series(vals, label, metric):
    return np.array([v for _, v in sorted(vals[label][metric].items()) if v is not None], float)


def paired(vals, a, b, metric):
    ra, rb = vals[a][metric], vals[b][metric]
    common = sorted(set(ra) & set(rb))
    x = np.array([ra[i] for i in common], float)
    y = np.array([rb[i] for i in common], float)
    lr = np.log(y / x)
    w = stats.wilcoxon(lr) if len(lr) >= 6 and np.any(lr != 0) else None
    return {"n_pairs": len(common), "median_ratio": float(np.exp(np.median(lr))),
            "wilcoxon_p": float(w.pvalue) if w else None}


def compare(vals, a, b, metric, margin, rng):
    x, y = series(vals, a, metric), series(vals, b, metric)
    r = {"A": a, "B": b, "metric": metric, "n": [len(x), len(y)],
         "median_A": float(np.median(x)), "median_B": float(np.median(y)),
         "rel_diff": float(np.median(y) / np.median(x) - 1), "rel_diff_ci95": rel_diff_ci(x, y, rng),
         "mannwhitney_p": float(stats.mannwhitneyu(x, y, alternative="two-sided").pvalue),
         "welch_p": float(stats.ttest_ind(x, y, equal_var=False).pvalue),
         "cliffs_delta": cliffs_delta(x, y), "hedges_g": hedges_g(x, y),
         "paired_secondary": paired(vals, a, b, metric)}
    if margin:
        r["tost"] = tost_log(x, y, margin)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="main")
    ap.add_argument("--exclude", default="", help="comma-separated run indices excluded (pre-declared, see PLAN.md)")
    a = ap.parse_args()
    rng = np.random.default_rng(SEED)
    excl = {int(x) for x in a.exclude.split(",") if x}
    d, runs, vals = load(a.tag, excl)
    desc = {}
    for label in vals:
        desc[label] = {}
        for m in METRICS:
            x = series(vals, label, m)
            if len(x) == 0:
                continue
            desc[label][m] = {"n": len(x), "median": float(np.median(x)), "ci95": bca_median(x, rng),
                              "mean": float(x.mean()), "sd": float(x.std(ddof=1)) if len(x) > 1 else 0.0,
                              "cv": float(x.std(ddof=1) / x.mean()) if len(x) > 1 and x.mean() else None}
    fam = [compare(vals, A, Bl, m, mg, rng) | {"name": n} for n, A, Bl, mg in FAMILY for m in PRIMARY]
    for key in ("mannwhitney_p", "welch_p"):
        for r, p in zip(fam, holm([r[key] for r in fam])):
            r[key + "_holm"] = p
    sens = [compare(vals, A, Bl, m, None, rng) | {"name": n} for n, A, Bl in SENSITIVITY for m in PRIMARY]
    out = {"tag": a.tag, "runs": len(runs), "excluded_runs": sorted(excl), "seed": SEED, "bootstrap_resamples": B,
           "descriptive": desc, "family": fam, "sensitivity": sens,
           "machine_state": [{"run": r["run"], "loadavg_before": r["state_before"]["loadavg"],
                              "thermal": r["state_before"]["thermal"], "seconds": r["seconds"]} for r in runs]}
    (d / "stats.json").write_text(json.dumps(out, indent=2))
    lines = [f"# E4 campaign `{a.tag}`: {len(runs)} runs\n", "| comparison | metric | median A | median B | B/A-1 [95% CI] | MW p (Holm) | Welch p (Holm) | Cliff δ | g | TOST |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in fam:
        t = r.get("tost")
        tt = f"{'equiv' if t['equivalent_at_0.05'] else 'not shown'} (p={t['p']:.3g}, ±{t['margin']:.0%})" if t else ""
        lines.append(f"| {r['name']} | {r['metric']} | {r['median_A']:.4g} | {r['median_B']:.4g} | "
                     f"{r['rel_diff']:+.2%} [{r['rel_diff_ci95'][0]:+.2%}, {r['rel_diff_ci95'][1]:+.2%}] | "
                     f"{r['mannwhitney_p_holm']:.3g} | {r['welch_p_holm']:.3g} | {r['cliffs_delta']:+.2f} | "
                     f"{r['hedges_g']:+.2f} | {tt} |")
    (d / "stats.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

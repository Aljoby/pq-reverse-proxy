"""Analysis of the E5 mixed workload (pre-declared in work/PLAN.md: descriptive only, no tests).

Per configuration and offered rate: p50 / p90 / p99 of the response time (scheduled arrival -> last
byte, so queueing is included), overall and per request kind, each computed per repetition and then
summarised as the median over the repetitions (with min-max over repetitions). Errors, unfinished
requests and the connection actually used (for example a keep-alive request that found no idle
connection) are counted, never dropped.

Compare configurations, not request kinds: every configuration receives the identical schedule
(arrival times, kinds and sizes depend only on rate and repetition), but the kinds receive different
response sizes, so a difference between kinds mixes connection type with response size.

    python bench/netem/analyse_mixed.py [--dir results/r2/netem/mixed]
      -> <dir>/summary.json, results/r2/table_mixed.tex
"""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
CONFIGS = ["x25519/ecdsa-leaf", "hybrid/ecdsa-leaf", "hybrid/mldsa44-leaf", "hybrid/mldsa44-chain"]
KINDS = ["all", "new", "resumed", "keepalive"]


def pct(v, q):
    return float(np.percentile(v, q)) if len(v) else float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "results" / "r2" / "netem" / "mixed"))
    ap.add_argument("--table", default=str(ROOT / "results" / "r2" / "table_mixed.tex"))
    a = ap.parse_args()
    d = Path(a.dir)
    runs = collections.defaultdict(list)
    for f in sorted(d.glob("*_r*_rep*.json")):
        x = json.loads(f.read_text())
        runs[(x["config"], float(x["rate"]))].append(x)

    out = {}
    for (cfg, rate), reps in sorted(runs.items()):
        per = {k: {"p50": [], "p90": [], "p99": [], "n": []} for k in KINDS}
        errors = unfinished = scheduled = 0
        actual = collections.Counter()
        bytes_total = []
        for x in reps:
            res = x["results"]
            scheduled += x["scheduled"]
            unfinished += x["unfinished"]
            errors += sum(1 for r in res if "error" in r)
            actual.update(f'{r["kind"]}->{r.get("actual", "?")}' for r in res)
            ok = [r for r in res if "error" not in r]
            bytes_total.append(sum(r["bytes"] for r in ok))
            for k in KINDS:
                v = [r["resp_ms"] for r in ok if k == "all" or r["kind"] == k]
                per[k]["n"].append(len(v))
                for q in (50, 90, 99):
                    per[k][f"p{q}"].append(pct(v, q))
        summ = {}
        for k in KINDS:
            summ[k] = {m: {"median": float(np.median(vals)), "min": float(np.min(vals)), "max": float(np.max(vals))}
                       for m, vals in per[k].items() if m != "n"}
            summ[k]["n_per_rep"] = per[k]["n"]
        out.setdefault(cfg, {})[f"{rate:g}"] = {
            "reps": len(reps), "scheduled": scheduled, "unfinished": unfinished, "errors": errors,
            "actual": dict(actual), "bytes_per_rep": bytes_total, "resp_ms": summ}

    (d / "summary.json").write_text(json.dumps(out, indent=2))

    rates = sorted({float(r) for c in out.values() for r in c})
    lines = []
    for cfg in CONFIGS:
        if cfg not in out:
            continue
        cells = []
        for r in rates:
            s = out[cfg].get(f"{r:g}")
            if not s:
                cells.append("--")
                continue
            al, nw = s["resp_ms"]["all"], s["resp_ms"]["new"]
            cells.append(f'{al["p50"]["median"]:.0f} & {al["p90"]["median"]:.0f} & {al["p99"]["median"]:.0f} & {nw["p50"]["median"]:.0f}')
        lines.append(lab_tex(cfg) + " & " + " & ".join(cells) + " \\\\")
    Path(a.table).write_text("\n".join(lines) + "\n")
    for cfg in out:
        for r, s in out[cfg].items():
            al = s["resp_ms"]["all"]
            print(f'{cfg:22s} {r:>4s} reps={s["reps"]} err={s["errors"]} unf={s["unfinished"]} '
                  f'all p50/p90/p99={al["p50"]["median"]:.0f}/{al["p90"]["median"]:.0f}/{al["p99"]["median"]:.0f} '
                  + " ".join(f'{k}:p50={s["resp_ms"][k]["p50"]["median"]:.0f}' for k in KINDS[1:]))


def lab_tex(lab):
    g, c = lab.split("/")
    g = {"x25519": r"\id{x25519}", "hybrid": "hybrid"}[g]
    alg, kind = c.split("-")
    alg = {"ecdsa": "ECDSA", "mldsa44": "ML-DSA-44"}[alg]
    return f"{g}, {alg}" + (" + int." if kind == "chain" else "")


if __name__ == "__main__":
    main()

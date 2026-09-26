"""Combine independent end-to-end runs (results/e2e_run*.json, or e2e.json as
run 1) into results/e2e_summary.json: for every metric the median across runs
and the [min, max] range, so run-to-run variation is reported explicitly."""
from __future__ import annotations

import json
import statistics as st
from pathlib import Path

R = Path(__file__).resolve().parents[1] / "results"


def agg(xs):
    xs = [x for x in xs if x is not None]
    return {"median": st.median(xs), "min": min(xs), "max": max(xs), "runs": len(xs)}


def main():
    files = sorted(R.glob("e2e_run*.json"))
    if not (R / "e2e_run1.json").exists() and (R / "e2e.json").exists():
        files = [R / "e2e.json"] + files
    runs = [json.loads(f.read_text()) for f in files]
    if not runs:
        raise SystemExit("no e2e results found")
    labels = [r["label"] for r in runs[0]["results"]]
    out = []
    for lab in labels:
        recs = [next(x for x in run["results"] if x["label"] == lab) for run in runs]
        s = {"label": lab, "via_proxy": recs[0]["via_proxy"], "mode": recs[0]["mode"], "cert": recs[0]["cert"],
             "new_connection": {k: agg([r["new_connection"]["total"][k] for r in recs]) for k in ("p50", "p95", "p99")},
             "keepalive": {k: agg([r["keepalive"][k] for r in recs]) for k in ("p50", "p99")},
             "throughput": []}
        for t in recs[0]["throughput"]:
            same = [next(u for u in r["throughput"] if u["mode"] == t["mode"] and u["concurrency"] == t["concurrency"])
                    for r in recs]
            s["throughput"].append({"mode": t["mode"], "concurrency": t["concurrency"],
                                    "rps": agg([u["rps"] for u in same]),
                                    "p99_ms": agg([u["latency_ms"]["p99"] for u in same]),
                                    "errors": sum(u["errors"] for u in same),
                                    "cpu_percent": agg([u["proxy_cpu_percent_mean"] for u in same]),
                                    "rss_mb_max": max(u["proxy_rss_mb_max"] for u in same)})
        out.append(s)
    doc = {"method": {**runs[0]["method"], "independent_runs": len(runs), "files": [f.name for f in files]},
           "results": out}
    (R / "e2e_summary.json").write_text(json.dumps(doc, indent=2))
    print(f"aggregated {len(runs)} runs -> results/e2e_summary.json")


if __name__ == "__main__":
    main()

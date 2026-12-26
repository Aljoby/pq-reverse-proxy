"""Analysis of experiment E5 (pre-registered in work/PLAN.md, section E5).

Per cell and configuration: successful and failed connections; median TLS handshake time and TTFB
with 95 % percentile-bootstrap intervals; p90 and p99; handshake time in units of the emulated RTT
(at 0 % loss this is the number of round trips the handshake needed). Hypotheses:

  H5a  at 0 % loss, ML-DSA-65/87 with an intermediate need >= 1 extra RTT versus ECDSA; ML-DSA-44
       leaf-only does not
  H5b  the hybrid ClientHello (2 segments) costs no extra RTT at 0 % loss
  H5c  at loss >= 1 %, tails grow faster for larger server flights

Added after the grid had run, and labelled exploratory in the paper:
  * tls_rtt_units_measured = median handshake time / median TCP connect time in the same cell
    and configuration. The emulated path adds 3-12 ms to the nominal RTT (VM timers and netem
    scheduling, visible in connect_ms), which inflates the nominal ratio of a one-RTT handshake to
    1.1-1.3. Connect time is one RTT of the same path, so this ratio counts round trips.
  * delayed_pct = share of handshakes slower than the slowest handshake of the same configuration
    and RTT at 0 % loss, i.e. handshakes that loss recovery delayed. Pooled over RTT 20-200 ms.

    python bench/netem/analyse_netem.py [--dir results/r2/netem]
      -> <dir>/summary.json, results/r2/table_netem_rtt.tex, results/r2/table_netem_loss.tex
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[2]
B = 10_000
SEED = 20261228


def boot_median(x, rng):
    x = np.asarray(x, float)
    if len(x) < 3:
        return [float("nan")] * 2
    ci = stats.bootstrap((x,), np.median, n_resamples=B, method="percentile", confidence_level=0.95,
                         random_state=rng, vectorized=True, axis=-1).confidence_interval
    return [float(ci.low), float(ci.high)]


def summarise(vals, rng):
    v = np.asarray(vals, float)
    return {"n": int(len(v)), "median": float(np.median(v)), "ci95": boot_median(v, rng),
            "p90": float(np.percentile(v, 90)), "p99": float(np.percentile(v, 99)), "mean": float(v.mean())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "results" / "r2" / "netem"))
    a = ap.parse_args()
    d = Path(a.dir)
    rng = np.random.default_rng(SEED)
    cells = {}
    for f in sorted(d.glob("cell_*.json")):
        c = json.loads(f.read_text())
        rtt, loss, rate = c["cell"]["rtt_ms"], c["cell"]["loss_pct"], c["cell"]["rate"]
        out = {}
        for label, rows in c["raw"].items():
            ok = [r for r in rows if "error" not in r]
            err = [r for r in rows if "error" in r]
            s = {"ok": len(ok), "errors": len(err), "error_kinds": sorted({e["error"].split(":")[0] for e in err})}
            if ok:
                s["tls_ms"] = summarise([r["tls_ms"] for r in ok], rng)
                s["ttfb_ms"] = summarise([r["ttfb_ms"] for r in ok], rng)
                s["connect_ms"] = summarise([r["connect_ms"] for r in ok], rng)
                s["tls_rtt_units"] = s["tls_ms"]["median"] / rtt
                s["tls_rtt_units_measured"] = s["tls_ms"]["median"] / s["connect_ms"]["median"]
                s["groups"] = sorted({r["group"] for r in ok})
            out[label] = s
        cells[f.stem] = {"rtt_ms": rtt, "loss_pct": loss, "rate": rate, "n": c["n"], "seconds": c["seconds"],
                         "configs": out}
    env = json.loads((d / "environment.json").read_text()) if (d / "environment.json").exists() else {}
    seg = json.loads((d / "pcap_rtt50_loss0_segments.json").read_text()) if (d / "pcap_rtt50_loss0_segments.json").exists() else []
    seg_by = {}
    for r in seg:
        if r.get("label") and not r.get("incomplete"):
            seg_by.setdefault(r["label"], set()).add((r["server_segments"], r["server_bursts"], r["server_bytes"]))
    summary = {"cells": cells, "segments_rtt50_loss0": {k: sorted(v) for k, v in seg_by.items()},
               "environment_kernel": env.get("kernel")}

    # Hypotheses at 0 % loss, RTT >= 20 ms (1 ms is dominated by processing time)
    zero = {k: v for k, v in cells.items() if v["loss_pct"] == 0 and v["rate"] is None and v["rtt_ms"] >= 20}
    def rounds(label, key="tls_rtt_units"):
        return {v["rtt_ms"]: round(v["configs"][label][key], 2) for v in zero.values()
                if key in v["configs"].get(label, {})}
    labels = list(next(iter(cells.values()))["configs"]) if cells else []
    summary["tls_rtt_units_loss0"] = {lab: rounds(lab) for lab in labels}
    summary["tls_rtt_units_measured_loss0"] = {lab: rounds(lab, "tls_rtt_units_measured") for lab in labels}

    # Exploratory: share of handshakes delayed by loss recovery, pooled over RTT 20-200 ms
    raw = {}
    for f in sorted(d.glob("cell_*.json")):
        c = json.loads(f.read_text())
        if c["cell"]["rate"] is None:
            raw[(c["cell"]["rtt_ms"], c["cell"]["loss_pct"])] = c["raw"]
    losses = sorted({l for (_, l) in raw if l > 0})
    pool_rtts = sorted({t for (t, _) in raw if t >= 20})
    delayed = {}
    for lab in labels:
        delayed[lab] = {}
        for loss in losses:
            hits = n = 0
            for t in pool_rtts:
                thr = max(r["tls_ms"] for r in raw[(t, 0)][lab] if "error" not in r)
                rows = raw[(t, loss)][lab]
                n += len(rows)
                hits += sum(1 for r in rows if "error" in r or r["tls_ms"] > thr)   # errors count as delayed
            delayed[lab][str(loss)] = {"pct": 100.0 * hits / n, "n": n}
    summary["delayed_pct"] = {"definition": "tls_ms above the maximum tls_ms of the same configuration and RTT "
                                            "at 0 % loss; errors count as delayed; pooled over RTT "
                                            + ",".join(f"{t:g}" for t in pool_rtts) + " ms",
                              "by_config": delayed}
    (d / "summary.json").write_text(json.dumps(summary, indent=2))

    # Table: handshake time in RTT units at 0 % loss, and TTFB medians at RTT 50 ms
    rtts = sorted({v["rtt_ms"] for v in zero.values()})
    lines = []
    for lab in labels:
        segs = seg_by.get(lab)
        sg = "/".join(f"{s}" for s in sorted({x[0] for x in segs})) if segs else "--"
        bu = "/".join(f"{b}" for b in sorted({x[1] for x in segs})) if segs else "--"
        r = rounds(lab, "tls_rtt_units_measured")
        lines.append(f"{lab_tex(lab)} & {sg} & {bu} & " + " & ".join(f"{r.get(t, float('nan')):.2f}" for t in rtts) + " \\\\")
    (ROOT / "results" / "r2" / "table_netem_rtt.tex").write_text("\n".join(lines) + "\n")

    # Table: TTFB p50 / p90 / p99 at RTT 50 ms across loss rates for selected configurations
    sel = ["x25519/ecdsa-leaf", "hybrid/ecdsa-leaf", "hybrid/mldsa44-leaf", "hybrid/mldsa44-chain",
           "hybrid/mldsa65-chain", "hybrid/mldsa87-chain"]
    loss_cells = sorted([v for v in cells.values() if v["rtt_ms"] == 50 and v["rate"] is None], key=lambda v: v["loss_pct"])
    tl = []
    for lab in sel:
        row = [lab_tex(lab)]
        for v in loss_cells:
            s = v["configs"].get(lab, {}).get("ttfb_ms")
            row.append(f"{s['median']:.0f}/{s['p90']:.0f}/{s['p99']:.0f}" if s else "--")
        tl.append(" & ".join(row) + " \\\\")
    (ROOT / "results" / "r2" / "table_netem_loss.tex").write_text("\n".join(tl) + "\n")

    # Table: delayed share (%) per loss rate, pooled over RTT 20-200 ms
    td = []
    for lab in labels:
        segs = seg_by.get(lab)
        sg = "/".join(f"{x}" for x in sorted({y[0] for y in segs})) if segs else "--"
        td.append(f"{lab_tex(lab)} & {sg} & " + " & ".join(f"{delayed[lab][str(l)]['pct']:.1f}" for l in losses) + " \\\\")
    (ROOT / "results" / "r2" / "table_netem_delayed.tex").write_text("\n".join(td) + "\n")

    # Combined table for the paper: segments, bursts, RTT units at 0 % loss, delayed share by loss
    tc = []
    for lab in labels:
        segs = seg_by.get(lab)
        sg = "/".join(f"{x}" for x in sorted({y[0] for y in segs})) if segs else "--"
        bu = "/".join(f"{x}" for x in sorted({y[1] for y in segs})) if segs else "--"
        r = rounds(lab, "tls_rtt_units_measured")
        tc.append(f"{lab_tex(lab)} & {sg} & {bu} & " + " & ".join(f"{r.get(t, float('nan')):.2f}" for t in rtts)
                  + " & " + " & ".join(f"{delayed[lab][str(l)]['pct']:.1f}" for l in losses) + " \\\\")
    (ROOT / "results" / "r2" / "table_netem.tex").write_text("\n".join(tc) + "\n")
    print(json.dumps(summary["tls_rtt_units_measured_loss0"], indent=1))
    print(json.dumps({k: {l: round(x["pct"], 1) for l, x in v.items()} for k, v in delayed.items()}, indent=1))
    print(json.dumps(summary["segments_rtt50_loss0"]))


def lab_tex(lab):
    g, c = lab.split("/")
    g = {"x25519": r"\id{x25519}", "hybrid": "hybrid", "hybrid-hrr": "hybrid (HRR)"}[g]
    alg, kind = c.split("-")
    alg = {"ecdsa": "ECDSA", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}[alg]
    return f"{g}, {alg}" + (" + int." if kind == "chain" else "")


if __name__ == "__main__":
    main()

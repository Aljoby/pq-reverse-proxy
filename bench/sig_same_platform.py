"""E6 (R2): ML-DSA vs Falcon on equal terms -- same machine, same library, same compiler flags.

Runs liboqs' own `speed_sig` (built from source on this machine) for ML-DSA-44/65/87 and
Falcon-512/1024 (and the padded Falcon variants), R runs of D seconds each, and parses the
mean time per keypair/sign/verify. The build configuration printed by speed_sig (compiler,
flags, CPU extensions, liboqs version) is stored with the results.

OpenSSL's ML-DSA (a different, portable C implementation; the one the proxy executes) is
measured separately by bench/primitives.py and must not be mixed into this comparison.

Usage: python bench/sig_same_platform.py --speed-sig PATH/build-native/tests/speed_sig
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import statistics as st
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024", "Falcon-padded-512", "Falcon-padded-1024"]


def parse(out: str) -> tuple[dict, dict]:
    cfg = {}
    for key in ("Target platform", "Compiler", "Compile options", "OQS version", "OpenSSL enabled", "SHA-3",
                "OQS build flags", "CPU exts compile-time"):
        m = re.search(rf"^{re.escape(key)}:\s*(.*)$", out, re.M)
        if m:
            cfg[key] = m.group(1).strip()
    ops = {}
    for line in out.splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) >= 5 and cells[0] in ("keypair", "sign", "verify") and cells[1]:
            ops[cells[0]] = {"iterations": int(cells[1]), "mean_us": float(cells[3]), "pop_sd_us": float(cells[4])}
    return cfg, ops


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--speed-sig", required=True)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--duration", type=int, default=3)
    ap.add_argument("--out", default=str(ROOT / "results" / "r2" / "sig_same_platform.json"))
    a = ap.parse_args()
    res = {"experiment": "E6 same-platform signatures", "machine": platform.platform(),
           "cpu": subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                                 text=True).stdout.strip(),
           "runs": a.runs, "duration_s": a.duration, "algorithms": {}}
    order = [(r, alg) for r in range(a.runs) for alg in ALGS]          # interleave algorithms across runs
    raw: dict = {alg: [] for alg in ALGS}
    for r, alg in order:
        out = subprocess.run([a.speed_sig, "-d", str(a.duration), alg], capture_output=True, text=True,
                             check=True).stdout
        cfg, ops = parse(out)
        res.setdefault("build", cfg)
        raw[alg].append(ops)
        print(f"run {r} {alg:20s} " + " ".join(f"{k}={v['mean_us']:.2f}us" for k, v in ops.items()), flush=True)
        time.sleep(0.5)
    for alg, runs in raw.items():
        d = {}
        for op in ("keypair", "sign", "verify"):
            xs = [x[op]["mean_us"] / 1000 for x in runs]               # ms per operation, one value per run
            d[op] = {"median_ms": st.median(xs), "sd_ms": st.stdev(xs) if len(xs) > 1 else 0.0, "runs_ms": xs}
        res["algorithms"][alg] = d
    Path(a.out).write_text(json.dumps(res, indent=2))
    print("wrote", a.out)


if __name__ == "__main__":
    main()

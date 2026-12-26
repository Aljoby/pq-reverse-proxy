"""Generate the LaTeX tables of the second revision from raw result files (no hand-typed numbers).

    python bench/make_tables_r2.py            -> results/r2/table_e2e.tex, results/r2/table_e2e_cmp.tex
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R2 = ROOT / "results" / "r2"

ROWS = [  # (label in campaign, text)
    ("direct", r"Direct to backend (ECDSA)"),
    ("direct-rsa-backend", r"Direct to backend (RSA-2048)$^{s}$"),
    ("proxy-classical-nopool", r"Proxy, \id{x25519}, no pool"),
    ("proxy-classical-pool", r"Proxy, \id{x25519}"),
    ("proxy-hybrid-nopool", r"Proxy, hybrid, no pool"),
    ("proxy-hybrid-pool", r"Proxy, hybrid"),
    ("proxy-hybrid-strict-pool", r"Proxy, hybrid, Strict"),
    ("proxy-hybrid-pool-rsa", r"Proxy, hybrid, RSA-2048 cert."),
    ("proxy-hybrid-pool-mldsa44", r"Proxy, hybrid, ML-DSA-44 cert."),
    ("proxy-hybrid-pool-mldsa65", r"Proxy, hybrid, ML-DSA-65 cert."),
    ("proxy-hybrid-pool-rsa-backend", r"Proxy, hybrid, RSA-2048 backend$^{s}$"),
    ("nginx-hybrid-pool", r"nginx, hybrid"),
]
CMP_TEXT = {
    "hybrid_vs_classical": r"Hybrid vs.\ \id{x25519}",
    "strict_vs_permissive": r"Strict vs.\ Permissive",
    "mldsa44_vs_ecdsa": r"ML-DSA-44 vs.\ ECDSA cert.",
    "mldsa44_vs_rsa": r"ML-DSA-44 vs.\ RSA-2048 cert.",
    "mldsa65_vs_mldsa44": r"ML-DSA-65 vs.\ ML-DSA-44 cert.",
    "proxy_nopool_vs_direct": r"Proxy (no pool) vs.\ direct",
    "pool_vs_nopool": r"Pool vs.\ no pool (hybrid)",
    "nginx_vs_proxy": r"nginx vs.\ proxy (hybrid)",
}


def fmt_ci(v, nd):
    lo, hi = v["ci95"][0], v["ci95"][1]
    flag = r"$^{p}$" if len(v["ci95"]) > 2 else ""
    return f"{v['median']:.{nd}f} [{lo:.{nd}f}, {hi:.{nd}f}]{flag}"


def pct(x):
    return f"{x * 100:+.1f}".replace("-", "$-$")


def main():
    s = json.loads((R2 / "campaign" / "main" / "stats.json").read_text())
    d = s["descriptive"]
    lines = []
    for lab, text in ROWS:
        m = d[lab]
        lines.append(f"{text} & {fmt_ci(m['tp_new_c32'], 0)} & {fmt_ci(m['lat_new_p50_ms'], 3)} & "
                     f"{m['hs_p50_ms']['median']:.3f} & {m['tp_ka_c32']['median']:.0f} & {m['lat_ka_p50_ms']['median']:.3f} \\\\")
    (R2 / "table_e2e.tex").write_text("\n".join(lines) + "\n")

    fam = s["family"] if isinstance(s["family"], list) else list(s["family"].values())
    by = {}
    for r in fam:
        by.setdefault(r.get("name") or f"{r['A']}->{r['B']}", {})[r["metric"]] = r
    out = []
    for name, text in CMP_TEXT.items():
        r = by.get(name)
        if r is None:
            r = next(v for k, v in by.items() if k.endswith(name))
        cells = []
        for metric in ("tp_new_c32", "lat_new_p50_ms"):
            x = r[metric]
            lo, hi = x["rel_diff_ci95"]
            p = x["mannwhitney_p_holm"] if "mannwhitney_p_holm" in x else x.get("mw_p_holm")
            ps = "$<$0.001" if p < 1e-3 else f"{p:.3f}"
            t = x.get("tost")
            ts = "" if not t else (r"\,$\equiv$" if t["equivalent_at_0.05"] else "")
            cells.append(f"{pct(x['rel_diff'])} [{pct(lo)}, {pct(hi)}]{ts} & {ps}")
        out.append(f"{text} & {cells[0]} & {cells[1]} \\\\")
    (R2 / "table_e2e_cmp.tex").write_text("\n".join(out) + "\n")
    print((R2 / "table_e2e.tex").read_text())
    print((R2 / "table_e2e_cmp.tex").read_text())


if __name__ == "__main__":
    main()

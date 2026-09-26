"""Generate the paper's figures (PDF) and LaTeX tables from results/*.json."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
R = ROOT / "results"
FIG = R / "figures"
FIG.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.size": 9, "axes.grid": True, "grid.alpha": .3, "figure.dpi": 150,
                     "savefig.bbox": "tight", "font.family": "serif"})
C = {"classical": "#4C72B0", "pqc": "#DD8452", "hybrid": "#55A868", "slh": "#C44E52", "base": "#8C8C8C"}


def load(n):
    p = R / n
    return json.loads(p.read_text()) if p.exists() else None


def tex_escape(s):
    return str(s).replace("_", r"\_").replace("%", r"\%")


# --------------------------------------------------------------- primitives
def fig_primitives(prim):
    o = prim["openssl"]
    lib = prim.get("liboqs", {}).get("sig", {})
    sig_names = ["ECDSA-P256", "Ed25519", "RSA-2048", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                 "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"]
    rows = [(n, o["sig"][n]["sign"], o["sig"][n]["verify"], "OpenSSL") for n in sig_names if n in o["sig"]]
    for n in ("Falcon-512", "Falcon-1024"):
        if n in lib:
            rows.append((n, lib[n]["sign"], lib[n]["verify"], "liboqs"))
    fig, ax = plt.subplots(figsize=(7.0, 2.8))
    x = range(len(rows))
    w = .38
    s_med = [r[1].get("median_ms", r[1].get("median_ms")) for r in rows]
    v_med = [r[2].get("median_ms") for r in rows]
    ax.bar([i - w / 2 for i in x], s_med, w, label="sign (server, per handshake)", color=C["pqc"])
    ax.bar([i + w / 2 for i in x], v_med, w, label="verify (client)", color=C["classical"])
    ax.set_yscale("log")
    ax.set_xticks(list(x))
    ax.set_xticklabels([r[0].replace("SLH-DSA-SHA2-", "SLH-DSA-\n") + ("*" if r[3] == "liboqs" else "") for r in rows],
                       fontsize=7.5)
    ax.set_ylabel("time per operation (ms, log)")
    ax.legend(fontsize=7.5, loc="upper left")
    fig.savefig(FIG / "fig_sig_primitives.pdf")
    plt.close(fig)

    kem = [("X25519", o["kem"]["X25519"].get("derive")), ("ECDH-P256", o["kem"]["ECDH-P256"].get("derive"))]
    fig, ax = plt.subplots(figsize=(4.6, 2.5))
    names = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    ops = ["keygen", "encaps", "decaps"]
    for j, op in enumerate(ops):
        ax.bar([i + (j - 1) * .26 for i in range(len(names))], [o["kem"][n][op]["median_ms"] for n in names], .26,
               label=op, color=[C["hybrid"], C["pqc"], C["classical"]][j])
    for k, (n, s) in enumerate(kem):
        ax.axhline(s["median_ms"], ls="--" if k == 0 else ":", color="k", lw=.8, label=f"{n} derive")
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names)
    ax.set_ylabel("time per operation (ms)")
    ax.legend(fontsize=7, ncol=2)
    fig.savefig(FIG / "fig_kem_primitives.pdf")
    plt.close(fig)


def table_primitives(prim):
    o, lib = prim["openssl"], prim.get("liboqs", {})
    certs = prim["certificates"]
    cmap = {"ECDSA-P256": "ecdsa-p256", "Ed25519": "ed25519", "RSA-2048": "rsa-2048", "ML-DSA-44": "mldsa44",
            "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87", "SLH-DSA-SHA2-128f": "slhdsa128f",
            "SLH-DSA-SHA2-128s": "slhdsa128s"}
    # sizes (bytes): public key, signature -- from FIPS 204/205, RFC 8032, SEC1, verified against liboqs objects
    sizes = {"ECDSA-P256": (65, "70--72"), "Ed25519": (32, 64), "RSA-2048": (256, 256),
             "ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627),
             "SLH-DSA-SHA2-128f": (32, 17088), "SLH-DSA-SHA2-128s": (32, 7856),
             "Falcon-512": (897, "\\,$\\le$752"), "Falcon-1024": (1793, "\\,$\\le$1462")}
    level = {"ECDSA-P256": "--", "Ed25519": "--", "RSA-2048": "--", "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
             "SLH-DSA-SHA2-128f": 1, "SLH-DSA-SHA2-128s": 1, "Falcon-512": 1, "Falcon-1024": 5}
    std = {"ECDSA-P256": "FIPS 186-5", "Ed25519": "FIPS 186-5", "RSA-2048": "FIPS 186-5", "ML-DSA-44": "FIPS 204",
           "ML-DSA-65": "FIPS 204", "ML-DSA-87": "FIPS 204", "SLH-DSA-SHA2-128f": "FIPS 205",
           "SLH-DSA-SHA2-128s": "FIPS 205", "Falcon-512": "FIPS 206 (draft)", "Falcon-1024": "FIPS 206 (draft)"}
    lines = []
    for n, key in cmap.items():
        s = o["sig"][n]
        pk, sg = sizes[n]
        lines.append(f"{n} & {std[n]} & {level[n]} & {pk} & {sg} & {certs[key]['leaf_der_bytes']} & "
                     f"{s['sign']['median_ms']:.3f} $\\pm$ {s['sign']['sd_ms']:.3f} & "
                     f"{s['verify']['median_ms']:.3f} $\\pm$ {s['verify']['sd_ms']:.3f} \\\\")
    for n in ("Falcon-512", "Falcon-1024"):
        if n in lib.get("sig", {}):
            s = lib["sig"][n]
            pk, sg = sizes[n]
            lines.append(f"{n}$^\\dagger$ & {std[n]} & {level[n]} & {pk} & {sg} & n/a$^\\ddagger$ & "
                         f"{s['sign']['median_ms']:.3f} [{s['sign']['p25_ms']:.3f}, {s['sign']['p75_ms']:.3f}] & "
                         f"{s['verify']['median_ms']:.3f} [{s['verify']['p25_ms']:.3f}, {s['verify']['p75_ms']:.3f}] \\\\")
    (R / "table_signatures.tex").write_text("\n".join(lines) + "\n")

    kl = []
    ks = {"ML-KEM-512": (800, 768, 1), "ML-KEM-768": (1184, 1088, 3), "ML-KEM-1024": (1568, 1568, 5)}
    for n, (ek, ct, lv) in ks.items():
        s = o["kem"][n]
        kl.append(f"{n} & {lv} & {ek} & {ct} & {s['keygen']['median_ms']:.4f} $\\pm$ {s['keygen']['sd_ms']:.4f} & "
                  f"{s['encaps']['median_ms']:.4f} $\\pm$ {s['encaps']['sd_ms']:.4f} & "
                  f"{s['decaps']['median_ms']:.4f} $\\pm$ {s['decaps']['sd_ms']:.4f} \\\\")
    for n, k in (("X25519", "X25519"), ("ECDH-P256", "ECDH-P256")):
        d = o["kem"][k]["derive"]
        kl.append(f"{n} (ECDH) & -- & {32 if n == 'X25519' else 65} & {32 if n == 'X25519' else 65} & "
                  f"\\multicolumn{{3}}{{c}}{{derive: {d['median_ms']:.4f} $\\pm$ {d['sd_ms']:.4f}}} \\\\")
    (R / "table_kem.tex").write_text("\n".join(kl) + "\n")


# --------------------------------------------------------------- handshake
def fig_handshake(hs):
    res = hs["results"]
    g = [r for r in res if r["sweep"] == "group"]
    c = [r for r in res if r["sweep"] == "certificate"]
    fig, axs = plt.subplots(1, 2, figsize=(7.4, 3.0), gridspec_kw={"width_ratios": [1.2, 1]}, constrained_layout=True)
    short = {"x25519": "X25519", "secp256r1": "P-256", "X25519MLKEM768": "X25519\nMLKEM768",
             "X25519MLKEM768-HRR": "X25519\nMLKEM768\n(HRR)", "SecP256r1MLKEM768": "P-256\nMLKEM768",
             "SecP384r1MLKEM1024": "P-384\nMLKEM1024"}
    lab = [short.get(r["label"].replace("grp_", ""), r["label"]) for r in g]
    axs[0].bar(range(len(g)), [r["latency_ms"]["median"] for r in g],
               yerr=[[r["latency_ms"]["median"] - r["latency_ms"]["min"] for r in g],
                     [r["latency_ms"]["p95"] - r["latency_ms"]["median"] for r in g]],
               color=[C["hybrid"] if "MLKEM" in r["label"] else C["classical"] for r in g], capsize=2)
    axs[0].plot(range(len(g)), [r["proxy_cpu_ms_per_handshake"] for r in g], "kD", ms=4, label="proxy CPU / handshake")
    axs[0].set_xticks(range(len(g)))
    axs[0].set_xticklabels(lab, fontsize=6)
    axs[0].set_ylabel("ms")
    axs[0].set_title("(a) key-exchange group (ECDSA-P256 cert.)", fontsize=8)
    axs[0].legend(fontsize=6.5)
    labc = [r["cert_alg"].replace("slhdsa", "SLH-").replace("mldsa", "ML-DSA-") for r in c]
    axs[1].bar(range(len(c)), [r["latency_ms"]["median"] for r in c],
               yerr=[[r["latency_ms"]["median"] - r["latency_ms"]["min"] for r in c],
                     [r["latency_ms"]["p95"] - r["latency_ms"]["median"] for r in c]],
               color=[C["slh"] if "slh" in r["cert_alg"] else C["pqc"] if "mldsa" in r["cert_alg"] else C["classical"]
                      for r in c], capsize=2)
    axs[1].plot(range(len(c)), [r["proxy_cpu_ms_per_handshake"] for r in c], "kD", ms=4)
    axs[1].set_yscale("log")
    axs[1].set_xticks(range(len(c)))
    axs[1].set_xticklabels(labc, fontsize=6.5, rotation=30)
    axs[1].set_title("(b) server certificate (X25519MLKEM768)", fontsize=8)
    fig.savefig(FIG / "fig_handshake.pdf")
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(4.8, 2.6))
    ax.bar(range(len(c)), [r["server_flight_bytes"] for r in c], color=C["pqc"])
    ax.axhline(14600, color="k", ls="--", lw=.8, label="initial cwnd (10 x 1460 B)")
    ax.set_xticks(range(len(c)))
    ax.set_xticklabels(labc, fontsize=7, rotation=30)
    ax.set_ylabel("server handshake flight (bytes)")
    ax.legend(fontsize=7)
    fig.savefig(FIG / "fig_wire_bytes.pdf")
    plt.close(fig)

    lines = []
    for r in g + c + [x for x in res if x["sweep"] == "mode"]:
        L = r["latency_ms"]
        lines.append(f"{tex_escape(r['label'])} & {tex_escape(r['negotiated_group'])} & {tex_escape(r['server_sigalg'])} & "
                     f"{r['clienthello_bytes']} & {int(r['server_flight_bytes'])} & {r['round_trips']} & "
                     f"{L['median']:.3f} & {L['p95']:.3f} & {L['p99']:.3f} & {r['proxy_cpu_ms_per_handshake']:.3f} \\\\")
    (R / "table_handshake.tex").write_text("\n".join(lines) + "\n")


# --------------------------------------------------------------- e2e
def fig_e2e_summary(summ):
    res = summ["results"]
    names = [r["label"] for r in res]
    fig, axs = plt.subplots(1, 2, figsize=(7.4, 3.0), constrained_layout=True)
    for mi, mode in enumerate(("new_conn", "keepalive")):
        ax = axs[mi]
        concs = sorted({t["concurrency"] for r in res for t in r["throughput"]})
        w = .8 / len(concs)
        top = 0
        for k, cc in enumerate(concs):
            ts = [next(t for t in r["throughput"] if t["mode"] == mode and t["concurrency"] == cc) for r in res]
            med = [t["rps"]["median"] for t in ts]
            err = [[m - t["rps"]["min"] for m, t in zip(med, ts)], [t["rps"]["max"] - m for m, t in zip(med, ts)]]
            ax.bar([i + (k - (len(concs) - 1) / 2) * w for i in range(len(res))], med, w, yerr=err, capsize=1.5,
                   label=f"C={cc}")
            top = max(top, max(t["rps"]["max"] for t in ts))
        ax.set_ylim(0, top * 1.22)
        ax.set_xticks(range(len(res)))
        ax.set_xticklabels([n.replace("proxy-", "").replace("hybrid", "hyb") for n in names], rotation=35, fontsize=6.5)
        ax.set_title("(a) new connection per request" if mode == "new_conn" else "(b) persistent connections", fontsize=8)
        if mi == 0:
            ax.set_ylabel("requests / s (median of 3 runs)")
        ax.legend(fontsize=6.5, ncol=3, loc="upper center")
    fig.savefig(FIG / "fig_throughput.pdf")
    plt.close(fig)

    lines = []
    for r in res:
        nc, ka = r["new_connection"], r["keepalive"]
        tp = {(t["mode"], t["concurrency"]): t for t in r["throughput"]}
        cmax = max(c for m, c in tp if m == "new_conn")
        t1, tk = tp[("new_conn", cmax)], tp[("keepalive", cmax)]
        lines.append(
            f"{tex_escape(r['label'])} & {nc['p50']['median']:.3f} [{nc['p50']['min']:.3f}, {nc['p50']['max']:.3f}] & "
            f"{nc['p99']['median']:.3f} & {ka['p50']['median']:.3f} & "
            f"{t1['rps']['median']:.0f} [{t1['rps']['min']:.0f}, {t1['rps']['max']:.0f}] & "
            f"{tk['rps']['median']:.0f} & {t1['cpu_percent']['median']:.0f} & "
            f"{max(t['rss_mb_max'] for t in r['throughput']):.0f} \\\\")
    (R / "table_e2e.tex").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    p = load("primitives.json")
    if p:
        fig_primitives(p)
        table_primitives(p)
    h = load("handshake.json")
    if h:
        fig_handshake(h)
    e = load("e2e_summary.json")
    if e:
        fig_e2e_summary(e)
    print("figures in", FIG)

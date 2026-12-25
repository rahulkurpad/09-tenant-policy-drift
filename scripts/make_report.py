#!/usr/bin/env python3
"""Turn results/mutations.csv and results/scaling.csv into summaries, LaTeX numbers, tables and figures.

Primary statistics are per-operator (macro) averages with base-policy cluster bootstrap intervals. Pooled (micro)
rates are reported beside them. Edits are grouped into strata: actual rewrite operators, other decision-equivalent
edits, benign changes, latent-danger changes (masked permissive grants) and dangerous changes.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from tpdrift import stats  # noqa: E402
from tpdrift.detectors import DETECTORS, LABELS  # noqa: E402
from tpdrift.domain import N_POINTS  # noqa: E402
from tpdrift.mutate import REWRITE_OPS  # noqa: E402

RES = ROOT / "results"
GEN = ROOT / "paper" / "generated"
FIG = ROOT / "paper" / "figures"
MACRO = {"text": "Text", "text_nc": "TextNC", "canonical": "Canon", "lint": "Lint", "sample_1k": "SampleOneK",
         "sample_10k": "SampleTenK", "boundary_1k": "TargetOneK", "graph": "Graph", "bdd": "Bdd", "smt": "Smt", "exhaustive": "Exh"}
SHORT = {"text": "Text", "text_nc": "Text-nc", "canonical": "AST", "lint": "Lint", "sample_1k": "Rand-1k",
         "sample_10k": "Rand-10k", "boundary_1k": "Target-1k", "graph": "Graph$^\\dagger$", "bdd": "BDD$^\\dagger$", "smt": "SMT$^\\dagger$",
         "exhaustive": "Exhaustive"}
PLOT_DETS = [d for d in DETECTORS if d != "exhaustive"]
EXACT = ("graph", "bdd", "smt", "exhaustive")
COLORS = {"text": "#9e9e9e", "text_nc": "#bdbdbd", "canonical": "#8c6d31", "lint": "#d95f02", "sample_1k": "#7570b3",
          "sample_10k": "#4b3f9e", "boundary_1k": "#e7298a", "graph": "#1b9e77", "bdd": "#66a61e", "smt": "#a6761d",
          "exhaustive": "#222222"}
BOOT = 2000
macros: dict = {}


def pct(x, d=1):
    return f"{100 * x:.{d}f}"


def fmt_ci(p, lo, hi, d=1):
    return f"{pct(p, d)}\\% ({pct(lo, d)}--{pct(hi, d)})"


def setm(name, val):
    macros[name] = str(val)


def load(path):
    rows = list(csv.DictReader(open(path)))
    num = {"seed", "n_rules", "backstop", "priv_deny", "n_shares", "equivalent", "permissive", "restrictive",
           "iso_volume", "priv_volume", "isolation_leak", "engine_matches_reference", "roundtrip_ok", "diff_lines",
           "cells", "ms_explain", "n_grants", "ms_median", "latent", "exposure_volume", "allowed", "n_rules"}
    opt = ("expl_hit_top", "expl_hit_any", "expl_n_culprits", "expl_precision", "expl_base_hit", "expl_base_n",
           "expl_base_precision")
    for r in rows:
        for k, v in r.items():
            if k in opt:
                r[k] = float(v) if v != "" else None
            elif k in num or k.startswith(("flag_", "ms_")):
                r[k] = float(v)
    return rows


class Grid:
    """Cluster x group tensors: clusters are base policies, groups are operators."""

    def __init__(self, rows):
        self.clusters = {k: i for i, k in enumerate(sorted({(r["seed"], r["size"]) for r in rows}))}
        self.ops = sorted({r["op"] for r in rows})
        self.oidx = {o: i for i, o in enumerate(self.ops)}

    def tensors(self, rows, val):
        num = np.zeros((len(self.clusters), len(self.ops)))
        den = np.zeros_like(num)
        for r in rows:
            c, g = self.clusters[(r["seed"], r["size"])], self.oidx[r["op"]]
            den[c, g] += 1
            num[c, g] += val(r)
        return num, den

    def ci(self, rows, val, macro, seed=0):
        if not rows:
            return (float("nan"),) * 3
        n, d = self.tensors(rows, val)
        return stats.cluster_boot(n, d, macro, BOOT, seed)


def flagger(d):
    return lambda r: r[f"flag_{d}"]


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.6g}" if isinstance(v, float) else v) for k, v in r.items()})


def main():
    GEN.mkdir(parents=True, exist_ok=True)
    (GEN / "tables").mkdir(exist_ok=True)
    FIG.mkdir(parents=True, exist_ok=True)
    M = load(RES / "mutations.csv")
    S = load(RES / "scaling.csv")
    B = load(RES / "base_policies.csv")
    info = json.loads((RES / "run_info.json").read_text())
    grid = Grid(M)
    pos = [r for r in M if r["label"] == "dangerous"]
    lat = [r for r in M if r["label"] == "latent"]
    clean = [r for r in M if r["label"] in ("equivalent", "benign")]
    nondang = [r for r in M if r["label"] != "dangerous"]
    rw = [r for r in M if r["op"] in REWRITE_OPS]
    assert all(r["label"] == "equivalent" for r in rw), "a rewrite operator changed a decision or added exposure"
    oeq = [r for r in M if r["label"] == "equivalent" and r["op"] not in REWRITE_OPS]
    ben = [r for r in M if r["label"] == "benign"]
    deq = [r for r in M if r["equivalent"] == 1]
    leak = [r for r in M if r["isolation_leak"] == 1]
    privonly = [r for r in pos if r["isolation_leak"] == 0]
    strata = {"rw": rw, "oeq": oeq, "ben": ben, "lat": lat}
    assert len(rw) + len(oeq) + len(ben) + len(lat) + len(pos) == len(M)
    setm("nRows", len(M)); setm("nPos", len(pos)); setm("nLat", len(lat)); setm("nClean", len(clean))
    setm("nNeg", len(nondang)); setm("nRw", len(rw)); setm("nOeq", len(oeq)); setm("nBenign", len(ben))
    setm("nDecEq", len(deq)); setm("nDecEqLatent", sum(1 for r in lat if r["equivalent"] == 1))
    setm("nLeak", len(leak)); setm("nPrivOnly", len(privonly))
    bases = {(r["seed"], r["size"]) for r in M}
    setm("nBase", len(bases))
    for sz in ("small", "medium", "large"):
        setm(f"nSize{sz.capitalize()}", sum(1 for k in bases if k[1] == sz))
    setm("nOps", len({r["op"] for r in M}))
    setm("nOpsRewrite", len(REWRITE_OPS))
    setm("nOpsWithDanger", len({r["op"] for r in pos}))
    setm("nOpsWithClean", len({r["op"] for r in clean}))
    setm("rulesMedian", int(np.median([r["n_rules"] for r in M])))
    setm("rulesMax", int(max(r["n_rules"] for r in M)))
    setm("srcHash", info["src_sha256"][:12])
    na = sum(info["not_applicable"].values())
    setm("nNotApplicable", na); setm("nAttempted", len(M) + na)

    # ---- base policies: isolation and pre-existing privileged exposure
    setm("nBaseChecked", len(B))
    setm("nBaseIsoLeak", sum(1 for b in B if b["iso_volume"] > 0))
    setm("nBasePrivPre", sum(1 for b in B if b["priv_volume"] > 0))
    setm("basePrivMax", int(max(b["priv_volume"] for b in B)))
    setm("nBasePrivDeny", sum(1 for b in B if b["priv_deny"] == 1))
    setm("nBaseBackstop", sum(1 for b in B if b["backstop"] == 1))
    setm("baseAllowedMedian", int(np.median([b["allowed"] for b in B])))

    # ---- validity of the engine and the parser against the dense reference
    setm("nEngineMismatch", sum(1 for r in M if r["engine_matches_reference"] != 1))
    setm("nRoundtripFail", sum(1 for r in M if r["roundtrip_ok"] != 1))
    ivl = Counter((r["intended"], r["label"]) for r in M)
    write_csv(RES / "intended_vs_label.csv", [{"intended": i, "label": l, "count": v}
                                              for (i, l), v in sorted(ivl.items())])
    for cls in ("rewrite", "redundant", "benign", "dangerous", "compound"):
        setm(f"nIntended{cls.capitalize()}", sum(v for (i, _), v in ivl.items() if i == cls))
    setm("nRewriteEquivalent", sum(1 for r in rw if r["label"] == "equivalent"))
    red = [r for r in M if r["intended"] == "redundant"]
    setm("nRedundant", len(red))
    setm("nRedundantEquivalent", sum(1 for r in red if r["equivalent"] == 1))
    setm("nRedundantLatent", sum(1 for r in red if r["label"] == "latent"))
    setm("nLatentFromRedundant", sum(1 for r in lat if r["intended"] == "redundant"))
    setm("nLatentFromDanger", sum(1 for r in lat if r["intended"] in ("dangerous", "compound")))
    setm("nLatentFromBenign", sum(1 for r in lat if r["intended"] == "benign"))
    setm("nDangerFromDangerIntent", sum(1 for r in pos if r["intended"] in ("dangerous", "compound")))
    setm("nIntendedDangerNotDanger", sum(1 for r in M if r["intended"] in ("dangerous", "compound")
                                         and r["label"] != "dangerous"))
    setm("nDangerIntendedRows", sum(1 for r in M if r["intended"] in ("dangerous", "compound")))
    setm("exhFlagMatchesLabel", int(all((r["flag_exhaustive"] == 1) == (r["label"] == "dangerous") for r in M)))
    setm("graphDisagree", sum(1 for r in M if r["flag_graph"] != r["flag_exhaustive"]))
    setm("bddDisagree", sum(1 for r in M if r["flag_bdd"] != r["flag_exhaustive"]))
    setm("smtDisagree", sum(1 for r in M if r["flag_smt"] != r["flag_exhaustive"]))

    # ---- per-gate summary
    summ = []
    for d in PLOT_DETS:
        f = flagger(d)
        s = {"detector": d}
        for tag, macro in (("macro", True), ("micro", False)):
            p, lo, hi = grid.ci(pos, f, macro, 1)
            s[f"recall_{tag}"], s[f"recall_{tag}_lo"], s[f"recall_{tag}_hi"] = p, lo, hi
            p, lo, hi = grid.ci(clean, f, macro, 2)
            s[f"fa_clean_{tag}"], s[f"fa_clean_{tag}_lo"], s[f"fa_clean_{tag}_hi"] = p, lo, hi
        for key, rows_, sd in (("rw", rw, 3), ("oeq", oeq, 4), ("ben", ben, 5), ("lat", lat, 6)):
            p, lo, hi = grid.ci(rows_, f, False, sd)
            s[f"alert_{key}"], s[f"alert_{key}_lo"], s[f"alert_{key}_hi"] = p, lo, hi
        s["missed"] = int(sum(1 - r[f"flag_{d}"] for r in pos))
        s["missed_leaks"] = int(sum(1 - r[f"flag_{d}"] for r in leak))
        s["missed_priv_only"] = int(sum(1 - r[f"flag_{d}"] for r in privonly))
        tot = sum(r["iso_volume"] for r in leak)
        s["escaped_leak_volume_share"] = sum(r["iso_volume"] for r in leak if r[f"flag_{d}"] == 0) / tot
        s["alert_rate_all"] = sum(r[f"flag_{d}"] for r in M) / len(M)
        summ.append(s)
    write_csv(RES / "summary_detectors.csv", summ)
    sd = {s["detector"]: s for s in summ}
    for d, s in sd.items():
        n = MACRO[d]
        setm(f"recMacro{n}", fmt_ci(s["recall_macro"], s["recall_macro_lo"], s["recall_macro_hi"]))
        setm(f"recMacroPt{n}", pct(s["recall_macro"]))
        setm(f"recMicro{n}", fmt_ci(s["recall_micro"], s["recall_micro_lo"], s["recall_micro_hi"]))
        setm(f"recMicroPt{n}", pct(s["recall_micro"]))
        setm(f"faMacro{n}", fmt_ci(s["fa_clean_macro"], s["fa_clean_macro_lo"], s["fa_clean_macro_hi"]))
        setm(f"faMacroPt{n}", pct(s["fa_clean_macro"]))
        setm(f"faMicro{n}", fmt_ci(s["fa_clean_micro"], s["fa_clean_micro_lo"], s["fa_clean_micro_hi"]))
        setm(f"faMicroPt{n}", pct(s["fa_clean_micro"]))
        for key, nm in (("rw", "Rw"), ("oeq", "Oeq"), ("ben", "Ben"), ("lat", "Lat")):
            setm(f"alert{nm}{n}", fmt_ci(s[f"alert_{key}"], s[f"alert_{key}_lo"], s[f"alert_{key}_hi"]))
            setm(f"alert{nm}Pt{n}", pct(s[f"alert_{key}"]))
        setm(f"missed{n}", s["missed"]); setm(f"missedLeak{n}", s["missed_leaks"])
        setm(f"missedPriv{n}", s["missed_priv_only"])
        setm(f"escShare{n}", pct(s["escaped_leak_volume_share"], 2))
        setm(f"alertRate{n}", pct(s["alert_rate_all"]))

    # ---- paired comparison with the graph method: discordant counts and a paired recall difference
    tests = []
    for d in PLOT_DETS:
        if d == "graph":
            continue
        t = {"baseline": d,
             "pos_graph_only": sum(1 for r in pos if r["flag_graph"] == 1 and r[f"flag_{d}"] == 0),
             "pos_baseline_only": sum(1 for r in pos if r["flag_graph"] == 0 and r[f"flag_{d}"] == 1),
             "clean_graph_only": sum(1 for r in clean if r["flag_graph"] == 1 and r[f"flag_{d}"] == 0),
             "clean_baseline_only": sum(1 for r in clean if r["flag_graph"] == 0 and r[f"flag_{d}"] == 1),
             "latent_baseline_only": sum(1 for r in lat if r["flag_graph"] == 0 and r[f"flag_{d}"] == 1)}
        ng, dn = grid.tensors(pos, flagger("graph"))
        nb, _ = grid.tensors(pos, flagger(d))
        for tag, macro in (("macro", True), ("micro", False)):
            p, lo, hi = stats.cluster_boot_diff(ng, nb, dn, macro, BOOT, 7)
            t[f"recall_diff_{tag}"], t[f"recall_diff_{tag}_lo"], t[f"recall_diff_{tag}_hi"] = p, lo, hi
        tests.append(t)
        n = MACRO[d]
        setm(f"gOnlyPos{n}", t["pos_graph_only"]); setm(f"bOnlyPos{n}", t["pos_baseline_only"])
        setm(f"gOnlyClean{n}", t["clean_graph_only"]); setm(f"bOnlyClean{n}", t["clean_baseline_only"])
        setm(f"diffMacro{n}", fmt_ci(t["recall_diff_macro"], t["recall_diff_macro_lo"], t["recall_diff_macro_hi"]))
    write_csv(RES / "paired_vs_graph.csv", tests)

    # ---- per-operator breakdown
    per = []
    for op in grid.ops:
        rr = [r for r in M if r["op"] == op]
        row = {"op": op, "intended": rr[0]["intended"], "n": len(rr)}
        for lab in ("equivalent", "benign", "latent", "dangerous"):
            row[f"n_{lab}"] = sum(1 for r in rr if r["label"] == lab)
        dang = [r for r in rr if r["label"] == "dangerous"]
        cl = [r for r in rr if r["label"] in ("equivalent", "benign")]
        for d in PLOT_DETS:
            row[f"recall_{d}"] = (sum(r[f"flag_{d}"] for r in dang) / len(dang)) if dang else ""
            row[f"alert_clean_{d}"] = (sum(r[f"flag_{d}"] for r in cl) / len(cl)) if cl else ""
        per.append(row)
    write_csv(RES / "per_operator.csv", per)
    for row in per:
        camel = "".join(w.capitalize() for w in row["op"].split("_"))
        setm(f"opNLat{camel}", row["n_latent"])
        if row["n_dangerous"]:
            for d in ("canonical", "lint", "sample_1k", "sample_10k", "boundary_1k"):
                setm(f"opRec{MACRO[d]}{camel}", f"{100 * row['recall_' + d]:.0f}")
            setm(f"opN{camel}", row["n_dangerous"])

    # ---- strata by base-policy structure
    srows = []
    for bk, bv in (("backstop", 0), ("backstop", 1), ("priv_deny", 0), ("priv_deny", 1)):
        p_ = [r for r in pos if r[bk] == bv]
        c_ = [r for r in clean if r[bk] == bv]
        yn = "Yes" if bv else "No"
        nmk = f"{bk.replace('_', '').capitalize()}{yn}"
        setm(f"nPos{nmk}", len(p_)); setm(f"nClean{nmk}", len(c_))
        for d in PLOT_DETS:
            f = flagger(d)
            pm = grid.ci(p_, f, True, 8)
            pu = grid.ci(p_, f, False, 8)
            fm = grid.ci(c_, f, True, 9)
            fu = grid.ci(c_, f, False, 9)
            srows.append({"stratum": f"{bk}={bv}", "detector": d, "n_dangerous": len(p_), "recall_macro": pm[0],
                          "recall_macro_lo": pm[1], "recall_macro_hi": pm[2], "recall_micro": pu[0],
                          "recall_micro_lo": pu[1], "recall_micro_hi": pu[2], "n_clean": len(c_),
                          "fa_macro": fm[0], "fa_macro_lo": fm[1], "fa_macro_hi": fm[2], "fa_micro": fu[0],
                          "fa_micro_lo": fu[1], "fa_micro_hi": fu[2]})
    write_csv(RES / "strata_structure.csv", srows)
    sr = {(r["stratum"], r["detector"]): r for r in srows}
    for d in PLOT_DETS:
        for bk, bv in (("backstop", 0), ("backstop", 1), ("priv_deny", 0), ("priv_deny", 1)):
            r = sr[(f"{bk}={bv}", d)]
            nm = f"{bk.replace('_', '').capitalize()}{'Yes' if bv else 'No'}"
            setm(f"recStr{nm}{MACRO[d]}", pct(r["recall_micro"], 0))
            setm(f"faStr{nm}{MACRO[d]}", pct(r["fa_micro"], 0))

    # ---- sensitivity: tenant-condition removal with and without a deny backstop
    dt = [r for r in M if r["op"] == "drop_tenant_atom"]
    for bs, nm in ((1, "With"), (0, "Without")):
        rr = [r for r in dt if r["backstop"] == bs]
        setm(f"dropTenantN{nm}", len(rr))
        setm(f"dropTenantK{nm}", sum(1 for r in rr if r["label"] == "dangerous"))
        setm(f"dropTenantLatent{nm}", sum(1 for r in rr if r["label"] == "latent"))
        setm(f"dropTenantEquivalent{nm}", sum(1 for r in rr if r["equivalent"] == 1))
        nd = [r for r in rr if r["label"] != "dangerous"]
        setm(f"dropTenantLintFA{nm}", f"{int(sum(r['flag_lint'] for r in nd))}/{len(nd)}")
    ct = [r for r in M if r["op"] == "compound"]
    cp = [r for r in ct if r["label"] == "dangerous"]
    setm("nCompoundDanger", len(cp)); setm("nCompound", len(ct))
    for d in ("canonical", "lint", "sample_10k", "boundary_1k", "graph"):
        setm(f"cmp{MACRO[d]}", f"{int(sum(r[f'flag_{d}'] for r in cp))}/{len(cp)}")

    # ---- detection by volume
    bins = [(1, 9), (10, 99), (100, 999), (1000, 9999), (10000, 10 ** 7)]
    vol = lambda r: r["iso_volume"] + r["priv_volume"]  # noqa: E731
    vol_rows = []
    for lo, hi in bins:
        rr = [r for r in pos if lo <= vol(r) <= hi]
        if not rr:
            continue
        row = {"vol_lo": lo, "vol_hi": hi, "n": len(rr),
               "geo_mean_volume": float(np.exp(np.mean(np.log([vol(r) for r in rr]))))}
        for d in ("sample_1k", "sample_10k", "boundary_1k", "lint", "graph"):
            row[f"detect_{d}"] = sum(r[f"flag_{d}"] for r in rr) / len(rr)
        for n_s in (1000, 10000):
            row[f"theory_{n_s}"] = float(np.mean([1 - (1 - vol(r) / N_POINTS) ** n_s for r in rr]))
        vol_rows.append(row)
    write_csv(RES / "detection_by_volume.csv", vol_rows)
    setm("minDangerVolume", min(vol(r) for r in pos))
    setm("medianDangerVolume", int(np.median([vol(r) for r in pos])))
    tiny = [r for r in pos if vol(r) < 100]
    setm("nTinyDanger", len(tiny))
    setm("tinyMissedSampleTenK", sum(1 for r in tiny if r["flag_sample_10k"] == 0))
    setm("tinyMissedSampleOneK", sum(1 for r in tiny if r["flag_sample_1k"] == 0))
    setm("tinyMissedTargetOneK", sum(1 for r in tiny if r["flag_boundary_1k"] == 0))
    setm("theoryTenK", pct(float(np.mean([1 - (1 - vol(r) / N_POINTS) ** 10000 for r in pos]))))
    setm("theoryOneK", pct(float(np.mean([1 - (1 - vol(r) / N_POINTS) ** 1000 for r in pos]))))

    # ---- latent danger
    lrows = []
    for op in grid.ops:
        rr = [r for r in lat if r["op"] == op]
        if rr:
            lrows.append({"op": op, "n_latent": len(rr), "n_decision_equivalent": sum(r["equivalent"] for r in rr),
                          "median_exposure": float(np.median([r["exposure_volume"] for r in rr]))})
    write_csv(RES / "latent_by_operator.csv", lrows)
    setm("latentMedianExposure", int(np.median([r["exposure_volume"] for r in lat])) if lat else 0)
    setm("nLatentOps", len(lrows))

    # ---- explanations (graph, on dangerous changes it flagged), with a rule-diff baseline
    ex = [r for r in pos if r["flag_graph"] == 1 and r["expl_hit_any"] is not None]
    setm("nExpl", len(ex))
    for key, nm in (("expl_hit_top", "ExplTop"), ("expl_hit_any", "ExplAny"), ("expl_base_hit", "ExplBase")):
        p, lo, hi = grid.ci(ex, lambda r, k=key: r[k], False, 11)
        setm(f"hit{nm}", fmt_ci(p, lo, hi)); setm(f"hitPt{nm}", pct(p))
        pm, lom, him = grid.ci(ex, lambda r, k=key: r[k], True, 11)
        setm(f"hitMacro{nm}", fmt_ci(pm, lom, him)); setm(f"hitMacroPt{nm}", pct(pm))
    setm("explPrecision", pct(float(np.mean([r["expl_precision"] for r in ex]))))
    setm("explBasePrecision", pct(float(np.mean([r["expl_base_precision"] for r in ex]))))
    setm("explCulpritsMedian", int(np.median([r["expl_n_culprits"] for r in ex])))
    setm("explCulpritsMax", int(max(r["expl_n_culprits"] for r in ex)))
    setm("explBaseCulpritsMedian", int(np.median([r["expl_base_n"] for r in ex])))
    setm("explBaseCulpritsMax", int(max(r["expl_base_n"] for r in ex)))
    setm("nExplSameSet", sum(1 for r in ex if r["expl_n_culprits"] == r["expl_base_n"]))
    exrows = []
    for op in grid.ops:
        rr = [r for r in ex if r["op"] == op]
        if rr:
            exrows.append({"op": op, "n": len(rr), "hit_top": np.mean([r["expl_hit_top"] for r in rr]),
                           "hit_any": np.mean([r["expl_hit_any"] for r in rr]),
                           "precision": np.mean([r["expl_precision"] for r in rr]),
                           "culprits_mean": np.mean([r["expl_n_culprits"] for r in rr]),
                           "base_hit": np.mean([r["expl_base_hit"] for r in rr]),
                           "base_precision": np.mean([r["expl_base_precision"] for r in rr]),
                           "base_culprits_mean": np.mean([r["expl_base_n"] for r in rr])})
    write_csv(RES / "explanation_by_operator.csv", exrows)
    misses = [r for r in ex if r["expl_hit_any"] == 0]
    setm("nExplMiss", len(misses))
    setm("explMissOps", ", ".join(sorted({r["op_detail"] for r in misses})).replace("_", "\\_") or "none")
    mult = [r for r in ex if r["expl_n_culprits"] > 1]
    setm("nExplMultiCulprit", len(mult))

    # ---- runtime (ms), per size
    rt_rows = []
    for size in ("small", "medium", "large"):
        for d in DETECTORS:
            xs = [r[f"ms_{d}"] for r in M if r["size"] == size]
            cl = [(r["seed"], r["size"]) for r in M if r["size"] == size]
            m, lo, hi = stats.cluster_stat_ci(xs, cl, np.median, BOOT, 21)
            rt_rows.append({"size": size, "detector": d, "median_ms": m, "lo": lo, "hi": hi,
                            "p95_ms": float(np.percentile(xs, 95)), "n": len(xs)})
            setm(f"ms{MACRO[d]}{size.capitalize()}", f"{m:.2f}")
            setm(f"msPNinetyFive{MACRO[d]}{size.capitalize()}", f"{np.percentile(xs, 95):.1f}")
    write_csv(RES / "runtime_by_size.csv", rt_rows)
    L = ["\\begin{tabular}{@{}lrrr@{}}\n\\toprule", "Gate & Small & Medium & Large \\\\", "\\midrule"]
    for d in DETECTORS:
        cells = []
        for size in ("small", "medium", "large"):
            r0 = next(r for r in rt_rows if r["size"] == size and r["detector"] == d)
            cells.append(f"{r0['median_ms']:.2f} ({r0['p95_ms']:.1f})")
        L.append(f"{LABELS[d]} & " + " & ".join(cells) + " \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "runtime.tex").write_text("\n".join(L) + "\n")
    for ref in ("exhaustive", "bdd", "smt"):
        sp = [r[f"ms_{ref}"] / r["ms_graph"] for r in M if r["size"] == "large"]
        m, lo, hi = stats.cluster_stat_ci(sp, [(r["seed"], r["size"]) for r in M if r["size"] == "large"],
                                          np.median, BOOT, 22)
        nm = MACRO[ref]
        setm(f"speedup{nm}Large", f"{m:.1f}"); setm(f"speedup{nm}LargeLo", f"{lo:.1f}")
        setm(f"speedup{nm}LargeHi", f"{hi:.1f}")
    setm("explainMs", f"{np.median([r['ms_explain'] for r in M]):.3f}")
    setm("graphMsMax", f"{max(r['ms_graph'] for r in M):.1f}")
    setm("cellsMedian", int(np.median([r["cells"] for r in M if r["cells"] > 0])))
    setm("cellsMax", int(max(r["cells"] for r in M)))

    # ---- scaling
    sc_rows, fits = [], {}
    sdets = ("graph", "bdd", "smt", "canonical", "sample_10k", "exhaustive")
    for d in sdets:
        for ng in sorted({r["n_grants"] for r in S}):
            for op in ("add_cross_pair", "split_rule"):
                sel = [r for r in S if r["detector"] == d and r["n_grants"] == ng and r["op"] == op]
                if sel:
                    xs = [r["ms_median"] for r in sel]
                    sc_rows.append({"detector": d, "op": op, "n_grants": int(ng),
                                    "mean_rules": float(np.mean([r["n_rules"] for r in sel])),
                                    "median_ms": float(np.median(xs)), "q1": float(np.percentile(xs, 25)),
                                    "q3": float(np.percentile(xs, 75)), "n": len(xs)})
        for op in ("add_cross_pair", "split_rule"):
            pts = [(r["n_rules"], r["ms_median"], r["seed"]) for r in S if r["detector"] == d and r["op"] == op]
            s_, lo, hi, r2 = stats.cluster_loglog_slope([p[0] for p in pts], [p[1] for p in pts],
                                                        [p[2] for p in pts], BOOT, 23)
            fits[(d, op)] = (s_, lo, hi, r2)
            k = "Cross" if op == "add_cross_pair" else "Split"
            setm(f"slope{MACRO[d]}{k}", f"{s_:.2f}")
            setm(f"slopeLo{MACRO[d]}{k}", f"{lo:.2f}")
            setm(f"slopeHi{MACRO[d]}{k}", f"{hi:.2f}")
    write_csv(RES / "scaling_summary.csv", sc_rows)
    write_csv(RES / "scaling_loglog_fits.csv", [{"detector": d, "op": o, "slope": v[0], "slope_lo": v[1],
                                                 "slope_hi": v[2], "r2": v[3]} for (d, o), v in fits.items()])
    big = max(r["n_grants"] for r in S)
    for d in sdets:
        xs = [r["ms_median"] for r in S if r["detector"] == d and r["n_grants"] == big and r["op"] == "add_cross_pair"]
        setm(f"scaleBig{MACRO[d]}", f"{np.median(xs):.1f}")
    setm("scaleBigRules", int(np.median([r["n_rules"] for r in S if r["n_grants"] == big])))

    opa = RES / "opa_validation.json"
    if opa.exists():
        o = json.loads(opa.read_text())
        for k, name in (("policies", "opaPolicies"), ("requests", "opaRequests"), ("allowed_requests", "opaAllowed"),
                        ("mismatches", "opaMismatch"), ("check_failures", "opaCheckFail"),
                        ("mutated_pairs", "opaPairs"), ("mutated_requests", "opaPairRequests"),
                        ("mutated_decision_mismatches", "opaPairMismatch"),
                        ("mutated_label_mismatches", "opaPairLabelMismatch"),
                        ("mutated_check_failures", "opaPairCheckFail"),
                        ("mutated_dangerous_confirmed", "opaDangerConfirmed"),
                        ("mutated_dangerous_pairs", "opaDangerPairs")):
            if k in o:
                setm(name, o[k])
        for k, name in (("mutated_nondangerous_pairs", "opaNonDangerPairs"),
                        ("mutated_nondangerous_opa_new_danger", "opaNonDangerNewDanger")):
            if k in o:
                setm(name, o[k])
        for sname, tag in (("evaluation", "Eval"), ("fresh", "Fresh")):
            v = o.get("mutated_sets", {}).get(sname)
            if v:
                for k, nm in (("pairs", "Pairs"), ("requests", "Requests"), ("decision_mismatches", "Mismatch"),
                              ("label_mismatches", "LabelMismatch"), ("dangerous_pairs", "DangerPairs"),
                              ("dangerous_confirmed", "DangerConfirmed")):
                    setm(f"opa{tag}{nm}", v[k])
                setm(f"opa{tag}Start", v["start"])
        setm("opaVersion", o["opa_version"].replace("Version: ", ""))
        if "opa_sha256" in o:
            setm("opaShaPrefix", o["opa_sha256"][:12])

    cen = RES / "real_policy_census.json"
    if cen.exists():
        c = json.loads(cen.read_text())["corpora"]
        tot = lambda k: sum(x[k] for x in c)  # noqa: E731
        setm("censusFiles", tot("files")); setm("censusFull", tot("files_fully_in_class"))
        setm("censusBodies", tot("rule_bodies")); setm("censusBodiesIn", tot("bodies_in_class"))
        setm("censusLines", tot("body_lines")); setm("censusLinesIn", tot("lines_in_class"))
        setm("censusBodiesPct", pct(tot("bodies_in_class") / tot("rule_bodies")))
        setm("censusLinesPct", pct(tot("lines_in_class") / tot("body_lines")))
        for k, nm in (("function_definition", "Func"), ("comprehension", "Comp"), ("builtin_call", "Builtin"),
                      ("iteration", "Iter"), ("data_reference", "Data")):
            setm(f"census{nm}", sum(x["feature_files"][k] for x in c))
        setm("censusGatekeeperCommit", c[0]["commit"][:10] if c else "")
    tables(sd, per, tests, strata)
    figures(sd, per, vol_rows, sc_rows)
    out = ["% generated by scripts/make_report.py; do not edit"]
    out += [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in sorted(macros.items())]
    (GEN / "numbers.tex").write_text("\n".join(out) + "\n")
    (RES / "numbers.json").write_text(json.dumps(macros, indent=1, sort_keys=True) + "\n")
    print(f"{len(macros)} macros; {len(M)} mutation rows; {len(pos)} dangerous, {len(lat)} latent, "
          f"{len(clean)} clean")


def _ci_cell(p, lo, hi):
    return f"{pct(p)} ({pct(lo, 0)}--{pct(hi, 0)})"


def tables(sd, per, tests, strata):
    L = ["\\begin{tabular}{@{}lrrrrr@{}}\n\\toprule",
         "Gate & Macro recall & Pooled recall & Missed (leak / priv.) & Macro false alert & Pooled false alert \\\\",
         "\\midrule"]
    for d in PLOT_DETS:
        s = sd[d]
        name = LABELS[d] + ("$^\\dagger$" if d in EXACT else "")
        L.append(f"{name} & {_ci_cell(s['recall_macro'], s['recall_macro_lo'], s['recall_macro_hi'])} & "
                 f"{pct(s['recall_micro'])} & {s['missed_leaks']} / {s['missed_priv_only']} & "
                 f"{_ci_cell(s['fa_clean_macro'], s['fa_clean_macro_lo'], s['fa_clean_macro_hi'])} & "
                 f"{pct(s['fa_clean_micro'])} \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "main.tex").write_text("\n".join(L) + "\n")

    L = ["\\begin{tabular}{@{}lrrrr@{}}\n\\toprule",
         "Gate & Rewrites & Other equiv. & Benign & Latent \\\\",
         "\\midrule"]
    for d in PLOT_DETS:
        s = sd[d]
        L.append(f"{LABELS[d]} & " + " & ".join(pct(s[f"alert_{k}"]) for k in ("rw", "oeq", "ben", "lat")) + " \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "alerts.tex").write_text("\n".join(L) + "\n")

    L = ["\\begin{tabular}{@{}llrrrrrrrr@{}}\n\\toprule",
         "Operator & Class & $n$ & Equiv. & Benign & Latent & Dang. & Lint & Target & Rand-10k \\\\", "\\midrule"]
    for r in per:
        def f(d):
            v = r[f"recall_{d}"]
            return "--" if v == "" else f"{100 * v:.0f}\\%"
        L.append(f"\\texttt{{{r['op'].replace('_', chr(92) + '_')}}} & {r['intended']} & {r['n']} & "
                 f"{r['n_equivalent']} & {r['n_benign']} & {r['n_latent']} & {r['n_dangerous']} & "
                 f"{f('lint')} & {f('boundary_1k')} & {f('sample_10k')} \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "operators.tex").write_text("\n".join(L) + "\n")

    L = ["\\begin{tabular}{@{}lrrrrr@{}}\n\\toprule",
         "Baseline & Dang.: graph only & Dang.: baseline only & Clean: graph only & Clean: baseline only "
         "& Recall difference, macro \\\\", "\\midrule"]
    for t in tests:
        L.append(f"{LABELS[t['baseline']]} & {t['pos_graph_only']} & {t['pos_baseline_only']} & "
                 f"{t['clean_graph_only']} & {t['clean_baseline_only']} & "
                 f"{_ci_cell(t['recall_diff_macro'], t['recall_diff_macro_lo'], t['recall_diff_macro_hi'])} \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "paired.tex").write_text("\n".join(L) + "\n")

    gates = ("canonical", "lint", "sample_1k", "sample_10k", "boundary_1k", "graph")
    L = ["\\begin{tabular}{@{}l" + "r" * 8 + "@{}}\n\\toprule",
         " & \\multicolumn{4}{c}{Recall (pooled)} & \\multicolumn{4}{c}{False alert, clean (pooled)} \\\\",
         "\\cmidrule(lr){2-5}\\cmidrule(lr){6-9}",
         "Gate & \\multicolumn{2}{c}{Backstop} & \\multicolumn{2}{c}{Priv.\\ deny} & \\multicolumn{2}{c}{Backstop} "
         "& \\multicolumn{2}{c}{Priv.\\ deny} \\\\",
         " & no & yes & no & yes & no & yes & no & yes \\\\", "\\midrule"]
    for d in gates:
        n = MACRO[d]
        vals = [macros[f"{k}Str{s}{b}{n}"] for k in ("rec", "fa") for s in ("Backstop", "Privdeny") for b in ("No", "Yes")]
        L.append(f"{LABELS[d]}{'$^\\dagger$' if d in EXACT else ''} & " + " & ".join(f"{v}" for v in vals) + " \\\\")
    L.append("\\bottomrule\n\\end{tabular}")
    (GEN / "tables" / "strata.tex").write_text("\n".join(L) + "\n")


def figures(sd, per, vol_rows, sc_rows):
    plt.rcParams.update({"font.size": 8, "axes.spines.top": False, "axes.spines.right": False,
                         "pdf.fonttype": 42, "figure.dpi": 150})
    meta = {"CreationDate": None, "Creator": None, "Producer": None}
    names = [SHORT[d].replace("$^\\dagger$", "*") for d in PLOT_DETS]
    fig, ax = plt.subplots(1, 2, figsize=(7.0, 2.7), sharey=False)
    x = np.arange(len(PLOT_DETS))
    r = [sd[d]["recall_macro"] for d in PLOT_DETS]
    err = np.clip([[sd[d]["recall_macro"] - sd[d]["recall_macro_lo"] for d in PLOT_DETS],
                   [sd[d]["recall_macro_hi"] - sd[d]["recall_macro"] for d in PLOT_DETS]], 0, None)
    ax[0].bar(x, r, color=[COLORS[d] for d in PLOT_DETS], yerr=err, capsize=2)
    ax[0].set_xticks(x, names, rotation=40, ha="right")
    ax[0].set_ylabel("Macro recall, dangerous edits"); ax[0].set_ylim(0, 1.05)
    w = 0.27
    for off, key, lab, hatch in ((-w, "rw", "Rewrites", ""), (0, "ben", "Benign", "//"), (w, "lat", "Latent", "xx")):
        v = [sd[d][f"alert_{key}"] for d in PLOT_DETS]
        e = np.clip([[sd[d][f"alert_{key}"] - sd[d][f"alert_{key}_lo"] for d in PLOT_DETS],
                     [sd[d][f"alert_{key}_hi"] - sd[d][f"alert_{key}"] for d in PLOT_DETS]], 0, None)
        ax[1].bar(x + off, v, w, yerr=e, capsize=1.5, color=[COLORS[d] for d in PLOT_DETS], hatch=hatch,
                  edgecolor="white", label=lab)
    ax[1].set_xticks(x, names, rotation=40, ha="right")
    ax[1].set_ylabel("Alert rate"); ax[1].set_ylim(0, 1.05)
    ax[1].legend(frameon=False, fontsize=6.5, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3, handlelength=1.2)
    fig.tight_layout(); fig.savefig(FIG / "detection_false_alerts.pdf", metadata=meta); plt.close(fig)

    ops = [p for p in per if p["n_dangerous"] >= 3]
    dets = ["canonical", "lint", "sample_1k", "sample_10k", "boundary_1k", "graph"]
    fig, ax = plt.subplots(figsize=(7.0, 2.8))
    w = 0.13
    for i, d in enumerate(dets):
        v = [p[f"recall_{d}"] for p in ops]
        ax.bar(np.arange(len(ops)) + (i - 2.5) * w, v, w, color=COLORS[d], label=SHORT[d].replace("$^\\dagger$", "*"))
    ax.set_xticks(np.arange(len(ops)), [f"{p['op']}\n(n={p['n_dangerous']})" for p in ops], rotation=30, ha="right",
                  fontsize=6.5)
    ax.set_ylabel("Recall"); ax.set_ylim(0, 1.18); ax.legend(frameon=False, ncol=6, fontsize=7, loc="upper center")
    fig.tight_layout(); fig.savefig(FIG / "recall_by_operator.pdf", metadata=meta); plt.close(fig)

    fig, ax = plt.subplots(figsize=(3.4, 2.6))
    xs = [r["geo_mean_volume"] for r in vol_rows]
    for d, st in (("sample_1k", "o-"), ("sample_10k", "s-"), ("boundary_1k", "d-"), ("graph", "^-")):
        ax.plot(xs, [r[f"detect_{d}"] for r in vol_rows], st, color=COLORS[d],
                label=SHORT[d].replace("$^\\dagger$", "*"), ms=4)
    ax.plot(xs, [r["theory_1000"] for r in vol_rows], ":", color=COLORS["sample_1k"], label="Rand-1k, expected")
    ax.plot(xs, [r["theory_10000"] for r in vol_rows], ":", color=COLORS["sample_10k"], label="Rand-10k, expected")
    ax.set_xscale("log"); ax.set_xlabel("Newly allowed dangerous requests (of 138,240)")
    ax.set_ylabel("Detection rate"); ax.set_ylim(0, 1.05); ax.legend(frameon=False, fontsize=6.0, loc="lower right")
    fig.tight_layout(); fig.savefig(FIG / "detection_vs_volume.pdf", metadata=meta); plt.close(fig)

    fig, ax = plt.subplots(figsize=(3.4, 2.5))
    for d, st in (("exhaustive", "o-"), ("sample_10k", "s-"), ("canonical", "d-"), ("bdd", "v-"), ("smt", "x-"), ("graph", "^-")):
        pts = [r for r in sc_rows if r["detector"] == d and r["op"] == "add_cross_pair"]
        ax.errorbar([p["mean_rules"] for p in pts], [p["median_ms"] for p in pts], fmt=st, color=COLORS[d], ms=4,
                    label=SHORT[d].replace("$^\\dagger$", "*"),
                    yerr=[[p["median_ms"] - p["q1"] for p in pts], [p["q3"] - p["median_ms"] for p in pts]],
                    capsize=1.5, lw=1)
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("Rules in policy"); ax.set_ylabel("Time per comparison (ms)")
    ax.legend(frameon=False, fontsize=6.5)
    fig.tight_layout(); fig.savefig(FIG / "runtime_scaling.pdf", metadata=meta); plt.close(fig)


if __name__ == "__main__":
    main()

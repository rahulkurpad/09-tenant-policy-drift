#!/usr/bin/env python3
"""Numbers and tables for the tenant corpus and the scaling benchmark, and gate time/memory on the real pairs.

Reads results/tenant_corpus.json, results/tenant_scaling.json and results/real_pairs.json; writes
paper/generated/numbers_tenant.tex and the tables tenant.tex, scaling_tenant.tex and gates_real.tex.
Times are CPU seconds in the gate's own child process; memory is the child's peak resident-set growth.
"""
from __future__ import annotations

import json
import statistics as st
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
GEN = ROOT / "paper" / "generated"
LABELS = ("equivalent", "restrictive", "benign_permissive", "latent", "dangerous")
GATES = ("graph", "graph_tree", "bdd", "smt", "dense")
GNAME = {"graph": "graph (memoised)", "graph_tree": "graph (plain tree)", "bdd": "BDD", "smt": "Z3", "dense": "dense"}


def tex(s):
    return str(s).replace("_", r"\_")


def secs(x):
    if x is None:
        return "--"
    if x < 0.01:
        return f"{x * 1000:.1f}\\,ms"
    if x < 1:
        return f"{x * 1000:.0f}\\,ms"
    return f"{x:.1f}\\,s"


def gate_stats(rows, budget):
    """Per gate: finished, median and 90th percentile CPU s on finished runs, PAR-2 mean (a timeout or a refusal
    counts as twice the budget), median and max peak-RSS growth over runs that reported it."""
    out = {}
    for g in GATES:
        runs = [r["gates"].get(g) for r in rows]
        done = [x["seconds"] for x in runs if x and "seconds" in x]
        par2 = [x["seconds"] if x and "seconds" in x else 2 * budget for x in runs if not (x and "skipped" in x)]
        mem = [x["rss_growth_mb"] for x in runs if x and x.get("rss_growth_mb") is not None]
        done.sort()
        out[g] = {"n": len(runs), "finished": len(done),
                  "median": st.median(done) if done else None,
                  "p90": done[min(len(done) - 1, int(0.9 * len(done)))] if done else None,
                  "par2": st.mean(par2) if par2 else None,
                  "mem_median": st.median(mem) if mem else None, "mem_max": max(mem) if mem else None}
    return out


def main():
    m = {}
    tc = json.loads((RES / "tenant_corpus.json").read_text())
    s = tc["summary"]
    m["tenScenarios"] = s["scenarios"]
    m["tenVariants"] = s["variants"]
    m["tenBaseClean"] = s["base_exposure_zero"]
    for k in LABELS:
        m["tenLab" + k.replace("_", "").capitalize()] = s["labels"][k]
        m["tenInt" + k.replace("_", "").capitalize()] = s["intended"][k]
    m["tenMatch"] = s["matches_intent"]
    m["tenMiss"] = s["variants"] - s["matches_intent"]
    m["tenAgree"] = s["gate_labels_agree"]
    for k, v in s["completed_by_gate"].items():
        m["tenDone" + k.replace("_", "").capitalize()] = v
    m["tenRequests"] = f"{s['opa_requests']:,}"
    m["tenDecisions"] = f"{s['opa_decisions']:,}"
    m["tenMismatch"] = s["opa_mismatches"]
    rows = tc["variants"]
    m["tenMaxPoints"] = f"{max(r['domain_points'] for r in rows):,}"
    m["tenMaxAttrs"] = max(r["attributes"] for r in rows)
    m["tenAllPoints"] = sum(r["opa"]["points"] == "all" for r in rows)
    m["tenDangerWitnessed"] = s["dangerous_witnessed_by_opa"]
    m["tenNonDangerSeen"] = s["nondangerous_with_opa_danger"]
    miss_dangerous = [r for r in rows if not r["matches_intent"] and r["label"] == "dangerous"]
    m["tenMissDangerSeen"] = sum(r["opa"]["dangerous_seen"] > 0 for r in miss_dangerous)
    m["tenMissDanger"] = len(miss_dangerous)

    tab = [r"\begin{tabular}{lrrrrrrr}", r"\toprule",
           r"Scenario & Var. & Equiv. & Restr. & Benign & Latent & Dang. & As intended \\", r"\midrule"]
    for sc in sorted({r["scenario"] for r in rows}):
        rs = [r for r in rows if r["scenario"] == sc]
        tab.append(f"{tex(sc)} & {len(rs)} & " + " & ".join(str(sum(r['label'] == k for r in rs)) for k in LABELS)
                   + f" & {sum(r['matches_intent'] for r in rs)} \\\\")
    tab += [r"\midrule", f"all & {len(rows)} & " + " & ".join(str(s['labels'][k]) for k in LABELS)
            + f" & {s['matches_intent']} \\\\", r"\bottomrule", r"\end{tabular}"]
    (GEN / "tables" / "tenant.tex").write_text("\n".join(tab) + "\n")

    miss = [r for r in rows if not r["matches_intent"]]
    m["tenMissList"] = "; ".join(f"\\texttt{{{tex(r['scenario'])}/{tex(r['variant'])}}} (intended "
                                 f"{tex(r['intended_label'])}, computed {tex(r['label'])})" for r in miss)

    ts = json.loads((RES / "tenant_scaling.json").read_text())
    budget = ts["budget_seconds"]
    srows = ts["rows"]
    m["scaleBudget"] = budget
    m["scaleInstances"] = len(srows)
    m["scaleRequests"] = f"{ts['opa_requests']:,}"
    m["scaleMismatch"] = ts["opa_mismatches"]
    ks = sorted({r["tenants"] for r in srows})
    m["scaleMinK"], m["scaleMaxK"] = ks[0], ks[-1]
    m["scaleMaxRules"] = max(r["rules"] for r in srows)
    lab_ok = 0
    for r in srows:
        labs = {v["label"] for v in r["gates"].values() if v and "label" in v}
        lab_ok += len(labs) <= 1
    m["scaleLabelsAgree"] = lab_ok
    tab = [r"\begin{tabular}{rrr" + "r" * len(GATES) + "}", r"\toprule",
           r"Tenants & Rules & Attr. & " + " & ".join(GNAME[g] for g in GATES) + r" \\", r"\midrule"]
    for k in ks:
        rs = [r for r in srows if r["tenants"] == k]
        cells = []
        for g in GATES:
            runs = [r["gates"][g] for r in rs]
            if all(x and "skipped" in x for x in runs):
                cells.append("not run")
                continue
            done = sorted(x["seconds"] for x in runs if x and "seconds" in x)
            cells.append(f"{secs(st.median(done))} ({len(done)}/{len(runs)})" if done else f"-- (0/{len(runs)})")
        tab.append(f"{k} & {max(r['rules'] for r in rs)} & {max(r['attributes'] for r in rs)} & "
                   + " & ".join(cells) + r" \\")
    tab += [r"\bottomrule", r"\end{tabular}"]
    (GEN / "tables" / "scaling_tenant.tex").write_text("\n".join(tab) + "\n")
    big = [r for r in srows if r["tenants"] == ks[-1]]
    for g in ("bdd", "smt"):
        mem = [r["gates"][g]["rss_growth_mb"] for r in big if r["gates"][g] and r["gates"][g].get("rss_growth_mb")
               is not None]
        m["scaleMem" + g.capitalize()] = f"{max(mem):.0f}" if mem else "--"
        done = [r["gates"][g]["seconds"] for r in big if r["gates"][g] and "seconds" in r["gates"][g]]
        m["scaleTime" + g.capitalize()] = secs(st.median(done)) if done else "--"
    for g in ("graph", "graph_tree"):
        last = [k for k in ks if any(r["gates"][g] and "seconds" in r["gates"][g] for r in srows if r["tenants"] == k)]
        m["scaleLast" + g.replace("_", "").capitalize()] = last[-1] if last else 0

    rp = json.loads((RES / "real_pairs.json").read_text())
    prows = [r for r in rp["pairs"] if r["usable"]]
    gs = gate_stats(prows, 120)
    tab = [r"\begin{tabular}{lrrrrrr}", r"\toprule",
           r"Gate & Finished & Median & 90th pct. & PAR-2 mean & Median RSS & Max RSS \\", r"\midrule"]
    for g in GATES:
        x = gs[g]
        mem = (f"{x['mem_median']:.1f}" if x["mem_median"] is not None else "--",
               f"{x['mem_max']:.0f}" if x["mem_max"] is not None else "--")
        tab.append(f"{GNAME[g]} & {x['finished']}/{x['n']} & {secs(x['median'])} & {secs(x['p90'])} & "
                   f"{secs(x['par2'])} & {mem[0]} & {mem[1]} \\\\")
    tab += [r"\bottomrule", r"\end{tabular}"]
    (GEN / "tables" / "gates_real.tex").write_text("\n".join(tab) + "\n")
    for g in GATES:
        key = g.replace("_", "").capitalize()
        m["realMedian" + key] = secs(gs[g]["median"])
        m["realParTwo" + key] = secs(gs[g]["par2"])
        m["realMemMax" + key] = f"{gs[g]['mem_max']:.0f}" if gs[g]["mem_max"] is not None else "--"
    tgs = gate_stats(rows, 120)
    m["tenMedianGraph"] = secs(tgs["graph"]["median"])
    m["tenMedianBdd"] = secs(tgs["bdd"]["median"])
    m["tenMedianSmt"] = secs(tgs["smt"]["median"])
    lines = ["% generated by scripts/tenant_report.py"] + [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in m.items()]
    (GEN / "numbers_tenant.tex").write_text("\n".join(lines) + "\n")
    print(json.dumps(m, indent=1))


if __name__ == "__main__":
    main()

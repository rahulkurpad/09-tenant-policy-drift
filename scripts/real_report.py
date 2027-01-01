#!/usr/bin/env python3
"""Numbers and a table for the real-policy section, from results/real_coverage.json and results/real_pairs.json.

Writes paper/generated/numbers_real.tex and paper/generated/tables/real.tex.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
GEN = ROOT / "paper" / "generated"


def tex_escape(s: str) -> str:
    return s.replace("_", r"\_").replace("&", r"\&").replace("%", r"\%")


def main():
    cov = json.loads((RES / "real_coverage.json").read_text())
    pairs = json.loads((RES / "real_pairs.json").read_text())
    old = json.loads((RES / "real_policy_census.json").read_text())
    s, p = cov["summary"], pairs["summary"]
    t = s["tiers"]
    m = {}
    m["realFiles"] = s["files"]
    m["realDistinct"] = s["distinct_files"]
    m["realBundles"] = s["bundles"]
    m["realExact"] = t.get("exact", 0)
    m["realBounded"] = t.get("bounded", 0)
    m["realFixed"] = t.get("fixed_parameters", 0)
    m["realSupported"] = m["realExact"] + m["realBounded"] + m["realFixed"]
    m["realUnsupported"] = t.get("unsupported", 0)
    td = s["tiers_distinct"]
    m["realDistinctSupported"] = sum(v for k, v in td.items() if k != "unsupported")
    m["realBundlesSym"] = s["bundles_supported_symbolic"]
    m["realBundlesAny"] = s["bundles_supported_any"]
    m["realCovRequests"] = f"{s['opa_requests']:,}"
    m["realCovMismatch"] = s["opa_mismatch_model"]
    m["realBound"] = cov["bound"]
    m["realOldFull"] = sum(c["files_fully_in_class"] for c in old["corpora"])
    blk = sorted(s["remaining_blockers_by_file"].items(), key=lambda kv: (-kv[1], kv[0]))
    m["realTopBlockers"] = ", ".join(f"{tex_escape(k)} ({v})" for k, v in blk[:6])
    m["pairsAll"] = p["pairs"]
    m["pairsUsable"] = p["usable"]
    m["pairsHist"] = p["history_usable"]
    m["pairsHistCand"] = p["history_candidates"]
    m["pairsHistBundles"] = p["bundles_with_history_pairs"]
    m["pairsCtrl"] = p["controlled_usable"]
    m["pairsEquiv"] = p["equivalent"]
    m["pairsPerm"] = p["permissive"]
    m["pairsRestr"] = p["restrictive"]
    m["pairsAgree"] = p["gates_agree"]
    m["pairsDecided"] = p["decided"]
    for k, v in p["completed_by_gate"].items():
        m["pairsDone" + k.replace("_", "").capitalize()] = v
    m["pairsRequests"] = f"{p['opa_requests']:,}"
    m["pairsDecisions"] = f"{p['opa_decisions']:,}"
    m["pairsMismatch"] = p["opa_mismatches"]
    rows = [r for r in pairs["pairs"] if r["usable"]]
    hist = [r for r in rows if r["source"] == "history"]
    m["pairsHistEquiv"] = sum(r["equivalent"] for r in hist)
    m["pairsHistPerm"] = sum(r["permissive"] for r in hist)
    m["pairsHistRestr"] = sum(r["restrictive"] for r in hist)
    m["pairsPermWitnessed"] = sum(r["opa"]["permissive_points_seen"] > 0 for r in rows if r["permissive"])
    m["pairsDriftWitnessed"] = sum(r["opa"]["drift_points_seen"] > 0 for r in rows if not r["equivalent"])
    m["pairsNonEquiv"] = sum(not r["equivalent"] for r in rows)
    m["pairsEquivSeen"] = sum(r["opa"]["drift_points_seen"] > 0 for r in rows if r["equivalent"])
    m["pairsAllPoints"] = sum(r["opa"]["points"] == "all" for r in rows)
    m["pairsGraphTimeout"] = sum("timeout" in r["gates"]["graph"] for r in rows)
    m["pairsGraphTooLarge"] = sum("too_large" in r["gates"]["graph"] for r in rows)
    m["pairsFixed"] = sum(r["mode"] == "fixed_parameters" for r in rows)
    m["pairsBoundedN"] = sum(r["bounded"] for r in rows)
    unus = Counter(r["reason"] for r in pairs["pairs"] if not r["usable"])
    m["pairsUnusable"] = sum(unus.values())
    m["pairsHistParse"] = sum(v for (k, v) in unus.items() if k.startswith("parse:"))
    m["pairsHistSplit"] = unus.get("builtin split", 0)
    secs = sorted(r["gates"]["graph"]["seconds"] for r in rows if "seconds" in (r["gates"]["graph"] or {}))
    m["pairsGraphMedianMs"] = f"{1000 * secs[len(secs) // 2]:.0f}" if secs else "--"
    pts = sorted(r["domain_points"] for r in rows)
    m["pairsMaxPoints"] = f"{pts[-1]:.1e}".replace("e+", r"\times10^{") + "}" if pts else "--"
    m["realGatekeeperCommit"] = cov["corpora"][0]["commit"][:10]
    prev = json.loads((RES / "real_coverage_previous.json").read_text())
    pt = prev["summary"]["tiers"]
    m["realPrevSupported"] = sum(v for k, v in pt.items() if k != "unsupported")
    m["realPrevDistinctSupported"] = sum(v for k, v in prev["summary"]["tiers_distinct"].items() if k != "unsupported")
    m["realGainFiles"] = m["realSupported"] - m["realPrevSupported"]
    m["realGainDistinct"] = m["realDistinctSupported"] - m["realPrevDistinctSupported"]
    m["realPrevBundlesAny"] = prev["summary"]["bundles_supported_any"]
    before = {f["file"]: f["tier"] for f in prev["files"]}
    m["realNewlySupported"] = sum(before[f["file"]] == "unsupported" and f["tier"] != "unsupported"
                                  for f in cov["files"])
    m["realPrevUnsupported"] = pt.get("unsupported", 0)
    new_names = {"numeric comparison": "numeric comparisons", "regular expression": "regular expressions",
                 "contains with a literal": "substring tests", "any prefix or suffix match": "any-prefix tests",
                 "function value": "several-valued functions", "rule value": "rule values", "array length": "counts",
                 "type test": "type tests", "else": "else chains", "every": "every",
                 "membership in an input array": "membership in input arrays", "some ... in": "some-in"}
    bundles = {(b["corpus"], b["bundle"]): b for b in cov["bundles"]}
    by = Counter()
    for f in cov["files"]:
        if before[f["file"]] == "unsupported" and f["tier"] != "unsupported":
            b = bundles[(f["corpus"], str(Path(f["file"]).parent))]
            used = set().union(*[set(e["constructs"]) for e in b["entries"] if e["supported"]])
            by.update(new_names[c] for c in used if c in new_names)
    m["realNewByConstruct"] = ", ".join(f"{k} ({v})" for k, v in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])))
    m["realLost"] = sum(before[f["file"]] != "unsupported" and f["tier"] == "unsupported" for f in cov["files"])
    pp = json.loads((RES / "real_pairs_previous.json").read_text())
    key = lambda r: (r["source"], r["bundle"], r.get("operator") or r.get("new_commit") or r.get("key"))  # noqa: E731
    prev_use = {(r["source"], r["bundle"], r["key"]): r for r in pp["pairs"] if r["usable"]}
    same = [r for r in rows if key(r) in prev_use]
    m["pairsPrevUsable"] = len(prev_use)
    m["pairsSame"] = len(same)
    m["pairsPrevDoneGraph"] = sum("seconds" in prev_use[key(r)]["graph"] for r in same)
    m["pairsSameDoneGraph"] = sum("graph" in r["gates_completed"] for r in same)
    m["pairsSameDoneGraphTree"] = sum("graph_tree" in r["gates_completed"] for r in same)
    m["pairsNew"] = len(rows) - len(same)
    m["pairsGraphTreeTimeout"] = sum("timeout" in (r["gates"]["graph_tree"] or {}) for r in rows)
    m["pairsGraphTreeTooLarge"] = sum("too_large" in (r["gates"]["graph_tree"] or {}) for r in rows)
    speed = sorted(r["gates"]["graph_tree"]["seconds"] / max(r["gates"]["graph"]["seconds"], 1e-4) for r in rows
                   if "graph" in r["gates_completed"] and "graph_tree" in r["gates_completed"])
    m["pairsTreeOverMemoMedian"] = f"{speed[len(speed) // 2]:.1f}" if speed else "--"
    lines = ["% generated by scripts/real_report.py"]
    for k, v in m.items():
        lines.append(f"\\newcommand{{\\{k}}}{{{v}}}")
    (GEN / "numbers_real.tex").write_text("\n".join(lines) + "\n")

    tab = [r"\begin{tabular}{lrrrr}", r"\toprule",
           r"Operator or source & Pairs & Equiv. & Perm. & Restr. \\", r"\midrule"]
    groups = [("history (public commits)", hist)]
    for op in ("drop_condition", "negate_condition", "drop_definition", "swap_conditions", "change_literal"):
        groups.append((op.replace("_", " "), [r for r in rows if r.get("operator") == op]))
    for name, rs in groups:
        tab.append(f"{name} & {len(rs)} & {sum(r['equivalent'] for r in rs)} & {sum(r['permissive'] for r in rs)}"
                   f" & {sum(r['restrictive'] for r in rs)} \\\\")
    tab += [r"\midrule", f"all & {len(rows)} & {m['pairsEquiv']} & {m['pairsPerm']} & {m['pairsRestr']} \\\\",
            r"\bottomrule", r"\end{tabular}"]
    (GEN / "tables" / "real.tex").write_text("\n".join(tab) + "\n")
    print(json.dumps(m, indent=1))


if __name__ == "__main__":
    main()

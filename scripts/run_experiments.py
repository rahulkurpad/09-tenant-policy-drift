#!/usr/bin/env python3
"""Run the mutation experiment and the scaling experiment; write raw CSVs to results/.

Usage: run_experiments.py [--dev] [--out DIR] [--start N] [--counts S,M,L] [--no-scaling]
Evaluation run: seeds 1000.. (the default; these seeds were used by every full run of this study, see docs/DEVLOG.md). Development run (--dev): seeds 0..9, written to results/dev/.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tpdrift import detectors, mutate, oracle  # noqa: E402
from tpdrift.drift import analyze, explain  # noqa: E402
from tpdrift.generate import generate  # noqa: E402
from tpdrift.ir import parse, parse_atom, render, rule_text  # noqa: E402


def rule_key(text):
    return frozenset((a.fld, a.op, frozenset(a.vals)) for a in map(parse_atom, text.split("; ")))

HELDOUT_START = 1000
FRESH_START = 100000   # seeds never used during development or by the evaluation runs
COUNTS = {"small": ("small", 12, 80), "medium": ("medium", 40, 80), "large": ("large", 120, 40)}
SCALE_GRANTS = (10, 25, 50, 100, 200, 400)
SCALE_SEEDS = 20
SCALE_REPS = 3


def diff_lines(a: str, b: str) -> int:
    import difflib
    return sum(1 for ln in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0)
               if ln[:1] in "+-" and ln[:3] not in ("+++", "---"))


def op_seed(seed: int, op: str) -> int:
    return int(hashlib.sha256(f"{seed}:{op}".encode()).hexdigest()[:8], 16)


def one_pair(seed, size, p, spec, meta, op):
    rng = np.random.default_rng(op_seed(seed, op))
    res = mutate.apply(op, p, spec, meta, rng)
    if res is None:
        return None
    p2, t_old, t_new, detail = res
    old_t, new_t = render(p), render(p2)
    if old_t == new_t:
        return {"skipped": "no_text_change"}
    ref = oracle.compare(parse(old_t), parse(new_t), spec)
    if ref["dangerous"]:
        label = "dangerous"
    elif ref["latent"]:
        label = "latent"
    else:
        label = "equivalent" if ref["equivalent"] else "benign"
    flags = detectors.run_all(old_t, new_t, spec, op_seed(seed, op + "/det"))
    t0 = time.perf_counter_ns()
    rep = analyze(parse(old_t), parse(new_t), spec, with_latent=True)
    t1 = time.perf_counter_ns()
    text = explain(rep)
    ms_explain = (time.perf_counter_ns() - t1) / 1e6
    got = {"equivalent": rep.equivalent, "permissive_volume": rep.permissive_volume,
           "restrictive_volume": rep.restrictive_volume, "iso_volume": rep.iso_volume,
           "priv_volume": rep.priv_volume, "dangerous": rep.dangerous, "isolation_leak": rep.isolation_leak,
           "exposure_volume": rep.exposure_volume, "latent": rep.latent}
    row = {
        "seed": seed, "size": size, "n_rules": len(p.rules), "backstop": int(meta["backstop"]),
        "priv_deny": int(meta["priv_deny"]), "n_shares": meta["n_shares"], "op": op, "op_detail": detail,
        "intended": mutate.intended(op), "label": label, "equivalent": int(ref["equivalent"]),
        "permissive": ref["permissive_volume"], "restrictive": ref["restrictive_volume"],
        "iso_volume": ref["iso_volume"], "priv_volume": ref["priv_volume"],
        "isolation_leak": int(ref["isolation_leak"]), "exposure_volume": ref["exposure_volume"],
        "latent": int(ref["latent"]), "engine_matches_reference": int(got == ref),
        "roundtrip_ok": int(oracle.compare(p2, parse(new_t), spec)["equivalent"]),
        "diff_lines": diff_lines(old_t, new_t), "cells": rep.cells, "ms_explain": round(ms_explain, 4),
    }
    for name in detectors.DETECTORS:
        row[f"flag_{name}"] = int(flags[name][0])
        row[f"ms_{name}"] = round(flags[name][1], 4)
    hit_top = hit_any = ""
    n_culprits = prec = ""
    targets = set()
    if label == "dangerous" and rep.dangerous:
        if t_old is not None:
            targets.add(("removed", rule_key(rule_text(t_old))))
        if t_new is not None:
            targets.add(("new", rule_key(rule_text(t_new))))
        allc = {(tag, rule_key(txt)) for g in rep.groups for tag, txt in g.culprits}
        hit_top = int(bool(targets & {(tag, rule_key(txt)) for tag, txt in rep.groups[0].culprits}))
        hit_any = int(bool(targets & allc))
        n_culprits = len(allc)
        prec = round(len(targets & allc) / len(allc), 4) if allc else 0.0
    base_hit = base_n = base_prec = ""
    if label == "dangerous" and rep.dangerous:
        co = {r.sig() for r in parse(old_t).rules}
        cn = {r.sig() for r in parse(new_t).rules}
        diff_c = ({("new", rule_key(rule_text(r))) for r in parse(new_t).rules if r.effect == "allow" and r.sig() not in co}
                  | {("removed", rule_key(rule_text(r))) for r in parse(old_t).rules
                     if r.effect == "deny" and r.sig() not in cn})
        base_hit = int(bool(targets & diff_c))
        base_n = len(diff_c)
        base_prec = round(len(targets & diff_c) / len(diff_c), 4) if diff_c else 0.0
    row.update({"expl_hit_top": hit_top, "expl_hit_any": hit_any, "expl_n_culprits": n_culprits,
                "expl_precision": prec, "expl_base_hit": base_hit, "expl_base_n": base_n,
                "expl_base_precision": base_prec})
    return row


def run_mutations(seeds_by_size, out: Path):
    rows, skipped, bases = [], {}, []
    for size, (name, ng, n) in ((k, v) for k, v in seeds_by_size.items() if k != "_start"):
        for k in range(n):
            seed = seeds_by_size["_start"] + k + {"small": 0, "medium": 10000, "large": 20000}[size]
            p, spec, meta = generate(seed, ng)
            absolute = oracle.absolute(p, spec)
            bases.append({"seed": seed, "size": size, "n_rules": len(p.rules), "backstop": int(meta["backstop"]),
                          "priv_deny": int(meta["priv_deny"]), "n_shares": meta["n_shares"],
                          "iso_volume": absolute["iso_volume"], "priv_volume": absolute["priv_volume"],
                          "allowed": absolute["allowed"]})
            for op in mutate.ALL_OPS:
                r = one_pair(seed, size, p, spec, meta, op)
                if r is None or "skipped" in r:
                    key = (size, op, "n/a" if r is None else r["skipped"])
                    skipped[key] = skipped.get(key, 0) + 1
                    continue
                rows.append(r)
            if (k + 1) % 10 == 0:
                print(f"{size}: {k + 1}/{n} policies, {len(rows)} rows", flush=True)
        print(f"{size}: {len(rows)} rows", flush=True)
    return rows, skipped, bases


def run_scaling(start: int):
    rows = []
    for ng in SCALE_GRANTS:
        for k in range(SCALE_SEEDS):
            seed = start + 50000 + k
            p, spec, meta = generate(seed, ng)
            for op in ("add_cross_pair", "split_rule"):
                res = mutate.apply(op, p, spec, meta, np.random.default_rng(op_seed(seed, op)))
                if res is None:
                    continue
                old_t, new_t = render(p), render(res[0])
                for di, name in enumerate(("graph", "bdd", "smt", "canonical", "sample_10k", "exhaustive")):
                    f = detectors.FUNCS[name]
                    ts = []
                    for rep in range(SCALE_REPS):
                        rng = np.random.default_rng([seed, di, rep])
                        t0 = time.perf_counter_ns()
                        f(old_t, new_t, spec, rng)
                        ts.append((time.perf_counter_ns() - t0) / 1e6)
                    rows.append({"n_grants": ng, "n_rules": len(p.rules), "seed": seed, "op": op,
                                 "detector": name, "ms_median": round(float(np.median(ts)), 4)})
        print(f"scaling {ng}: {len(rows)} rows", flush=True)
    return rows


def write_csv(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def src_hash() -> str:
    h = hashlib.sha256()
    for f in sorted((ROOT / "src" / "tpdrift").glob("*.py")):
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--out", default=None)
    ap.add_argument("--start", type=int, default=None, help="first seed (default 1000; results/heldout uses %d)" % FRESH_START)
    ap.add_argument("--counts", default=None, help="policies per size, e.g. 80,80,40")
    ap.add_argument("--no-scaling", action="store_true")
    a = ap.parse_args()
    start = a.start if a.start is not None else (0 if a.dev else HELDOUT_START)
    out = Path(a.out) if a.out else ROOT / "results" / ("dev" if a.dev else "")
    cfg = {k: v for k, v in COUNTS.items()}
    if a.dev:
        cfg = {k: (v[0], v[1], 4) for k, v in COUNTS.items()}
    if a.counts:
        cfg = {k: (v[0], v[1], int(c)) for (k, v), c in zip(COUNTS.items(), a.counts.split(","))}
    cfg["_start"] = start
    t0 = time.time()
    rows, skipped, bases = run_mutations(cfg, out)
    write_csv(out / "mutations.csv", rows)
    write_csv(out / "base_policies.csv", bases)
    srows = run_scaling(start) if not (a.dev or a.no_scaling) else []
    if srows:
        write_csv(out / "scaling.csv", srows)
    import numpy, scipy, matplotlib
    info = {
        "src_sha256": src_hash(), "seed_start": start, "counts": {k: v[2] for k, v in cfg.items() if k != "_start"},
        "mutation_rows": len(rows), "not_applicable": {"|".join(k): v for k, v in sorted(skipped.items())},
        "python": platform.python_version(), "numpy": numpy.__version__, "scipy": scipy.__version__,
        "matplotlib": matplotlib.__version__, "wall_seconds": round(time.time() - t0, 1),
    }
    (out / "run_info.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()

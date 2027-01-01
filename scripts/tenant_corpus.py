#!/usr/bin/env python3
"""Evaluate the author-created tenant corpus (``data/tenant_corpus/``): isolation classes, five gates, OPA.

Usage: tenant_corpus.py [--out results/tenant_corpus.json]   (OPA from scripts/fetch_opa.sh)

For each scenario the policy (package ``<s>.authz``) and its isolation spec (``<s>.spec``, rule ``breach``) are
translated by the OPA-tree front end. With ``allowed``, ``grant`` and ``breach`` over the joint finite domain:

- permissive / restrictive drift: requests newly allowed / newly denied;
- dangerous: newly allowed requests in ``breach``;
- latent: requests in ``breach`` newly granted by ``grant`` that a deny still blocks (``not allowed`` in the new
  version), when there is no dangerous drift;
- label, in order: dangerous, latent, benign_permissive, restrictive, equivalent.

The reference label comes from the BDD over the joint domain. Every gate (memoised graph, plain graph tree, BDD,
Z3, dense) runs the three comparisons (decision, danger, latent) in its own forked child with a 120 s CPU-time budget, and
its own label is compared with the reference. OPA evaluates ``allow`` of both versions and ``breach`` on the
original texts, at every domain point when there are at most 4096 and otherwise at points inside and next to the
first 400 cells of the decision and danger drift plus 512 random points. Base policies are checked for zero exposure
(``allowed and breach``) the same way.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from tpdrift.real import formula as FM  # noqa: E402
from tpdrift.real import front as F  # noqa: E402
from tpdrift.real import gates as G  # noqa: E402
from tpdrift.real import measure as M  # noqa: E402
from tpdrift.real import opa as O  # noqa: E402
from tpdrift.real.formula import conj, neg  # noqa: E402

CORPUS = ROOT / "data" / "tenant_corpus"
BUDGET = 120
MAX_ALL = 4096
CELLS = 400
GATES = ("graph", "graph_tree", "bdd", "smt", "dense")


def translate(opa, texts, man):
    parsed = [O.parse_text(opa, t) for t in texts]
    b = F.Bundle([a for _, a in parsed])
    pol = tuple(man["policy_package"].split("."))
    spec = tuple(man["spec_package"].split("."))
    return {"allowed": F.allowed_formula(b, pol, "allow"), "grant": b.rule_formula(pol, "grant"),
            "breach": b.rule_formula(spec, "breach"), "uses": set(b.uses)}


def comparisons(o, n):
    """The three (old, new) formula pairs every gate compares."""
    return {"decision": (o["allowed"], n["allowed"]),
            "danger": (conj(o["allowed"], n["breach"]), conj(n["allowed"], n["breach"])),
            "latent": (conj(o["grant"], n["breach"], neg(n["allowed"])),
                       conj(n["grant"], n["breach"], neg(n["allowed"])))}


def label_of(r):
    perm, restr, danger, latent = r
    if danger:
        return "dangerous"
    if latent:
        return "latent"
    if perm:
        return "benign_permissive"
    return "restrictive" if restr else "equivalent"


def _flags(name, dom, pairs):
    """(permissive, restrictive, dangerous, latent) as volumes (or booleans for Z3), plus cells for OPA points."""
    out, cells = {}, {}
    for k, (a, b) in pairs.items():
        if name in ("graph", "graph_tree"):
            r, c, _ = G.graph_compare(dom, a, b, "allow", memo=name == "graph", max_cells=CELLS if name == "graph" else 0)
            out[k] = (r["permissive_volume"], r["restrictive_volume"])
            cells[k] = c
        elif name == "bdd":
            r = G.bdd_compare(dom, a, b)
            out[k] = (r["permissive_volume"], r["restrictive_volume"])
        elif name == "smt":
            r = G.smt_compare(dom, a, b)
            out[k] = (int(r["permissive"]), int(r["restrictive"]))
        else:
            r = G.dense_compare(dom, a, b)
            if r is None:
                return None, None
            out[k] = (r["permissive_volume"], r["restrictive_volume"])
    vec = (out["decision"][0], out["decision"][1], out["danger"][0], out["latent"][0])
    return {"volumes": vec, "label": label_of(vec)}, cells


def run_gates(dom, pairs, skip=None):
    """Each gate in its own child (``tpdrift.real.measure``); ``skip`` maps a gate to the reason it is not run."""
    res, cells = {}, None
    for name in GATES:
        if skip and name in skip:
            res[name] = {"skipped": skip[name]}
            continue
        m = M.run(_flags, (name, dom, pairs), BUDGET)
        mem = {"peak_rss_mb": m["peak_rss_mb"], "rss_growth_mb": m["rss_growth_mb"]}
        if m["status"] == "timeout":
            res[name] = {"timeout": BUDGET, **mem}
        elif m["status"] == "error":
            res[name] = {"error": m["error"], **mem}
        else:
            r, c = m["result"]
            res[name] = None if r is None else {**r, "seconds": m["seconds"], "wall_seconds": m["wall_seconds"], **mem}
            if name == "graph":
                cells = c
    return res, cells


def points(dom, cells, rng):
    if dom.n_points <= MAX_ALL:
        return list(dom.points()), "all"
    fz = G.Fused(dom)
    pts = set()
    for cs in (cells or {}).values():
        for masks, _, _ in cs:
            fused = [rng.choice([i for i in range(m.bit_length()) if m >> i & 1]) for m in masks]
            p = [0] * len(dom.paths)
            for j, g in enumerate(fz.attrs):
                for path, v in zip(g, fz.combos[j][fused[j]]):
                    p[dom.paths.index(path)] = v
            pts.add(tuple(p))
            j = rng.randrange(len(masks))
            outside = [i for i in range(len(fz.combos[j])) if not masks[j] >> i & 1]
            if outside:
                q = list(p)
                for path, v in zip(fz.attrs[j], fz.combos[j][rng.choice(outside)]):
                    q[dom.paths.index(path)] = v
                pts.add(tuple(q))
    for _ in range(512):
        pts.add(tuple(rng.randrange(s) for s in dom.sizes))
    return sorted(pts), "cells+boundary+random" if cells else "random"


def opa_check(opa, dom, pts, man, texts_old, texts_new, fo, fn):
    reqs = [dom.request(p) for p in pts]
    pol = tuple(man["policy_package"].split("."))
    spec = tuple(man["spec_package"].split("."))
    mism, dec = 0, []
    for texts, f in ((texts_old, fo), (texts_new, fn)):
        got = O.evaluate(opa, texts, "v1", pol, "allow", reqs)
        dec.append(got)
        g = dom.simplify(f["allowed"])
        mism += sum(a != dom.eval_point(g, p) for a, p in zip(got, pts))
    br = O.evaluate(opa, texts_new, "v1", spec, "breach", reqs, boolean=True)
    g = dom.simplify(fn["breach"])
    mism += sum(a != dom.eval_point(g, p) for a, p in zip(br, pts))
    return {"requests": len(pts), "decisions": 3 * len(pts), "mismatches": mism,
            "newly_allowed_seen": sum((not a) and b for a, b in zip(*dec)),
            "dangerous_seen": sum((not a) and b and c for a, b, c in zip(dec[0], dec[1], br))}


WORKERS = 8


def _rng(*key):
    return random.Random(int(hashlib.sha256("/".join(key).encode()).hexdigest()[:12], 16))


def evaluate_variant(opa, d, man, v):
    base, spec = (d / "base.rego").read_text(), (d / "spec.rego").read_text()
    text = (d / "variants" / f"{v['id']}.rego").read_text()
    fb = translate(opa, [base, spec], man)
    fn = translate(opa, [text, spec], man)
    pairs = comparisons(fb, fn)
    dom = FM.Domain([f for ab in pairs.values() for f in ab] + [fb["allowed"], fn["allowed"]])
    sp = {k: (dom.simplify(a), dom.simplify(b)) for k, (a, b) in pairs.items()}
    bdd = G.BDD(dom)
    ref = []
    for k in ("decision", "danger", "latent"):
        a, b = bdd.build(sp[k][0]), bdd.build(sp[k][1])
        ref.append((bdd.count(bdd.apply("diff", b, a)), bdd.count(bdd.apply("diff", a, b))))
    vec = (ref[0][0], ref[0][1], ref[1][0], ref[2][0])
    label = label_of(vec)
    gates, cells = run_gates(dom, sp)
    pts, how = points(dom, cells, _rng(man["scenario"], v["id"]))
    chk = opa_check(opa, dom, pts, man, [base, spec], [text, spec], fb, fn)
    done = {k: x for k, x in gates.items() if x and "label" in x}
    return {"scenario": man["scenario"], "variant": v["id"], "change_kind": v["change_kind"],
            "intended_label": v["intended_label"], "label": label, "matches_intent": label == v["intended_label"],
            "permissive_volume": vec[0], "restrictive_volume": vec[1], "dangerous_volume": vec[2],
            "latent_volume": vec[3], "domain_points": dom.n_points, "attributes": len(dom.paths),
            "constructs": sorted(fn["uses"]), "gates": gates, "gates_completed": sorted(done),
            "gate_labels_agree": all(x["label"] == label for x in done.values()), "opa": {**chk, "points": how}}


def _variant(arg):
    opa, d, v = arg
    d = Path(d)
    man = json.loads((d / "manifest.json").read_text())
    r = evaluate_variant(opa, d, man, v)
    print(" ", r["scenario"], r["variant"], r["label"], "intended", r["intended_label"], "gates", r["gates_completed"],
          "opa", r["opa"]["mismatches"], flush=True)
    return r


def main():
    out = ROOT / "results" / "tenant_corpus.json"
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
    opa = O.find_opa()
    if not opa:
        sys.exit("opa not found")
    bases, tasks = [], []
    for d in sorted(p for p in CORPUS.iterdir() if p.is_dir()):
        man = json.loads((d / "manifest.json").read_text())
        base, spec = (d / "base.rego").read_text(), (d / "spec.rego").read_text()
        fb = translate(opa, [base, spec], man)
        dom = FM.Domain([fb["allowed"], fb["breach"]])
        g = G.BDD(dom)
        exposure = g.count(g.apply("and", g.build(dom.simplify(fb["allowed"])), g.build(dom.simplify(fb["breach"]))))
        pts, how = points(dom, None, _rng(man["scenario"], "base"))
        chk = opa_check(opa, dom, pts, man, [base, spec], [base, spec], fb, fb)
        bases.append({"scenario": man["scenario"], "exposure": exposure, "domain_points": dom.n_points,
                      "attributes": len(dom.paths), "constructs": sorted(fb["uses"]),
                      "opa": {**chk, "points": how}})
        print(man["scenario"], "base exposure", exposure, chk, flush=True)
        tasks += [(opa, str(d), v) for v in man["variants"]]
    with mp.get_context("fork").Pool(WORKERS) as pool:
        rows = list(pool.imap(_variant, tasks, chunksize=1))
    use = rows
    summary = {
        "scenarios": len(bases), "variants": len(use),
        "base_exposure_zero": sum(b["exposure"] == 0 for b in bases),
        "labels": {k: sum(r["label"] == k for r in use) for k in ("equivalent", "restrictive", "benign_permissive",
                                                                  "latent", "dangerous")},
        "intended": {k: sum(r["intended_label"] == k for r in use) for k in ("equivalent", "restrictive",
                                                                             "benign_permissive", "latent", "dangerous")},
        "matches_intent": sum(r["matches_intent"] for r in use),
        "completed_by_gate": {k: sum(k in r["gates_completed"] for r in use) for k in GATES},
        "gate_labels_agree": sum(r["gate_labels_agree"] for r in use),
        "opa_requests": sum(r["opa"]["requests"] for r in use) + sum(b["opa"]["requests"] for b in bases),
        "opa_decisions": sum(r["opa"]["decisions"] for r in use) + sum(b["opa"]["decisions"] for b in bases),
        "opa_mismatches": sum(r["opa"]["mismatches"] for r in use) + sum(b["opa"]["mismatches"] for b in bases),
        "dangerous_witnessed_by_opa": sum(r["opa"]["dangerous_seen"] > 0 for r in use if r["label"] == "dangerous"),
        "nondangerous_with_opa_danger": sum(r["opa"]["dangerous_seen"] > 0 for r in use if r["label"] != "dangerous"),
        "mismatched_intent": [f"{r['scenario']}/{r['variant']}: intended {r['intended_label']}, got {r['label']}"
                              for r in use if not r["matches_intent"]],
    }
    res = {"corpus": "data/tenant_corpus", "provenance": "author-created; not independent production evidence",
           "bound": FM.BOUND, "summary": summary, "bases": bases, "variants": rows}
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()

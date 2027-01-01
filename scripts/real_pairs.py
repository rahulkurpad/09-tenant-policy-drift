#!/usr/bin/env python3
"""Version pairs of real policies: authentic public history and labelled controlled edits, with four gates and OPA.

Usage: real_pairs.py [--out results/real_pairs.json]   (corpora in .tools/real/, OPA from scripts/fetch_opa.sh)

History pairs: for every bundle directory of the gatekeeper-library corpus that the front end supports at the
pinned commit, every commit in ``git log`` of that directory is paired with its first parent; the pair is kept when
both versions translate in the same mode (symbolic parameters, or ``input.parameters`` fixed to the newer commit's
first sample constraint for that template). Pairs whose Rego is byte-identical are dropped.

Controlled pairs: edits written by this script on the pinned version of each supported bundle, labelled with the
operator, never presented as history. ``drop_condition`` deletes one condition of an entry rule, ``negate_condition``
prefixes one with ``not``, ``drop_definition`` deletes one definition of a rule that has several, ``swap_conditions``
swaps two adjacent conditions (expected equivalent; kept only if OPA accepts the result), ``change_literal`` appends
``-x`` to one string literal in an entry rule condition.

For every pair the graph gate (memoised, and the plain refinement tree of earlier runs as `graph_tree`), the BDD,
Z3 and dense gates are run on the joint domain (dense only up to 2e7 points), each in a forked child with a 120 s CPU-time
budget and its own time and peak-memory reading (`tpdrift.real.measure`). OPA
evaluates both versions on the original text at every domain point when there are at most 4096, otherwise at points
inside and just outside the first 400 drift cells listed by the graph gate (none when it did not finish) plus
512 seeded random points; the model's decisions are compared with OPA's for both versions.
"""
from __future__ import annotations

import hashlib
import multiprocessing as mp
import json
import random
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from real_coverage import sample_parameters  # noqa: E402
from tpdrift.real import formula as FM  # noqa: E402
from tpdrift.real import front as F  # noqa: E402
from tpdrift.real import gates as G  # noqa: E402
from tpdrift.real import measure as M  # noqa: E402
from tpdrift.real import opa as O  # noqa: E402

GK = ROOT / ".tools" / "real" / "gatekeeper-library"
MAX_ALL = 4096
OPS = ("drop_condition", "negate_condition", "drop_definition", "swap_conditions", "change_literal")


def git(*a):
    return subprocess.run(["git", "-C", str(GK), *a], capture_output=True, text=True, check=True).stdout


def files_at(commit, d):
    names = [n for n in git("ls-tree", "--name-only", commit, d + "/").split("\n") if n.endswith(".rego")
             and not n.endswith("_test.rego")]
    return {Path(n).name: git("show", f"{commit}:{n}") for n in sorted(names)}


def params_at(opa, commit, d):
    rel = Path(d).relative_to("src")
    names = sorted(n for n in git("ls-tree", "-r", "--name-only", commit, f"library/{rel}/").split("\n")
                   if n.endswith("/constraint.yaml") and "/samples/" in n)
    if not names:
        return None
    out = subprocess.run([opa, "eval", "--format", "json", "-I", "input.spec"],
                         input=git("show", f"{commit}:{names[0]}"), capture_output=True, text=True)
    if out.returncode != 0:
        return None
    r = json.loads(out.stdout).get("result")
    spec = r[0]["expressions"][0]["value"] if r else {}
    return {"parameters": spec.get("parameters", F.ABSENT) if isinstance(spec, dict) else F.ABSENT}


def translate(opa, texts, fixed):
    parsed = [O.parse_text(opa, t) for t in texts]
    dia = "v0" if any(x == "v0" for x, _ in parsed) else "v1"
    b = F.Bundle([a for _, a in parsed], fixed)
    ents = F.entries(b)
    if len(ents) != 1:
        raise F.Unsupported("not exactly one entry rule")
    pkg, name = ents[0]
    return F.allowed_formula(b, pkg, name), dia, pkg, name, set(b.uses)


def both(opa, old, new, fixed_new):
    """Translate both versions, symbolic first, then with fixed parameters. Return (mode, fixed, results) or None."""
    for mode, fx in (("symbolic", None), ("fixed_parameters", fixed_new)):
        if mode == "fixed_parameters" and fx is None:
            continue
        try:
            a, b = translate(opa, old, fx), translate(opa, new, fx)
            if a[2:4] != b[2:4]:
                return None, "entry rule changed"
            FM.Domain([a[0], b[0]], fx)
            return (mode, fx, a, b), None
        except F.Unsupported as ex:
            err = ex.construct
        except FM.DomainError as ex:
            err = "domain: " + str(ex)[:60]
        except ValueError as ex:
            err = "parse: " + str(ex)[:60]
    return None, err


GATE_SECONDS = 120
CHECK_CELLS = 400
GATES = ("graph", "graph_tree", "bdd", "smt", "dense")


def _graph(dom, go, gn, kind, memo):
    r, cells, _ = G.graph_compare(dom, go, gn, kind, memo=memo, max_cells=CHECK_CELLS if memo else 0)
    return r, cells


def run_gates(dom, go, gn, kind, budget=GATE_SECONDS):
    """Every gate in its own forked child under the same CPU-time budget (``tpdrift.real.measure``), with time and
    peak memory reported separately. ``graph`` is the memoised refinement (``gates.Dag``); ``graph_tree`` is the
    plain refinement tree of earlier runs, kept to measure the change."""
    res, cells = {}, None
    calls = {"graph": (_graph, (dom, go, gn, kind, True)), "graph_tree": (_graph, (dom, go, gn, kind, False)),
             "bdd": (G.bdd_compare, (dom, go, gn)), "smt": (G.smt_compare, (dom, go, gn)),
             "dense": (G.dense_compare, (dom, go, gn))}
    for name in GATES:
        fn, args = calls[name]
        m = M.run(fn, args, budget)
        mem = {"peak_rss_mb": m["peak_rss_mb"], "rss_growth_mb": m["rss_growth_mb"]}
        if m["status"] == "timeout":
            res[name] = {"timeout": budget, **mem}
            continue
        if m["status"] == "error":
            if m["error"] and m["error"].startswith("TooLarge"):
                res[name] = {"too_large": int(m["error"].split(":")[1]), **mem}
                continue
            raise RuntimeError(f"gate {name} failed: {m['error']}")
        r = m["result"]
        if name.startswith("graph"):
            r, c = r
            if name == "graph":
                cells = c
        res[name] = None if r is None else {**r, "seconds": m["seconds"], "wall_seconds": m["wall_seconds"], **mem}
    return res, cells


def agree(g):
    """Completed gates agree on volumes (graph, BDD, dense) and on the permissive/restrictive flags (all four)."""
    done = {k: v for k, v in g.items() if v and "permissive_volume" in v}
    vols = {(v["permissive_volume"], v["restrictive_volume"]) for v in done.values()}
    flags = {(v["permissive_volume"] > 0, v["restrictive_volume"] > 0) for v in done.values()}
    if g["smt"] and "permissive" in g["smt"]:
        flags.add((g["smt"]["permissive"], g["smt"]["restrictive"]))
    return len(vols) <= 1 and len(flags) == 1


def verdict(g):
    """(permissive, restrictive) from the first completed exact gate, in the order smt, bdd, graph, dense."""
    if g["smt"] and "permissive" in g["smt"]:
        return g["smt"]["permissive"], g["smt"]["restrictive"]
    for k in ("bdd", "graph", "dense"):
        v = g.get(k)
        if v and "permissive_volume" in v:
            return v["permissive_volume"] > 0, v["restrictive_volume"] > 0
    return None


def check_points(dom, cells, fz, rng, go, gn):
    if dom.n_points <= MAX_ALL:
        return list(dom.points()), "all"
    pts = set()
    if cells is not None:
        for masks, _, _ in cells[:400]:
            for _ in range(2):
                fused = [rng.choice([i for i in range(m.bit_length()) if m >> i & 1]) for m in masks]
                p = [0] * len(dom.paths)
                for j, g in enumerate(fz.attrs):
                    combo = fz.combos[j][fused[j]]
                    for path, v in zip(g, combo):
                        p[dom.paths.index(path)] = v
                pts.add(tuple(p))
                j = rng.randrange(len(masks))
                outside = [i for i in range(len(fz.combos[j])) if not masks[j] >> i & 1]
                if outside:
                    combo = fz.combos[j][rng.choice(outside)]
                    q = list(p)
                    for path, v in zip(fz.attrs[j], combo):
                        q[dom.paths.index(path)] = v
                    pts.add(tuple(q))
    for _ in range(512):
        pts.add(tuple(rng.randrange(s) for s in dom.sizes))
    return sorted(pts), "cells+boundary+random" if cells is not None else "random"


def evaluate_pair(opa, label, old, new, fixed_new, rng, meta):
    tr, err = both(opa, list(old.values()), list(new.values()), fixed_new)
    if tr is None:
        return {**meta, "label": label, "usable": False, "reason": err}
    mode, fx, a, b = tr
    fo, dia, pkg, name, uses_o = a
    fn, _, _, _, uses_n = b
    dom = FM.Domain([fo, fn], fx)
    go, gn = dom.simplify(fo), dom.simplify(fn)
    kind = "allow" if name == "allow" else "deny"
    gates, cells = run_gates(dom, go, gn, kind)
    vd = verdict(gates)
    fz = G.Fused(dom) if cells is not None else None
    pts, how = check_points(dom, cells, fz, rng, go, gn)
    reqs = [dom.request(p) for p in pts]
    opa_old = O.evaluate(opa, list(old.values()), dia, pkg, name, reqs)
    opa_new = O.evaluate(opa, list(new.values()), dia, pkg, name, reqs)
    m_old = [dom.eval_point(go, p) for p in pts]
    m_new = [dom.eval_point(gn, p) for p in pts]
    mism = sum(x != y for x, y in zip(opa_old, m_old)) + sum(x != y for x, y in zip(opa_new, m_new))
    changed = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))
    return {**meta, "label": label, "usable": True, "mode": mode, "entry": ".".join(pkg + (name,)),
            "bounded": bool((uses_o | uses_n) & {"array iteration", "set-rule iteration"}),
            "changed_files": changed, "domain_points": dom.n_points, "attributes": len(dom.paths),
            "gates": gates, "gates_agree": agree(gates), "gates_completed": sorted(
                k for k, v in gates.items() if v and ("permissive_volume" in v or "permissive" in v)),
            "equivalent": vd is not None and not any(vd), "permissive": vd is not None and vd[0],
            "restrictive": vd is not None and vd[1], "decided": vd is not None,
            "opa": {"requests": len(pts), "decisions": 2 * len(pts), "points": how, "mismatches": mism,
                    "drift_points_seen": sum(x != y for x, y in zip(opa_old, opa_new)),
                    "permissive_points_seen": sum((not x) and y for x, y in zip(opa_old, opa_new))}}


# ---------------------------------------------------------------- controlled edits
def _bodies(text):
    """(start line, end line, head) of top-level rule bodies written as 'head {' ... '}'."""
    lines = text.split("\n")
    out, depth, start, head = [], 0, None, ""
    for i, ln in enumerate(lines):
        code = re.sub(r"#.*$", "", ln)
        if depth == 0 and code.rstrip().endswith("{"):
            start, head = i, code.strip()
        depth += code.count("{") - code.count("}")
        if depth == 0 and start is not None and i > start:
            out.append((start, i, head))
            start = None
    return lines, out


def _conditions(lines, s, e):
    out = []
    for i in range(s + 1, e):
        c = lines[i].strip()
        if not c or c.startswith("#") or ":=" in c or c.startswith("msg") or "{" in c or "}" in c:
            continue
        out.append(i)
    return out


def controlled(text, op, rng):
    lines, bodies = _bodies(text)
    entry = [b for b in bodies if re.match(r"^(violation|deny|allow)\b", b[2])]
    if op in ("drop_condition", "negate_condition", "swap_conditions", "change_literal"):
        sites = [(s, e, i) for s, e, _ in entry for i in _conditions(lines, s, e)]
        if op == "negate_condition":
            sites = [x for x in sites if not lines[x[2]].strip().startswith("not ")]
        if op == "change_literal":
            sites = [x for x in sites if re.search(r'"[^"]+"', lines[x[2]])]
        if op == "swap_conditions":
            sites = [x for x in sites if x[2] + 1 in _conditions(lines, x[0], x[1])]
        if not sites:
            return None
        _, _, i = rng.choice(sites)
        new = list(lines)
        if op == "drop_condition":
            del new[i]
        elif op == "negate_condition":
            ind = re.match(r"\s*", lines[i]).group(0)
            new[i] = ind + "not " + lines[i].strip()
        elif op == "swap_conditions":
            new[i], new[i + 1] = lines[i + 1], lines[i]
        else:
            new[i] = re.sub(r'"([^"]+)"', r'"\1-x"', lines[i], count=1)
        return "\n".join(new)
    names = {}
    for s, e, h in bodies:
        names.setdefault(re.split(r"[\[\(\s{=:]", h, maxsplit=1)[0], []).append((s, e))
    multi = [v for k, v in sorted(names.items()) if len(v) > 1]
    if not multi:
        return None
    s, e = rng.choice(rng.choice(multi))
    return "\n".join(lines[:s] + lines[e + 1:])


WORKERS = 8


def pair_rng(meta):
    """Seeded by the pair itself, so OPA check points do not depend on run order or parallelism."""
    k = json.dumps([meta["bundle"], meta.get("new_commit"), meta.get("operator")])
    return random.Random(int(hashlib.sha256(k.encode()).hexdigest()[:12], 16))


def _task(arg):
    opa, (meta, label, old, new, fixed, err) = arg
    try:
        r = evaluate_pair(opa, label, old, new, fixed, pair_rng(meta), meta)
    except (ValueError, RuntimeError) as ex:
        r = {**meta, "label": label, "usable": False, "reason": err + str(ex)[:60]}
    key = meta.get("operator") or meta["new_commit"][:8]
    print(meta["bundle"], key, r.get("usable"), r.get("reason") or (r["equivalent"], r["opa"]["mismatches"]),
          {g: (v.get("seconds") if v else None) for g, v in (r.get("gates") or {}).items()}, flush=True)
    return r


def main():
    out = ROOT / "results" / "real_pairs.json"
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
    opa = O.find_opa()
    if not opa:
        sys.exit("opa not found")
    cov = json.loads((ROOT / "results" / "real_coverage.json").read_text())
    head = git("rev-parse", "HEAD").strip()
    supported = sorted(b["bundle"] for b in cov["bundles"] if b["corpus"] == "gatekeeper-library"
                       and any(e["supported"] for e in b["entries"]))
    if "--bundles" in sys.argv:
        supported = sys.argv[sys.argv.index("--bundles") + 1].split(",")
    tasks = []
    for d in supported:
        commits = [c for c in git("log", "--format=%H", "--first-parent", "--", d).split("\n") if c]
        for c in commits:
            parents = git("rev-list", "--parents", "-n", "1", c).split()
            if len(parents) < 2:
                continue
            p = parents[1]
            old, new = files_at(p, d), files_at(c, d)
            if not old or not new or old == new:
                continue
            meta = {"source": "history", "bundle": d, "old_commit": p, "new_commit": c,
                    "date": git("show", "-s", "--format=%as", c).strip()}
            tasks.append((meta, "history", old, new, params_at(opa, c, d), "opa: "))
        base = files_at(head, d)
        fixed = params_at(opa, head, d)
        main_file = "src.rego" if "src.rego" in base else sorted(base)[0]
        erng = random.Random(int(hashlib.sha256(d.encode()).hexdigest()[:8], 16))
        for op in OPS:
            t = controlled(base[main_file], op, erng)
            if t is None:
                continue
            new = dict(base)
            new[main_file] = t
            meta = {"source": "controlled", "bundle": d, "operator": op, "old_commit": head,
                    "edit_sha256": hashlib.sha256(t.encode()).hexdigest()[:16]}
            tasks.append((meta, "controlled", base, new, fixed, "opa rejects edit: "))
    workers = int(sys.argv[sys.argv.index("--workers") + 1]) if "--workers" in sys.argv else WORKERS
    with mp.get_context("fork").Pool(workers) as pool:
        rows = list(pool.imap(_task, [(opa, t) for t in tasks], chunksize=1))
    use = [r for r in rows if r["usable"]]
    summary = {
        "pairs": len(rows), "usable": len(use),
        "history_usable": sum(r["source"] == "history" for r in use),
        "history_candidates": sum(r["source"] == "history" for r in rows),
        "controlled_usable": sum(r["source"] == "controlled" for r in use),
        "equivalent": sum(r["equivalent"] for r in use), "permissive": sum(r["permissive"] for r in use),
        "restrictive": sum(r["restrictive"] for r in use),
        "gates_agree": sum(r["gates_agree"] for r in use),
        "decided": sum(r["decided"] for r in use),
        "completed_by_gate": {k: sum(k in r["gates_completed"] for r in use) for k in GATES},
        "opa_requests": sum(r["opa"]["requests"] for r in use),
        "opa_decisions": sum(r["opa"]["decisions"] for r in use),
        "opa_mismatches": sum(r["opa"]["mismatches"] for r in use),
        "bundles_with_history_pairs": len({r["bundle"] for r in use if r["source"] == "history"}),
    }
    res = {"corpus": "gatekeeper-library", "commit": head, "bound": FM.BOUND, "summary": summary, "pairs": rows}
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()

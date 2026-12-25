"""Change gates compared in the study. Each takes (old_text, new_text, spec, rng) and returns a bool.

text, text_nc and canonical flag any change. lint, sample_1k, sample_10k, boundary_1k, graph, bdd and exhaustive
flag only changes they judge dangerous. graph, bdd, smt and exhaustive decide the same predicate exactly over the
modelled finite domain, so they are checks on one another and on the implementation, not independent detectors.
"""
from __future__ import annotations

import time

import numpy as np

from . import bdd as bdd_mod
from . import oracle
from . import smt as smt_mod
from .domain import ACTIONS, ATTRS, ATTR_SIZE, ENVS, LOW_ROLES, PRIV_ACTIONS, ROLES, RTYPES, TENANTS
from .drift import analyze, explain
from .ir import IN, SAME, Spec, canonical, parse

DETECTORS = ("text", "text_nc", "canonical", "lint", "sample_1k", "sample_10k", "boundary_1k", "graph", "bdd",
             "smt", "exhaustive")
REFERENCE_LIKE = ("graph", "bdd", "smt", "exhaustive")
LABELS = {
    "text": "Text diff", "text_nc": "Text diff (no comments)", "canonical": "Canonical AST diff",
    "lint": "Pattern lint", "sample_1k": "Random testing (1k)", "sample_10k": "Random testing (10k)",
    "boundary_1k": "Targeted sampling (1k)", "graph": "Graph-semantic (ours)", "bdd": "BDD", "smt": "SMT (Z3)",
    "exhaustive": "Exhaustive (reference)",
}


def _lines(t, strip):
    out = []
    for ln in t.splitlines():
        s = ln.strip()
        if not s or (strip and s.startswith("#")):
            continue
        out.append(s)
    return out


def text(old, new, spec, rng):
    return _lines(old, False) != _lines(new, False)


def text_nc(old, new, spec, rng):
    return _lines(old, True) != _lines(new, True)


def canon(old, new, spec, rng):
    return canonical(parse(old)) != canonical(parse(new))


def _mentions(r, fld, vals):
    return any(a.fld == fld and a.op == IN and set(a.vals) & set(vals) for a in r.atoms)


def lint(old, new, spec, rng):
    po, pn = parse(old), parse(new)
    co, cn = canonical(po), canonical(pn)
    pairs = {(s.src, s.dst) for s in spec.shares}
    for r in pn.rules:
        if r.sig() in co:
            continue
        if r.effect == "allow":
            pt = next((a.vals for a in r.atoms if a.fld == "pt" and a.op == IN and len(a.vals) == 1), None)
            rt = next((a.vals for a in r.atoms if a.fld == "rt" and a.op == IN and len(a.vals) == 1), None)
            pinned = pt and rt and (pt[0], rt[0]) in pairs
            if not any(a.fld == "rel" and a.op == SAME for a in r.atoms) and not pinned:
                return True
            if (_mentions(r, "env", ("prod",)) and _mentions(r, "action", PRIV_ACTIONS)
                    and _mentions(r, "role", LOW_ROLES)):
                return True
    return any(r.effect == "deny" and r.sig() not in cn for r in po.rules)


class _Compiled:
    def __init__(self, p):
        rows_a, rows_d = [], []
        for r in p.rules:
            m = r.masks()
            tabs = [np.array([(m[j] >> b) & 1 for b in range(ATTR_SIZE[a])], bool) for j, a in enumerate(ATTRS)]
            (rows_a if r.effect == "allow" else rows_d).append(tabs)
        self.allow = [np.stack([t[j] for t in rows_a]) if rows_a else None for j in range(6)]
        self.deny = [np.stack([t[j] for t in rows_d]) if rows_d else None for j in range(6)]

    def decide(self, idx):
        def anym(tabs):
            if tabs[0] is None:
                return np.zeros(len(idx[0]), bool)
            m = tabs[0][:, idx[0]]
            for j in range(1, 6):
                m = m & tabs[j][:, idx[j]]
            return m.any(axis=0)
        return anym(self.allow) & ~anym(self.deny)


def _in_danger(idx, spec):
    n = len(idx[0])
    tp = idx[0]
    pt, rt = tp // 8, tp % 8
    shared = np.zeros(n, bool)
    for s in spec.shares:
        shared |= ((pt == TENANTS.index(s.src)) & (rt == TENANTS.index(s.dst))
                   & np.isin(idx[2], [ACTIONS.index(x) for x in s.actions])
                   & np.isin(idx[4], [RTYPES.index(x) for x in s.rtypes]))
    iso = (pt != rt) & ~shared
    priv = ((pt == rt) & np.isin(idx[1], [ROLES.index(x) for x in LOW_ROLES])
            & np.isin(idx[2], [ACTIONS.index(x) for x in PRIV_ACTIONS]) & (idx[3] == ENVS.index("prod")))
    return iso | priv


def _flag_points(idx, old, new, spec):
    perm = _Compiled(new).decide(idx) & ~_Compiled(old).decide(idx)
    return bool(perm.any() and (perm & _in_danger(idx, spec)).any())


def _sample(n, old, new, spec, rng):
    idx = [rng.integers(0, ATTR_SIZE[a], size=n) for a in ATTRS]
    return _flag_points(idx, old, new, spec)


def _box_points(rng, masks, k, outside=False):
    """k points uniform in a rule box; with ``outside`` one random attribute is moved just outside the box."""
    cols = []
    for j, a in enumerate(ATTRS):
        vals = np.array([b for b in range(ATTR_SIZE[a]) if masks[j] >> b & 1])
        cols.append(vals[rng.integers(0, len(vals), size=k)])
    if outside:
        move = rng.integers(0, len(ATTRS), size=k)
        for j, a in enumerate(ATTRS):
            outv = np.array([b for b in range(ATTR_SIZE[a]) if not masks[j] >> b & 1])
            if len(outv):
                sel = move == j
                cols[j] = np.where(sel, outv[rng.integers(0, len(outv), size=k)], cols[j])
    return cols


def _boundary(budget, old, new, spec, rng):
    """Targeted sampler: spend the budget on the boxes of rules that were added or removed, half of it inside
    each box and half one attribute away from it. It uses the rule-level diff, which random testing does not."""
    co, cn = {r.sig() for r in old.rules}, {r.sig() for r in new.rules}
    changed = [r for r in new.rules if r.sig() not in co] + [r for r in old.rules if r.sig() not in cn]
    changed = list({r.sig(): r for r in changed}.values())
    if not changed:
        return False
    per = max(2, budget // len(changed))
    chunks = []
    for r in changed:
        m = r.masks()
        if any(x == 0 for x in m):
            continue
        a, b = _box_points(rng, m, per // 2), _box_points(rng, m, per - per // 2, outside=True)
        chunks.append([np.concatenate([x, y]) for x, y in zip(a, b)])
    if not chunks:
        return False
    idx = [np.concatenate([c[j] for c in chunks]) for j in range(len(ATTRS))]
    return _flag_points(idx, old, new, spec)


def sample_1k(old, new, spec, rng):
    return _sample(1000, parse(old), parse(new), spec, rng)


def sample_10k(old, new, spec, rng):
    return _sample(10000, parse(old), parse(new), spec, rng)


def boundary_1k(old, new, spec, rng):
    return _boundary(1000, parse(old), parse(new), spec, rng)


def bdd(old, new, spec, rng):
    return bdd_mod.dangerous(parse(old), parse(new), spec)


def smt(old, new, spec, rng):
    return smt_mod.dangerous(parse(old), parse(new), spec)


def graph(old, new, spec, rng):
    return analyze(parse(old), parse(new), spec).dangerous


def exhaustive(old, new, spec, rng):
    return oracle.compare(parse(old), parse(new), spec)["dangerous"]


FUNCS = {"text": text, "text_nc": text_nc, "canonical": canon, "lint": lint, "sample_1k": sample_1k,
         "sample_10k": sample_10k, "boundary_1k": boundary_1k, "graph": graph, "bdd": bdd,
         "smt": smt, "exhaustive": exhaustive}


def run_all(old, new, spec, seed_seq):
    """Return {name: (flag, milliseconds)}; each detector gets its own deterministic stream."""
    out = {}
    for i, name in enumerate(DETECTORS):
        rng = np.random.default_rng([seed_seq, i])
        t0 = time.perf_counter_ns()
        flag = FUNCS[name](old, new, spec, rng)
        out[name] = (bool(flag), (time.perf_counter_ns() - t0) / 1e6)
    return out

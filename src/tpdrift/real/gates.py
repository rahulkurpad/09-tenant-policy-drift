"""The four exact gates of the synthetic study, run on formulas from real policies over a ``formula.Domain``.

- ``graph``: the paper's method. Paths in one ``Same`` group (e.g. two tenant fields) are fused into one attribute
  whose values are tuples, as ``tp`` is in the synthetic engine; the decision is written in deny-overrides form
  (one full allow rule and the DNF of "violation" as deny rules, or the DNF of an ``allow`` rule as allow rules), and
  ``diff_cells`` is the synthetic engine's refinement-and-pruning algorithm with the attribute vector as a parameter
  (``tests/test_real_gates.py`` checks it returns the synthetic engine's cells on synthetic policies).
- ``bdd``: a reduced ordered BDD over the unfused attributes, built from the formula tree.
- ``smt``: Z3 over one bounded integer per unfused attribute, built from the formula tree.
- ``dense``: NumPy evaluation of the formula tree at every domain point.

The BDD, Z3 and dense gates keep the two sides of a ``Same`` atom as separate attributes and never build a DNF. All
four share the domain and the per-atom value sets (``atom_values``).
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import product

import numpy as np

from .formula import And, Const, Domain, In, Not, Or, Same, Str, str_holds


def same_pairs(dom: Domain, a):
    """Index pairs (i, j) at which the values of ``a.a`` and ``a.b`` are equal (the lists may differ by ``UNDEF``)."""
    vb = {v: j for j, v in enumerate(dom.values[a.b])}
    return [(i, vb[v]) for i, v in enumerate(dom.values[a.a]) if v in vb]


def satisfiable(f, fixed=None) -> bool:
    """Whether some input satisfies ``f``, decided exactly with the BDD gate over the formula's own domain."""
    dom = Domain([f], fixed)
    m = BDD(dom)
    return m.build(dom.simplify(f)) != 0


def atom_values(dom: Domain, a) -> set:
    """Indices of the values of ``a.path`` at which a single-path atom holds."""
    vals = dom.values[a.path]
    if isinstance(a, In):
        return {i for i, v in enumerate(vals) if (v in a.keys) != a.neg}
    return {i for i, v in enumerate(vals) if str_holds(v, a.op, a.lit)}


# ---------------------------------------------------------------- graph engine (fused attributes, DNF)
class Fused:
    def __init__(self, dom: Domain):
        self.dom = dom
        self.attrs = [g for g in dom.groups]
        self.index = {p: (j, g.index(p)) for j, g in enumerate(self.attrs) for p in g}
        self.combos = [list(product(*(range(len(dom.values[p])) for p in g))) for g in self.attrs]
        self.full = tuple((1 << len(c)) - 1 for c in self.combos)

    def atom_mask(self, a):
        if isinstance(a, Same):
            ja, ia = self.index[a.a]
            jb, ib = self.index[a.b]
            assert ja == jb
            va, vb = self.dom.values[a.a], self.dom.values[a.b]
            m = 0
            for n, c in enumerate(self.combos[ja]):
                if va[c[ia]] == vb[c[ib]]:
                    m |= 1 << n
            return ja, m
        j, i = self.index[a.path]
        ok = atom_values(self.dom, a)
        m = 0
        for n, c in enumerate(self.combos[j]):
            if c[i] in ok:
                m |= 1 << n
        return j, m


class TooLarge(RuntimeError):
    pass


ABSORB_ABOVE = 2000


def absorb(cubes):
    """Drop every cube contained in another (the union is unchanged). Larger cubes are kept first."""
    order = sorted(dict.fromkeys(cubes), key=lambda c: -sum(m.bit_count() for m in c))
    keep = []
    for c in order:
        if not any(all(x & ~y == 0 for x, y in zip(c, k)) for k in keep):
            keep.append(c)
    return keep


def dnf(f, fz: Fused, limit=20000):
    """List of mask vectors whose union is the formula (negations pushed to atoms, which are complemented).

    Lists longer than ``ABSORB_ABOVE`` are reduced by absorption before the next product step and before the term
    limit is checked; shorter lists are left exactly as generated, so small policies get the same rules as before.
    """
    full = fz.full

    def go(g, pos):
        if isinstance(g, Const):
            return [full] if g.val == pos else []
        if isinstance(g, Not):
            return go(g.item, not pos)
        if isinstance(g, (In, Str, Same)):
            j, m = fz.atom_mask(g)
            if not pos:
                m = full[j] & ~m
            if not m:
                return []
            v = list(full)
            v[j] = m
            return [tuple(v)]
        conj_ = isinstance(g, And) == pos
        parts = [go(x, pos) for x in g.items]
        if not conj_:
            out = [t for p in parts for t in p]
        else:
            out = [full]
            for p in parts:
                nxt = []
                for a in out:
                    for b in p:
                        t = tuple(x & y for x, y in zip(a, b))
                        if all(t):
                            nxt.append(t)
                out = list(dict.fromkeys(nxt))
                if len(out) > ABSORB_ABOVE:
                    out = absorb(out)
                if len(out) > limit:
                    raise TooLarge(len(out))
        out = list(dict.fromkeys(out))
        if len(out) > ABSORB_ABOVE:
            out = absorb(out)
        if len(out) > limit:
            raise TooLarge(len(out))
        return out

    return go(f, True)


@dataclass(frozen=True)
class GRule:
    rid: int
    allow: bool
    masks: tuple
    tf: tuple


class GPolicy:
    def __init__(self, rules, full, interner):
        self.full = full
        na = len(full)
        seen, self.rules = set(), []
        for allow, m in rules:
            s = (allow, m)
            if s in seen:
                continue
            seen.add(s)
            tf = tuple(all(m[j] == full[j] for j in range(k, na)) for k in range(na + 1))
            self.rules.append(GRule(interner.setdefault(s, len(interner)), allow, m, tf))
        self.rids = frozenset(r.rid for r in self.rules)


def graph_policy(f_violation_or_allow, kind: str, fz: Fused, interner) -> GPolicy:
    """kind 'deny': the formula is the violation condition; 'allow': it is the allow condition."""
    terms = dnf(f_violation_or_allow, fz)
    if kind == "deny":
        rules = [(True, fz.full)] + [(False, t) for t in terms]
    else:
        rules = [(True, t) for t in terms]
    return GPolicy(rules, fz.full, interner)


def _const(rules, k):
    has_allow = allow_full = False
    for r in rules:
        if r.allow:
            has_allow = True
            allow_full = allow_full or r.tf[k]
        elif r.tf[k]:
            return False
    if not has_allow:
        return False
    if allow_full and all(r.allow for r in rules):
        return True
    return None


def _refine(parts, mask):
    out = []
    for p in parts:
        a, b = p & mask, p & ~mask
        if a:
            out.append(a)
        if b:
            out.append(b)
    return out


class Dag:
    """The refinement tree of ``diff_cells`` with identical subproblems shared.

    A subproblem is the attribute level ``k`` with the old and new rules restricted to the current region; its
    cells below level ``k`` depend only on each rule's allow flag and its masks from ``k`` on, so that projection is
    the memo key. Two subproblems with equal projections are solved once; a subproblem whose two projected rule
    sets are equal has no drift (the decisions agree everywhere in it) and is pruned, which is the rule-identity
    prune of ``diff_cells`` applied after projection. ``cells()`` yields exactly the cells of ``diff_cells`` in the
    same order; volumes and the cell count are summed over the DAG without listing cells.
    """

    def __init__(self, old: GPolicy, new: GPolicy):
        self.full = old.full
        self.na = len(self.full)
        self.nodes = {}
        self.root = None if old.rids == new.rids else self._solve(0, list(old.rules), list(new.rules))

    def _solve(self, k, A, B):
        full, na = self.full, self.na
        ka = frozenset((r.allow, r.masks[k:]) for r in A)
        kb = frozenset((r.allow, r.masks[k:]) for r in B)
        if ka == kb:
            return None
        mk = (k, ka, kb)
        if mk in self.nodes:
            return mk if self.nodes[mk] is not None else None
        da, db = _const(A, k), _const(B, k)
        if da is not None and db is not None:
            if da == db:
                self.nodes[mk] = None
                return None
            v = 1
            for m in full[k:]:
                v *= m.bit_count()
            self.nodes[mk] = ("leaf", da, db, (v if db else 0, 0 if db else v, 1))
            return mk
        assert k < na
        parts, seen = [full[k]], set()
        for r in A + B:
            m = r.masks[k]
            if m != full[k] and m not in seen:
                seen.add(m)
                parts = _refine(parts, m)
        kids, p, q, c = [], 0, 0, 0
        for part in parts:
            ch = self._solve(k + 1, [r for r in A if r.masks[k] & part], [r for r in B if r.masks[k] & part])
            if ch is None:
                continue
            x, y, z = self.nodes[ch][-1]
            n = part.bit_count()
            p, q, c = p + n * x, q + n * y, c + z
            kids.append((part, ch))
        self.nodes[mk] = ("node", kids, (p, q, c)) if kids else None
        return mk if kids else None

    def totals(self):
        """(permissive volume, restrictive volume, cell count)."""
        if self.root is None:
            return 0, 0, 0
        return self.nodes[self.root][-1]

    def cells(self):
        """Cells (masks, old_allow, new_allow) in the order of ``diff_cells``."""
        if self.root is None:
            return
        stack = [(self.root, ())]
        while stack:
            mk, prefix = stack.pop()
            node = self.nodes[mk]
            if node[0] == "leaf":
                yield prefix + self.full[mk[0]:], node[1], node[2]
                continue
            for part, ch in reversed(node[1]):
                stack.append((ch, prefix + (part,)))


def diff_cells(old: GPolicy, new: GPolicy) -> list:
    """Same algorithm as ``engine.diff_cells``; cells are (masks, old_allow, new_allow). Kept as the reference
    for ``Dag``, which gives the same cells without walking repeated subproblems."""
    full = old.full
    na = len(full)
    cells = []
    if old.rids == new.rids:
        return cells

    def rec(k, A, B, cell):
        if frozenset(r.rid for r in A) == frozenset(r.rid for r in B):
            return
        da, db = _const(A, k), _const(B, k)
        if da is not None and db is not None:
            if da != db:
                cells.append((cell + full[k:], da, db))
            return
        assert k < na
        parts, seen = [full[k]], set()
        for r in list(A) + list(B):
            m = r.masks[k]
            if m != full[k] and m not in seen:
                seen.add(m)
                parts = _refine(parts, m)
        for part in parts:
            rec(k + 1, [r for r in A if r.masks[k] & part], [r for r in B if r.masks[k] & part], cell + (part,))

    rec(0, list(old.rules), list(new.rules), ())
    return cells


def cell_volume(masks) -> int:
    v = 1
    for m in masks:
        v *= m.bit_count()
    return v


def graph_compare(dom, f_old, f_new, kind, memo=True, max_cells=None):
    """kind 'deny' when the formulas are 'allowed' = not violation; the violation formula is passed negated back.

    ``memo=True`` uses ``Dag``; ``memo=False`` the plain refinement tree (``diff_cells``), as in earlier runs.
    The cell list returned is cut to ``max_cells`` when given (the totals always cover every cell)."""
    fz = Fused(dom)
    inter = {}
    if kind == "deny":
        go, gn = graph_policy(_unneg(f_old), "deny", fz, inter), graph_policy(_unneg(f_new), "deny", fz, inter)
    else:
        go, gn = graph_policy(f_old, "allow", fz, inter), graph_policy(f_new, "allow", fz, inter)
    if memo:
        dag = Dag(go, gn)
        perm, restr, n = dag.totals()
        it = dag.cells()
        cells = [c for _, c in zip(range(max_cells), it)] if max_cells is not None else list(it)
        extra = {"memo_nodes": len(dag.nodes)}
    else:
        cells = diff_cells(go, gn)
        perm = sum(cell_volume(m) for m, a, b in cells if b and not a)
        restr = sum(cell_volume(m) for m, a, b in cells if a and not b)
        n = len(cells)
        cells = cells[:max_cells] if max_cells is not None else cells
        extra = {}
    return {"permissive_volume": perm, "restrictive_volume": restr, "cells": n,
            "rules_old": len(go.rules), "rules_new": len(gn.rules), **extra}, cells, fz


def _unneg(f):
    return f.item if isinstance(f, Not) else Not(f)


# ---------------------------------------------------------------- BDD over unfused attributes
class BDD:
    def __init__(self, dom: Domain):
        self.dom = dom
        self.bits = [max(1, (s - 1).bit_length()) for s in dom.sizes]
        self.off = []
        o = 0
        for b in self.bits:
            self.off.append(o)
            o += b
        self.nvars = o
        self.node = [(o, 0, 0), (o, 1, 1)]
        self.unique, self.memo = {}, {}
        self.valid = 1
        for j in reversed(range(len(dom.sizes))):
            self.valid = self.apply("and", self.vset(j, set(range(dom.sizes[j]))), self.valid)

    def mk(self, v, lo, hi):
        if lo == hi:
            return lo
        k = (v, lo, hi)
        n = self.unique.get(k)
        if n is None:
            n = len(self.node)
            self.node.append(k)
            self.unique[k] = n
        return n

    def apply(self, op, u, v):
        if op == "and":
            if u == 0 or v == 0:
                return 0
            if u == 1:
                return v
            if v == 1 or u == v:
                return u
        elif op == "or":
            if u == 1 or v == 1:
                return 1
            if u == 0:
                return v
            if v == 0 or u == v:
                return u
        else:
            if u == 0 or v == 1 or u == v:
                return 0
            if v == 0:
                return u
        if op != "diff" and u > v:
            u, v = v, u
        key = (op, u, v)
        r = self.memo.get(key)
        if r is not None:
            return r
        vu, lu, hu = self.node[u]
        vv, lv, hv = self.node[v]
        var = min(vu, vv)
        a0, a1 = (lu, hu) if vu == var else (u, u)
        b0, b1 = (lv, hv) if vv == var else (v, v)
        r = self.mk(var, self.apply(op, a0, b0), self.apply(op, a1, b1))
        self.memo[key] = r
        return r

    def vset(self, j, idx):
        nb, off = self.bits[j], self.off[j]

        def rec(level, prefix):
            if level == nb:
                return 1 if prefix in idx else 0
            return self.mk(off + level, rec(level + 1, prefix << 1), rec(level + 1, (prefix << 1) | 1))
        return rec(0, 0)

    def build(self, f):
        dom = self.dom
        if isinstance(f, Const):
            return self.valid if f.val else 0
        if isinstance(f, (In, Str)):
            return self.apply("and", self.valid, self.vset(dom.paths.index(f.path), atom_values(dom, f)))
        if isinstance(f, Same):
            ja, jb = dom.paths.index(f.a), dom.paths.index(f.b)
            r = 0
            for i, j in same_pairs(dom, f):
                r = self.apply("or", r, self.apply("and", self.vset(ja, {i}), self.vset(jb, {j})))
            return self.apply("and", self.valid, r)
        if isinstance(f, Not):
            return self.apply("diff", self.valid, self.build(f.item))
        op = "and" if isinstance(f, And) else "or"
        r = self.valid if op == "and" else 0
        for g in f.items:
            r = self.apply(op, r, self.build(g))
        return r

    def count(self, u):
        memo = {}

        def rec(n):
            if n in memo:
                return memo[n]
            var = self.node[n][0]
            if n <= 1:
                r = n
            else:
                r = 0
                for child in self.node[n][1:]:
                    r += rec(child) * (1 << (self.node[child][0] - var - 1))
            memo[n] = r
            return r
        return rec(u) * (1 << self.node[u][0])


def bdd_compare(dom, f_old, f_new):
    m = BDD(dom)
    a, b = m.build(f_old), m.build(f_new)
    return {"permissive_volume": m.count(m.apply("diff", b, a)),
            "restrictive_volume": m.count(m.apply("diff", a, b)), "nodes": len(m.node)}


# ---------------------------------------------------------------- Z3 over unfused attributes
def smt_compare(dom, f_old, f_new):
    import z3
    xs = [z3.Int(f"x{j}") for j in range(len(dom.paths))]
    bounds = z3.And(*[z3.And(x >= 0, x < s) for x, s in zip(xs, dom.sizes)]) if xs else z3.BoolVal(True)

    def enc(f):
        if isinstance(f, Const):
            return z3.BoolVal(f.val)
        if isinstance(f, (In, Str)):
            x = xs[dom.paths.index(f.path)]
            return z3.Or(*[x == i for i in sorted(atom_values(dom, f))]) if atom_values(dom, f) else z3.BoolVal(False)
        if isinstance(f, Same):
            xa, xb = xs[dom.paths.index(f.a)], xs[dom.paths.index(f.b)]
            return z3.Or(*[z3.And(xa == i, xb == j) for i, j in same_pairs(dom, f)])
        if isinstance(f, Not):
            return z3.Not(enc(f.item))
        return (z3.And if isinstance(f, And) else z3.Or)(*[enc(g) for g in f.items])

    a, b = enc(f_old), enc(f_new)

    def sat(c):
        s = z3.Solver()
        s.set("timeout", 120000)
        s.add(bounds, c)
        r = s.check()
        if r == z3.unknown:
            raise RuntimeError("z3 unknown")
        return r == z3.sat
    perm, restr = sat(z3.And(b, z3.Not(a))), sat(z3.And(a, z3.Not(b)))
    return {"permissive": perm, "restrictive": restr, "equivalent": not (perm or restr)}


# ---------------------------------------------------------------- dense evaluation
MAX_DENSE = 20_000_000


def dense_compare(dom, f_old, f_new):
    if dom.n_points > MAX_DENSE:
        return None
    shape = dom.sizes
    nd = len(shape)

    def axis(j, vec):
        s = [1] * nd
        s[j] = len(vec)
        return np.asarray(vec, bool).reshape(s)

    def ev(f):
        if isinstance(f, Const):
            return np.full(shape, f.val, bool)
        if isinstance(f, (In, Str)):
            j = dom.paths.index(f.path)
            ok = atom_values(dom, f)
            return np.broadcast_to(axis(j, [i in ok for i in range(shape[j])]), shape)
        if isinstance(f, Same):
            ja, jb = dom.paths.index(f.a), dom.paths.index(f.b)
            eq = np.zeros((shape[ja], shape[jb]), bool)
            for i, j in same_pairs(dom, f):
                eq[i, j] = True
            if ja > jb:
                ja, jb, eq = jb, ja, eq.T
            return np.broadcast_to(eq.reshape([shape[k] if k in (ja, jb) else 1 for k in range(nd)]), shape)
        if isinstance(f, Not):
            return ~ev(f.item)
        r = ev(f.items[0])
        for g in f.items[1:]:
            r = (r & ev(g)) if isinstance(f, And) else (r | ev(g))
        return r

    a, b = ev(f_old), ev(f_new)
    return {"permissive_volume": int((b & ~a).sum()), "restrictive_volume": int((a & ~b).sum())}

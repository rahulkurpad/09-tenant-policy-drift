"""Reduced ordered BDD baseline for the same question the graph engine answers.

Each attribute value index is written in binary, most significant bit first, with attributes in the engine order.
A rule is the conjunction of one value-set function per attribute, a policy decision is
``(OR of allow rules) AND NOT (OR of deny rules)``, and a change is dangerous when
``new AND NOT old AND (iso OR priv)`` is satisfiable. Codes beyond an attribute's domain size are never in any value
set, so they never satisfy a decision.

The module reads rules through ``Rule.masks()`` and the attribute sizes in ``domain.py`` (the same parser and domain
as every other gate). It builds the isolation and privilege sets from the spec and the domain constants, not with
the box algebra in ``drift.py``.
"""
from __future__ import annotations

from .domain import (ACTIONS, ATTR_SIZE, ATTRS, CROSS_MASK, ENVS, FULL, LOW_ROLES, PRIV_ACTIONS, PROD, ROLES,
                     RTYPES, SAME_MASK, TENANTS, mask_of)
from .ir import Policy, Spec

FALSE, TRUE = 0, 1
_BITS = {a: max(1, (n - 1).bit_length()) for a, n in ATTR_SIZE.items()}
_OFFSET = {}
_o = 0
for _a in ATTRS:
    _OFFSET[_a] = _o
    _o += _BITS[_a]
N_VARS = _o


class BDD:
    def __init__(self):
        self.node = [(N_VARS, 0, 0), (N_VARS, 1, 1)]
        self.unique = {}
        self.memo = {}
        self.sets = {}

    def mk(self, var, lo, hi):
        if lo == hi:
            return lo
        key = (var, lo, hi)
        n = self.unique.get(key)
        if n is None:
            n = len(self.node)
            self.node.append(key)
            self.unique[key] = n
        return n

    def apply(self, op, u, v):
        """op is 'and', 'or' or 'diff' (u AND NOT v)."""
        if op == "and":
            if u == FALSE or v == FALSE:
                return FALSE
            if u == TRUE:
                return v
            if v == TRUE or u == v:
                return u
        elif op == "or":
            if u == TRUE or v == TRUE:
                return TRUE
            if u == FALSE:
                return v
            if v == FALSE or u == v:
                return u
        else:
            if u == FALSE or v == TRUE or u == v:
                return FALSE
            if v == FALSE:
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

    def value_set(self, attr, mask):
        key = (attr, mask)
        r = self.sets.get(key)
        if r is not None:
            return r
        nb, off, size = _BITS[attr], _OFFSET[attr], ATTR_SIZE[attr]

        def rec(level, prefix):
            if level == nb:
                return TRUE if prefix < size and (mask >> prefix) & 1 else FALSE
            return self.mk(off + level, rec(level + 1, prefix << 1), rec(level + 1, (prefix << 1) | 1))

        r = self.sets[key] = rec(0, 0)
        return r

    def box(self, masks):
        r = TRUE
        for a, m in zip(reversed(ATTRS), reversed(masks)):
            r = self.apply("and", self.value_set(a, m), r)
        return r

    def decision(self, p: Policy):
        allow = deny = FALSE
        for r in p.rules:
            b = self.box(r.masks())
            if r.effect == "allow":
                allow = self.apply("or", allow, b)
            else:
                deny = self.apply("or", deny, b)
        return self.apply("diff", allow, deny)

    def danger(self, spec: Spec):
        shared = FALSE
        for s in spec.shares:
            m = {a: FULL[a] for a in ATTRS}
            m["tp"] = 1 << (TENANTS.index(s.src) * 8 + TENANTS.index(s.dst))
            m["action"] = mask_of(s.actions, ACTIONS)
            m["rtype"] = mask_of(s.rtypes, RTYPES)
            shared = self.apply("or", shared, self.box(tuple(m[a] for a in ATTRS)))
        cross = {a: FULL[a] for a in ATTRS}
        cross["tp"] = CROSS_MASK
        iso = self.apply("diff", self.box(tuple(cross[a] for a in ATTRS)), shared)
        pr = {a: FULL[a] for a in ATTRS}
        pr.update(tp=SAME_MASK, role=mask_of(LOW_ROLES, ROLES), action=mask_of(PRIV_ACTIONS, ACTIONS),
                  env=mask_of((PROD,), ENVS))
        priv = self.box(tuple(pr[a] for a in ATTRS))
        return iso, priv

    def count(self, u):
        """Number of satisfying assignments over the used code space (invalid codes never satisfy)."""
        memo = {}

        def rec(n):
            if n in memo:
                return memo[n]
            var, lo, hi = self.node[n]
            if n <= 1:
                r = n
            else:
                r = 0
                for child in (lo, hi):
                    cv = self.node[child][0]
                    r += rec(child) * (1 << (cv - var - 1))
            memo[n] = r
            return r

        return rec(u) * (1 << self.node[u][0])


def compare(old: Policy, new: Policy, spec: Spec) -> dict:
    """Exact comparison: permissive volumes in the isolation and privilege sets and the dangerous flag."""
    m = BDD()
    a, b = m.decision(old), m.decision(new)
    iso, priv = m.danger(spec)
    perm = m.apply("diff", b, a)
    pi, pp = m.apply("and", perm, iso), m.apply("and", perm, priv)
    return {"permissive_volume": m.count(perm), "iso_volume": m.count(pi), "priv_volume": m.count(pp),
            "dangerous": m.apply("or", pi, pp) != FALSE}


def dangerous(old: Policy, new: Policy, spec: Spec) -> bool:
    m = BDD()
    a, b = m.decision(old), m.decision(new)
    iso, priv = m.danger(spec)
    perm = m.apply("diff", b, a)
    return m.apply("and", perm, m.apply("or", iso, priv)) != FALSE

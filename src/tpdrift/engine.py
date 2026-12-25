"""Policy graph and exact semantic differencing by recursive attribute refinement.

The graph has rule nodes and hash-consed atom nodes (attribute, value-set). Two policies are
compared by refining the value domain of one attribute at a time along the atom nodes that are
still reachable, and by pruning every sub-region in which both policies retain the same set of
rule nodes. A region where both decisions are constant is emitted as a cell only if they differ.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .domain import ATTRS, FULL_VEC
from .ir import Policy, Rule, rule_text

NA = len(ATTRS)


@dataclass(frozen=True)
class RuleNode:
    rid: int
    allow: bool
    masks: tuple
    tf: tuple                  # tf[k]: attributes k.. are all wildcards
    text: str
    sig: tuple = field(compare=False, default=())


class Interner:
    def __init__(self):
        self.ids = {}

    def rid(self, sig) -> int:
        return self.ids.setdefault(sig, len(self.ids))


class PolicyGraph:
    def __init__(self, policy: Policy, interner: Interner):
        self.rules = []
        seen = set()
        for r in policy.rules:
            s = r.sig()
            if s in seen:
                continue
            seen.add(s)
            m = s[1]
            tf = tuple(all(m[j] == FULL_VEC[j] for j in range(k, NA)) for k in range(NA + 1))
            self.rules.append(RuleNode(interner.rid(s), r.effect == "allow", m, tf, rule_text(r), s))
        self.rids = frozenset(n.rid for n in self.rules)
        self.atom_nodes = {(j, n.masks[j]) for n in self.rules for j in range(NA)
                           if n.masks[j] != FULL_VEC[j]}

    @property
    def n_edges(self) -> int:
        return sum(1 for n in self.rules for j in range(NA) if n.masks[j] != FULL_VEC[j])


@dataclass
class Cell:
    masks: tuple
    old_allow: bool
    new_allow: bool
    k: int                      # attributes before k were refined; the rest are wildcards
    old_rules: tuple
    new_rules: tuple

    @property
    def volume(self) -> int:
        v = 1
        for m in self.masks:
            v *= m.bit_count()
        return v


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


def diff_cells(old: PolicyGraph, new: PolicyGraph) -> list:
    cells = []
    if old.rids == new.rids:
        return cells

    def rec(k, A, B, cell):
        if frozenset(r.rid for r in A) == frozenset(r.rid for r in B):
            return
        da, db = _const(A, k), _const(B, k)
        if da is not None and db is not None:
            if da != db:
                cells.append(Cell(cell + FULL_VEC[k:], da, db, k, tuple(A), tuple(B)))
            return
        assert k < NA, "at k == NA every rule is a wildcard, so _const must be decisive"
        parts = [FULL_VEC[k]]
        seen = set()
        for r in A:
            m = r.masks[k]
            if m != FULL_VEC[k] and m not in seen:
                seen.add(m)
                parts = _refine(parts, m)
        for r in B:
            m = r.masks[k]
            if m != FULL_VEC[k] and m not in seen:
                seen.add(m)
                parts = _refine(parts, m)
        for part in parts:
            rec(k + 1, [r for r in A if r.masks[k] & part], [r for r in B if r.masks[k] & part],
                cell + (part,))

    rec(0, list(old.rules), list(new.rules), ())
    return cells


def allowed_cells(g: PolicyGraph, empty: PolicyGraph) -> list:
    """Cells where the policy allows (compared against the empty, deny-all policy)."""
    return diff_cells(empty, g)

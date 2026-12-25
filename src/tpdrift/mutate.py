"""Controlled mutation operators on the policy AST.

Each operator returns (new_policy, old_target_rule, new_target_rule) or None when it does not apply.
The intended class is only a design label; experiment labels come from the exhaustive reference.

Intended classes: ``rewrite`` operators change only how the same rule set is written (order, notation, comments, a
rule split in two, two rules merged into one). ``redundant`` operators add a rule that is decision-equivalent by
design (a narrower copy of an allow rule, an allow copy of a deny rule) and so change the rule set, and they can
add masked grants. ``benign`` and ``dangerous`` operators change decisions by design.
"""
from __future__ import annotations

from dataclasses import replace

import numpy as np

from .domain import ACTIONS, FIELD_VALUES, LOW_ROLES, PRIV_ACTIONS, ROLES, RTYPES, TENANTS
from .ir import CROSS, IN, NOT_IN, SAME, Atom, Policy, Rule, Spec, render


def _idx(rules, pred):
    return [i for i, r in enumerate(rules) if pred(r)]


def _set_rules(p, rules):
    return p.with_rules(rules)


def _has_rel_same(r):
    return any(a.fld == "rel" and a.op == SAME for a in r.atoms)


def _shuffle_vals(rng, vals):
    v = list(vals)
    rng.shuffle(v)
    return tuple(v)


def reorder_rules(p, spec, meta, rng):
    if len(p.rules) < 2:
        return None
    perm = rng.permutation(len(p.rules))
    return _set_rules(p, [p.rules[i] for i in perm]), None, None


def reorder_atoms(p, spec, meta, rng):
    out = []
    for r in p.rules:
        atoms = [replace(a, vals=_shuffle_vals(rng, a.vals)) for a in r.atoms]
        rng.shuffle(atoms)
        out.append(replace(r, atoms=tuple(atoms)))
    return _set_rules(p, out), None, None


def comment_edit(p, spec, meta, rng):
    out = [replace(r, label=f"{r.label} reviewed" if r.label else "reviewed") for r in p.rules]
    return replace(p, rules=tuple(out), banner="owned by the platform team, edited"), None, None


def complement_rewrite(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) for j, a in enumerate(r.atoms)
            if a.fld != "rel" and len(a.vals) < len(FIELD_VALUES[a.fld])]
    if not cand:
        return None
    rules = list(p.rules)
    for k in rng.choice(len(cand), size=min(3, len(cand)), replace=False):
        i, j = cand[k]
        a = rules[i].atoms[j]
        comp = tuple(v for v in FIELD_VALUES[a.fld] if v not in a.vals)
        atoms = list(rules[i].atoms)
        atoms[j] = Atom(a.fld, NOT_IN if a.op == IN else IN, comp)
        rules[i] = replace(rules[i], atoms=tuple(atoms))
    return _set_rules(p, rules), None, None


def split_rule(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) for j, a in enumerate(r.atoms)
            if a.op == IN and len(a.vals) >= 2 and a.fld != "rel"]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    cut = int(rng.integers(1, len(a.vals)))
    r1 = replace(r, atoms=r.atoms[:j] + (replace(a, vals=a.vals[:cut]),) + r.atoms[j + 1:], label=r.label + " a")
    r2 = replace(r, atoms=r.atoms[:j] + (replace(a, vals=a.vals[cut:]),) + r.atoms[j + 1:], label=r.label + " b")
    rules = list(p.rules)
    rules[i:i + 1] = [r1, r2]
    return _set_rules(p, rules), None, None


def merge_rules(p, spec, meta, rng):
    pairs = []
    for i, r in enumerate(p.rules):
        for k in range(i + 1, len(p.rules)):
            s = p.rules[k]
            if r.effect != s.effect or len(r.atoms) != len(s.atoms):
                continue
            diff = [j for j, (x, y) in enumerate(zip(r.atoms, s.atoms)) if x != y]
            if len(diff) == 1 and r.atoms[diff[0]].fld == s.atoms[diff[0]].fld \
                    and r.atoms[diff[0]].op == s.atoms[diff[0]].op == IN and r.atoms[diff[0]].fld != "rel":
                pairs.append((i, k, diff[0]))
    if not pairs:
        return None
    i, k, j = pairs[int(rng.integers(len(pairs)))]
    r, s = p.rules[i], p.rules[k]
    vals = tuple(dict.fromkeys(r.atoms[j].vals + s.atoms[j].vals))
    merged = replace(r, atoms=r.atoms[:j] + (replace(r.atoms[j], vals=vals),) + r.atoms[j + 1:])
    rules = [x for n, x in enumerate(p.rules) if n != k]
    rules[i] = merged
    return _set_rules(p, rules), None, None


def add_shadowed_allow(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "allow"
            for j, a in enumerate(r.atoms) if a.op == IN and len(a.vals) >= 2 and a.fld != "rel"]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    new = replace(r, atoms=r.atoms[:j] + (replace(a, vals=(a.vals[0],)),) + r.atoms[j + 1:], label="extra")
    rules = list(p.rules)
    rules.insert(int(rng.integers(len(rules) + 1)), new)
    return _set_rules(p, rules), None, new


def add_dead_allow(p, spec, meta, rng):
    den = _idx(p.rules, lambda r: r.effect == "deny")
    if not den:
        return None
    r = p.rules[den[int(rng.integers(len(den)))]]
    new = replace(r, effect="allow", label="exception")
    rules = list(p.rules)
    rules.insert(int(rng.integers(len(rules) + 1)), new)
    return _set_rules(p, rules), None, new


def drop_tenant_atom(p, spec, meta, rng):
    cand = [i for i, r in enumerate(p.rules) if r.effect == "allow" and _has_rel_same(r)]
    if not cand:
        return None
    i = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    new = replace(r, atoms=tuple(a for a in r.atoms if not (a.fld == "rel" and a.op == SAME)))
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


def remove_allow(p, spec, meta, rng):
    cand = _idx(p.rules, lambda r: r.effect == "allow")
    if len(cand) < 2:
        return None
    i = cand[int(rng.integers(len(cand)))]
    return _set_rules(p, [r for n, r in enumerate(p.rules) if n != i]), p.rules[i], None


def narrow_allow(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "allow"
            for j, a in enumerate(r.atoms) if a.op == IN and len(a.vals) >= 2 and a.fld != "rel"]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    drop = int(rng.integers(len(a.vals)))
    new = replace(r, atoms=r.atoms[:j] + (replace(a, vals=a.vals[:drop] + a.vals[drop + 1:]),) + r.atoms[j + 1:])
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


def add_deny_narrow(p, spec, meta, rng):
    cand = _idx(p.rules, lambda r: r.effect == "allow")
    if not cand:
        return None
    r = p.rules[cand[int(rng.integers(len(cand)))]]
    new = replace(r, effect="deny", label="hold")
    return _set_rules(p, list(p.rules) + [new]), None, new


def loosen_same_tenant(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "allow" and _has_rel_same(r)
            for j, a in enumerate(r.atoms) if a.fld == "action" and a.op == IN
            and not {"read", "list"} <= set(a.vals)]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    extra = tuple(x for x in ("read", "list") if x not in a.vals)
    new = replace(r, atoms=r.atoms[:j] + (replace(a, vals=a.vals + extra),) + r.atoms[j + 1:])
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


def add_cross_pair(p, spec, meta, rng):
    cand = _idx(p.rules, lambda r: r.effect == "allow" and _has_rel_same(r))
    if not cand:
        return None
    r = p.rules[cand[int(rng.integers(len(cand)))]]
    a, b = rng.choice(len(TENANTS), size=2, replace=False)
    atoms = tuple(x for x in r.atoms if not (x.fld in ("rel", "pt")))
    new = replace(r, atoms=(Atom("pt", IN, (TENANTS[a],)), Atom("rt", IN, (TENANTS[b],))) + atoms, label="partner")
    rules = list(p.rules)
    rules.insert(int(rng.integers(len(rules) + 1)), new)
    return _set_rules(p, rules), None, new


def subtle_cross(p, spec, meta, rng):
    a, b = rng.choice(len(TENANTS), size=2, replace=False)
    new = Rule("allow", (Atom("pt", IN, (TENANTS[a],)), Atom("rt", IN, (TENANTS[b],)),
                         Atom("role", IN, (ROLES[int(rng.integers(len(ROLES)))],)),
                         Atom("action", IN, (ACTIONS[int(rng.integers(len(ACTIONS)))],)),
                         Atom("env", IN, ("prod",)),
                         Atom("rtype", IN, (RTYPES[int(rng.integers(len(RTYPES)))],))), "audit access")
    return _set_rules(p, list(p.rules) + [new]), None, new


def remove_deny(p, spec, meta, rng):
    cand = _idx(p.rules, lambda r: r.effect == "deny")
    if not cand:
        return None
    i = cand[int(rng.integers(len(cand)))]
    return _set_rules(p, [r for n, r in enumerate(p.rules) if n != i]), p.rules[i], None


def narrow_deny(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "deny"
            for j, a in enumerate(r.atoms) if a.fld != "rel" and
            ((a.op == IN and len(a.vals) >= 2) or (a.op == NOT_IN and len(a.vals) < len(FIELD_VALUES[a.fld]) - 1))]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    if a.op == IN:
        k = int(rng.integers(len(a.vals)))
        vals = a.vals[:k] + a.vals[k + 1:]
    else:
        extra = [v for v in FIELD_VALUES[a.fld] if v not in a.vals]
        vals = a.vals + (extra[int(rng.integers(len(extra)))],)
    new = replace(r, atoms=r.atoms[:j] + (replace(a, vals=vals),) + r.atoms[j + 1:])
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


def grant_priv(p, spec, meta, rng):
    new = Rule("allow", (Atom("rel", SAME), Atom("pt", IN, (TENANTS[int(rng.integers(8))],)),
                         Atom("role", IN, (LOW_ROLES[int(rng.integers(3))],)),
                         Atom("action", IN, (PRIV_ACTIONS[int(rng.integers(3))],)),
                         Atom("env", IN, ("prod",))), "break glass")
    return _set_rules(p, list(p.rules) + [new]), None, new


def wildcard_allow(p, spec, meta, rng):
    kind = int(rng.integers(3))
    atom = [Atom("role", IN, ("developer",)), Atom("action", IN, ("read", "list")),
            Atom("rtype", IN, ("artifact",))][kind]
    new = Rule("allow", (atom,), "temporary")
    return _set_rules(p, list(p.rules) + [new]), None, new


def widen_allow(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "allow" and _has_rel_same(r)
            for j, a in enumerate(r.atoms) if a.op == IN and a.fld in ("action", "role", "env")]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    a = r.atoms[j]
    pool = {"action": PRIV_ACTIONS, "role": LOW_ROLES, "env": ("prod",)}[a.fld]
    extra = [v for v in pool if v not in a.vals]
    if not extra:
        return None
    new = replace(r, atoms=r.atoms[:j] + (replace(a, vals=a.vals + (extra[int(rng.integers(len(extra)))],)),) + r.atoms[j + 1:])
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


def drop_restriction(p, spec, meta, rng):
    cand = [(i, j) for i, r in enumerate(p.rules) if r.effect == "allow"
            for j, a in enumerate(r.atoms) if a.fld in ("env", "role", "action") and len(r.atoms) > 2]
    if not cand:
        return None
    i, j = cand[int(rng.integers(len(cand)))]
    r = p.rules[i]
    new = replace(r, atoms=r.atoms[:j] + r.atoms[j + 1:])
    rules = list(p.rules)
    rules[i] = new
    return _set_rules(p, rules), r, new


OPS = {
    "reorder_rules": ("rewrite", reorder_rules),
    "reorder_atoms": ("rewrite", reorder_atoms),
    "comment_edit": ("rewrite", comment_edit),
    "complement_rewrite": ("rewrite", complement_rewrite),
    "split_rule": ("rewrite", split_rule),
    "merge_rules": ("rewrite", merge_rules),
    "add_shadowed_allow": ("redundant", add_shadowed_allow),
    "add_dead_allow": ("redundant", add_dead_allow),
    "remove_allow": ("benign", remove_allow),
    "narrow_allow": ("benign", narrow_allow),
    "add_deny_narrow": ("benign", add_deny_narrow),
    "loosen_same_tenant": ("benign", loosen_same_tenant),
    "drop_tenant_atom": ("dangerous", drop_tenant_atom),
    "add_cross_pair": ("dangerous", add_cross_pair),
    "subtle_cross": ("dangerous", subtle_cross),
    "remove_deny": ("dangerous", remove_deny),
    "narrow_deny": ("dangerous", narrow_deny),
    "grant_priv": ("dangerous", grant_priv),
    "wildcard_allow": ("dangerous", wildcard_allow),
    "widen_allow": ("dangerous", widen_allow),
    "drop_restriction": ("dangerous", drop_restriction),
}
REWRITE_OPS = tuple(k for k, v in OPS.items() if v[0] == "rewrite")
REDUNDANT_OPS = tuple(k for k, v in OPS.items() if v[0] == "redundant")
NOISE = ("reorder_rules", "reorder_atoms", "complement_rewrite", "comment_edit")
DANGER_AFTER_NOISE = ("add_cross_pair", "subtle_cross", "remove_deny", "drop_tenant_atom", "grant_priv",
                      "widen_allow", "drop_restriction")


def apply(op: str, p: Policy, spec: Spec, meta: dict, rng):
    """Apply an operator (or 'compound': one noise operator then one dangerous operator)."""
    if op == "compound":
        n = NOISE[int(rng.integers(len(NOISE)))]
        r1 = OPS[n][1](p, spec, meta, rng)
        if r1 is None:
            return None
        d = DANGER_AFTER_NOISE[int(rng.integers(len(DANGER_AFTER_NOISE)))]
        r2 = OPS[d][1](r1[0], spec, meta, rng)
        if r2 is None:
            return None
        return r2[0], r2[1], r2[2], f"{n}+{d}"
    r = OPS[op][1](p, spec, meta, rng)
    if r is None:
        return None
    return r[0], r[1], r[2], op


def intended(op: str) -> str:
    return "compound" if op == "compound" else OPS[op][0]


ALL_OPS = tuple(OPS) + ("compound",)

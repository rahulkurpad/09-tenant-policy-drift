"""Synthetic multi-tenant delivery policies in a Rego-style subset, with a declared isolation spec."""
from __future__ import annotations

import numpy as np

from .domain import ACTIONS, ENVS, LOW_ROLES, PRIV_ACTIONS, ROLES, RTYPES, TENANTS, ZONES
from .ir import IN, NOT_IN, SAME, CROSS, Atom, Policy, Rule, Share, Spec

POOL = {
    "viewer": ("read", "list"),
    "developer": ("read", "list", "deploy", "rollback", "config_write"),
    "ci_bot": ("read", "deploy", "rollback"),
    "operator": ("read", "list", "deploy", "rollback", "config_write", "secret_read", "delete"),
    "tenant_admin": ("read", "list", "deploy", "rollback", "config_write", "secret_read", "delete"),
    "platform_admin": ACTIONS,
}
SIZES = {"small": 12, "medium": 40, "large": 120}


def _subset(rng, universe, lo, hi):
    k = int(rng.integers(lo, min(hi, len(universe)) + 1))
    idx = sorted(rng.choice(len(universe), size=k, replace=False))
    return tuple(universe[i] for i in idx)


def _grant(rng, label):
    while True:
        roles = _subset(rng, ROLES, 1, 2)
        pool = set(POOL[roles[0]])
        for r in roles[1:]:
            pool &= set(POOL[r])
        if pool:
            break
    pool = [a for a in ACTIONS if a in pool]
    atoms = [Atom("rel", SAME)]
    tenants = None
    if rng.random() < 0.45:
        tenants = _subset(rng, TENANTS, 1, 4)
        atoms.append(Atom("pt", IN, tenants))
    atoms.append(Atom("role", IN, roles))
    atoms.append(Atom("action", IN, _subset(rng, pool, 1, min(4, len(pool)))))
    atoms.append(Atom("env", IN, _subset(rng, ENVS, 1, 3)))
    if rng.random() < 0.6:
        atoms.append(Atom("rtype", IN, _subset(rng, RTYPES, 1, 3)))
    if rng.random() < 0.3:
        atoms.append(Atom("zone", IN, _subset(rng, ZONES, 1, 2)))
    return atoms, tenants, label


def generate(seed: int, n_grants: int):
    """Return (policy, spec, meta). The base policy never leaks across tenants outside its spec."""
    rng = np.random.default_rng([seed, 9, n_grants])
    rules = []
    gi = 0
    while len([r for r in rules if r.label.startswith("grant")]) < n_grants:
        atoms, tenants, _ = _grant(rng, "")
        if tenants and len(tenants) > 1 and rng.random() < 0.3:
            for t in tenants:
                a2 = [Atom("pt", IN, (t,)) if a.fld == "pt" else a for a in atoms]
                gi += 1
                rules.append(Rule("allow", tuple(a2), f"grant-{gi}"))
        else:
            gi += 1
            rules.append(Rule("allow", tuple(atoms), f"grant-{gi}"))
    priv_deny = bool(rng.random() < 0.6)
    backstop = bool(rng.random() < 0.5)
    if priv_deny and rng.random() < 0.6:
        for _ in range(int(rng.integers(1, 3))):
            gi += 1
            rules.append(Rule("allow", (Atom("rel", SAME), Atom("role", IN, _subset(rng, LOW_ROLES, 1, 2)),
                                        Atom("env", IN, ("prod",) + _subset(rng, ("dev", "stage"), 0, 1))),
                              f"grant-{gi}"))
    if backstop and rng.random() < 0.5:
        for _ in range(int(rng.integers(1, 3))):
            gi += 1
            rules.append(Rule("allow", (Atom("role", IN, ("developer", "operator")),
                                        Atom("action", IN, _subset(rng, ("read", "list", "deploy"), 1, 2)),
                                        Atom("env", IN, _subset(rng, ENVS, 1, 3))), f"grant-{gi}"))
    shares = []
    pairs = set()
    for _ in range(int(rng.integers(0, 4))):
        s, d = rng.choice(len(TENANTS), size=2, replace=False)
        if (s, d) in pairs:
            continue
        pairs.add((s, d))
        sh = Share(TENANTS[s], TENANTS[d], _subset(rng, ("read", "list"), 1, 2),
                   ("artifact",) if rng.random() < 0.6 else ("artifact", "config"))
        shares.append(sh)
        rules.append(Rule("allow", (Atom("pt", IN, (sh.src,)), Atom("rt", IN, (sh.dst,)),
                                    Atom("role", IN, ("developer", "ci_bot", "operator")),
                                    Atom("action", IN, sh.actions), Atom("rtype", IN, sh.rtypes)),
                          f"share-{len(shares)}"))
    spec = Spec(tuple(shares))
    gj = 0

    def guard(atoms):
        nonlocal gj
        gj += 1
        rules.append(Rule("deny", tuple(atoms), f"guard-{gj}"))

    if priv_deny:
        guard([Atom("role", IN, LOW_ROLES), Atom("action", IN, PRIV_ACTIONS), Atom("env", IN, ("prod",))])
    if rng.random() < 0.5:
        guard([Atom("env", IN, ("prod",)), Atom("action", IN, ("delete",)),
               Atom("role", NOT_IN, ("tenant_admin", "platform_admin"))])
    if rng.random() < 0.3:
        guard([Atom("pt", IN, (TENANTS[int(rng.integers(8))],))])
    if backstop:
        srcs = sorted({s.src for s in shares})
        guard([Atom("rel", CROSS)] + ([Atom("pt", NOT_IN, tuple(srcs))] if srcs else []))
        for src in srcs:
            dsts = tuple(sorted({s.dst for s in shares if s.src == src}))
            guard([Atom("rel", CROSS), Atom("pt", IN, (src,)), Atom("rt", NOT_IN, dsts)])
        for s in shares:
            guard([Atom("pt", IN, (s.src,)), Atom("rt", IN, (s.dst,)), Atom("action", NOT_IN, s.actions)])
            guard([Atom("pt", IN, (s.src,)), Atom("rt", IN, (s.dst,)), Atom("rtype", NOT_IN, s.rtypes)])
    meta = {"seed": seed, "n_grants": n_grants, "priv_deny": priv_deny, "backstop": backstop,
            "n_shares": len(shares)}
    return Policy(tuple(rules), "managed by delivery-platform team"), spec, meta

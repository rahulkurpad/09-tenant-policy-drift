"""SMT baseline (Z3) for the same question the graph engine answers.

Unlike the graph engine, the BDD and the dense reference, this encoding does not use the fused tenant attribute or
``Rule.masks()``. A request is seven bounded integers (principal tenant, resource tenant, action, role, environment,
resource type, zone), an atom is a disjunction of equalities or its negation, the relation atom compares the two
tenant integers, and a change is dangerous when the formula
``new AND NOT old AND (isolation OR privilege)`` is satisfiable. The isolation and privilege sets are written
here from the spec and the domain tuples. The module shares the parser, the AST and the value lists in ``domain.py``
with every other gate.
"""
from __future__ import annotations

import z3

from .domain import ACTIONS, ENVS, FIELDS, FIELD_VALUES, LOW_ROLES, PRIV_ACTIONS, PROD, ROLES, RTYPES, TENANTS
from .ir import CROSS, IN, NOT_IN, SAME, Policy, Spec

_VARS = {f: z3.Int(f"x_{f}") for f in FIELDS}


def _domain():
    return z3.And(*[z3.And(_VARS[f] >= 0, _VARS[f] < len(FIELD_VALUES[f])) for f in FIELDS])


def _atom(a):
    if a.fld == "rel":
        return _VARS["pt"] == _VARS["rt"] if a.op == SAME else _VARS["pt"] != _VARS["rt"]
    member = z3.Or(*[_VARS[a.fld] == FIELD_VALUES[a.fld].index(v) for v in a.vals])
    return member if a.op == IN else z3.Not(member)


def _matches(p: Policy, effect: str):
    rs = [z3.And(*[_atom(a) for a in r.atoms]) if r.atoms else z3.BoolVal(True)
          for r in p.rules if r.effect == effect]
    return z3.Or(*rs) if rs else z3.BoolVal(False)


def decision(p: Policy):
    return z3.And(_matches(p, "allow"), z3.Not(_matches(p, "deny")))


def isolation_set(spec: Spec):
    shared = [z3.And(_VARS["pt"] == TENANTS.index(s.src), _VARS["rt"] == TENANTS.index(s.dst),
                     z3.Or(*[_VARS["action"] == ACTIONS.index(x) for x in s.actions]),
                     z3.Or(*[_VARS["rtype"] == RTYPES.index(x) for x in s.rtypes]))
              for s in spec.shares]
    cross = _VARS["pt"] != _VARS["rt"]
    return z3.And(cross, z3.Not(z3.Or(*shared))) if shared else cross


def privilege_set():
    return z3.And(_VARS["pt"] == _VARS["rt"],
                  z3.Or(*[_VARS["role"] == ROLES.index(x) for x in LOW_ROLES]),
                  z3.Or(*[_VARS["action"] == ACTIONS.index(x) for x in PRIV_ACTIONS]),
                  _VARS["env"] == ENVS.index(PROD))


def _sat(*constraints) -> bool:
    s = z3.Solver()
    s.add(_domain(), *constraints)
    r = s.check()
    if r == z3.unknown:
        raise RuntimeError("z3 returned unknown")
    return r == z3.sat


def dangerous(old: Policy, new: Policy, spec: Spec) -> bool:
    return _sat(decision(new), z3.Not(decision(old)), z3.Or(isolation_set(spec), privilege_set()))


def equivalent(old: Policy, new: Policy) -> bool:
    return not _sat(decision(new) != decision(old))


def latent_exposure(old: Policy, new: Policy, spec: Spec) -> bool:
    """A new allow rule reaches the danger sets where no old allow rule did (deny rules ignored)."""
    return _sat(_matches(new, "allow"), z3.Not(_matches(old, "allow")),
                z3.Or(isolation_set(spec), privilege_set()))


def witness(old: Policy, new: Policy, spec: Spec):
    s = z3.Solver()
    s.add(_domain(), decision(new), z3.Not(decision(old)), z3.Or(isolation_set(spec), privilege_set()))
    if s.check() != z3.sat:
        return None
    m = s.model()
    return {f: FIELD_VALUES[f][m.eval(_VARS[f], model_completion=True).as_long()] for f in FIELDS}

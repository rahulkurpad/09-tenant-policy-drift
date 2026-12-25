"""Separately implemented exhaustive reference: dense evaluation over all 138,240 requests with NumPy.

It shares no code with the bitmask engine. It does share the parser (``ir.parse`` and the AST), the attribute
domains in ``domain.py`` and the definition of the isolation and privilege sets, so agreement with it is a check of
the engine, not of those shared parts. It reads atoms by value name, builds one boolean array per rule, and applies
deny-overrides with default deny. Labels in the experiments come from here.

``exposure_volume`` counts requests in the isolation or privilege set that some new allow rule matches and no old
allow rule matched. In a change that is not dangerous every such request is still blocked by a deny rule in the new
policy (a masked permissive grant). ``latent`` marks those changes.
"""
from __future__ import annotations

import numpy as np

from .domain import ACTIONS, ENVS, FIELDS, FIELD_VALUES, LOW_ROLES, PRIV_ACTIONS, PROD
from .ir import Policy, Spec

_SHAPE = tuple(len(FIELD_VALUES[f]) for f in FIELDS)
_AXIS = {f: i for i, f in enumerate(FIELDS)}
_IDX = {f: np.arange(len(FIELD_VALUES[f])) for f in FIELDS}


def _bcast(f: str, vec: np.ndarray) -> np.ndarray:
    shape = [1] * len(FIELDS)
    shape[_AXIS[f]] = len(vec)
    return vec.reshape(shape)


def _atom_array(a) -> np.ndarray:
    if a.fld == "rel":
        eq = _bcast("pt", _IDX["pt"]) == _bcast("rt", _IDX["rt"])
        return eq if a.op == "same" else ~eq
    ids = [FIELD_VALUES[a.fld].index(v) for v in a.vals]
    vec = np.isin(_IDX[a.fld], ids)
    if a.op == "not_in":
        vec = ~vec
    return _bcast(a.fld, vec)


def _match_arrays(p: Policy):
    allow = np.zeros(_SHAPE, bool)
    deny = np.zeros(_SHAPE, bool)
    for r in p.rules:
        m = np.ones(_SHAPE, bool)
        for a in r.atoms:
            m = m & _atom_array(a)
        if r.effect == "allow":
            allow |= m
        else:
            deny |= m
    return allow, deny


def decisions(p: Policy) -> np.ndarray:
    allow, deny = _match_arrays(p)
    return allow & ~deny


def allow_matches(p: Policy) -> np.ndarray:
    """Requests matched by some allow rule, ignoring every deny rule."""
    return _match_arrays(p)[0]


def danger_arrays(spec: Spec):
    pt, rt = _bcast("pt", _IDX["pt"]), _bcast("rt", _IDX["rt"])
    act, role, env = _bcast("action", _IDX["action"]), _bcast("role", _IDX["role"]), _bcast("env", _IDX["env"])
    rtype = _bcast("rtype", _IDX["rtype"])
    shared = np.zeros(_SHAPE, bool)
    for s in spec.shares:
        shared |= ((pt == FIELD_VALUES["pt"].index(s.src)) & (rt == FIELD_VALUES["rt"].index(s.dst))
                   & np.isin(act, [ACTIONS.index(x) for x in s.actions])
                   & np.isin(rtype, [FIELD_VALUES["rtype"].index(x) for x in s.rtypes]))
    iso = np.broadcast_to(pt != rt, _SHAPE) & ~shared
    priv = (np.broadcast_to(pt == rt, _SHAPE)
            & np.isin(role, [FIELD_VALUES["role"].index(x) for x in LOW_ROLES])
            & np.isin(act, [ACTIONS.index(x) for x in PRIV_ACTIONS])
            & (env == ENVS.index(PROD)))
    return iso, priv


def compare(old: Policy, new: Policy, spec: Spec) -> dict:
    a, b = decisions(old), decisions(new)
    iso, priv = danger_arrays(spec)
    perm = b & ~a
    expo = allow_matches(new) & ~allow_matches(old) & (iso | priv)
    dangerous = bool((perm & (iso | priv)).any())
    return {
        "equivalent": bool((a == b).all()),
        "permissive_volume": int(perm.sum()),
        "restrictive_volume": int((a & ~b).sum()),
        "iso_volume": int((perm & iso).sum()),
        "priv_volume": int((perm & priv).sum()),
        "dangerous": dangerous,
        "isolation_leak": bool((perm & iso).any()),
        "exposure_volume": int(expo.sum()),
        "latent": bool(expo.any()) and not dangerous,
    }


def absolute(p: Policy, spec: Spec) -> dict:
    d = decisions(p)
    iso, priv = danger_arrays(spec)
    return {"allowed": int(d.sum()), "iso_volume": int((d & iso).sum()), "priv_volume": int((d & priv).sum())}

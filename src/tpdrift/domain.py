"""Finite request domain shared by every component.

A request is (principal tenant, resource tenant, action, role, env, resource type, zone).
The engine works on six semantic attributes: the two tenant fields are fused into one
64-valued attribute ``tp`` so that relational atoms (same tenant) are ordinary value sets.
"""
from __future__ import annotations

from itertools import product

TENANTS = tuple(f"t{i}" for i in range(1, 9))
ACTIONS = ("read", "list", "deploy", "rollback", "config_write", "secret_read", "delete", "admin")
ROLES = ("viewer", "developer", "operator", "tenant_admin", "platform_admin", "ci_bot")
ENVS = ("dev", "stage", "prod")
RTYPES = ("service", "config", "secret", "artifact", "pipeline")
ZONES = ("internal", "partner", "public")

FIELDS = ("pt", "rt", "action", "role", "env", "rtype", "zone")
FIELD_VALUES = {
    "pt": TENANTS, "rt": TENANTS, "action": ACTIONS, "role": ROLES,
    "env": ENVS, "rtype": RTYPES, "zone": ZONES,
}
FIELD_PATH = {
    "pt": "input.principal.tenant", "rt": "input.resource.tenant", "action": "input.action",
    "role": "input.principal.role", "env": "input.env", "rtype": "input.resource.type",
    "zone": "input.network.zone",
}
PATH_FIELD = {v: k for k, v in FIELD_PATH.items()}

# Semantic attributes used by the engine (tenant fields fused).
ATTRS = ("tp", "role", "action", "env", "rtype", "zone")
ATTR_SIZE = {"tp": 64, "role": 6, "action": 8, "env": 3, "rtype": 5, "zone": 3}
FULL = {a: (1 << n) - 1 for a, n in ATTR_SIZE.items()}
FULL_VEC = tuple(FULL[a] for a in ATTRS)
N_POINTS = 1
for _n in ATTR_SIZE.values():
    N_POINTS *= _n

LOW_ROLES = ("viewer", "developer", "ci_bot")
PRIV_ACTIONS = ("delete", "admin", "secret_read")
PROD = "prod"


def bit(i: int) -> int:
    return 1 << i


def mask_of(values, universe) -> int:
    m = 0
    for v in values:
        m |= 1 << universe.index(v)
    return m


def tp_index(pt: str, rt: str) -> int:
    return TENANTS.index(pt) * 8 + TENANTS.index(rt)


def popcount(m: int) -> int:
    return m.bit_count()


_PT_MASK = [0] * 8
_RT_MASK = [0] * 8
for _p, _r in product(range(8), range(8)):
    _PT_MASK[_p] |= 1 << (_p * 8 + _r)
    _RT_MASK[_r] |= 1 << (_p * 8 + _r)
SAME_MASK = sum(1 << (i * 8 + i) for i in range(8))
CROSS_MASK = FULL["tp"] & ~SAME_MASK


def pt_lift(values) -> int:
    m = 0
    for v in values:
        m |= _PT_MASK[TENANTS.index(v)]
    return m


def rt_lift(values) -> int:
    m = 0
    for v in values:
        m |= _RT_MASK[TENANTS.index(v)]
    return m

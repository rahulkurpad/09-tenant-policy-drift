"""Dangerous-drift classification, tenant-isolation checks and explanations on top of the engine."""
from __future__ import annotations

from dataclasses import dataclass, field

from .domain import (N_POINTS, ACTIONS, ATTRS, CROSS_MASK, ENVS, FULL, FULL_VEC, LOW_ROLES, PRIV_ACTIONS,
                     PROD, ROLES, RTYPES, SAME_MASK, TENANTS, ZONES, mask_of)
from .engine import Cell, Interner, PolicyGraph, diff_cells
from .ir import Policy, Spec

_AIDX = {a: i for i, a in enumerate(ATTRS)}
_VALUES = {"role": ROLES, "action": ACTIONS, "env": ENVS, "rtype": RTYPES, "zone": ZONES}


def box_inter(a, b):
    return tuple(x & y for x, y in zip(a, b))


def box_vol(b) -> int:
    v = 1
    for m in b:
        v *= m.bit_count()
    return v


def box_sub(a, b) -> list:
    if box_vol(box_inter(a, b)) == 0:
        return [a]
    out, cur = [], list(a)
    for i in range(len(a)):
        rest = cur[i] & ~b[i]
        if rest:
            p = list(cur)
            p[i] = rest
            out.append(tuple(p))
        cur[i] &= b[i]
    return out


def iso_boxes(spec: Spec) -> list:
    boxes = [(CROSS_MASK,) + FULL_VEC[1:]]
    for s in spec.shares:
        sb = list(FULL_VEC)
        sb[_AIDX["tp"]] = 1 << (TENANTS.index(s.src) * 8 + TENANTS.index(s.dst))
        sb[_AIDX["action"]] = mask_of(s.actions, ACTIONS)
        sb[_AIDX["rtype"]] = mask_of(s.rtypes, RTYPES)
        boxes = [p for b in boxes for p in box_sub(b, tuple(sb))]
    return boxes


def priv_box() -> tuple:
    b = list(FULL_VEC)
    b[_AIDX["tp"]] = SAME_MASK
    b[_AIDX["role"]] = mask_of(LOW_ROLES, ROLES)
    b[_AIDX["action"]] = mask_of(PRIV_ACTIONS, ACTIONS)
    b[_AIDX["env"]] = mask_of((PROD,), ENVS)
    return tuple(b)


def witness(masks) -> dict:
    """One concrete request inside a cell (lowest set bit per attribute)."""
    d = {}
    for a, m in zip(ATTRS, masks):
        i = (m & -m).bit_length() - 1
        if a == "tp":
            d["principal_tenant"], d["resource_tenant"] = TENANTS[i // 8], TENANTS[i % 8]
        else:
            d[a] = _VALUES[a][i]
    return d


@dataclass
class Group:
    culprits: tuple              # ((tag, rule text), ...)
    volume: int = 0
    iso: int = 0
    priv: int = 0
    example: dict = field(default_factory=dict)
    example_masks: tuple = ()


@dataclass
class Report:
    equivalent: bool
    permissive_volume: int       # requests newly allowed
    restrictive_volume: int      # requests newly denied
    iso_volume: int              # newly allowed cross-tenant requests outside declared grants
    priv_volume: int             # newly allowed low-role privileged production requests
    cells: int
    groups: list
    graph_nodes: tuple = (0, 0)
    exposure_volume: int = 0     # requests in the danger sets newly matched by an allow rule (deny rules ignored)

    @property
    def dangerous(self) -> bool:
        return self.iso_volume + self.priv_volume > 0

    @property
    def latent(self) -> bool:
        """Not dangerous, but a new allow rule matches danger-set requests that a deny rule still blocks."""
        return self.exposure_volume > 0 and not self.dangerous

    @property
    def isolation_leak(self) -> bool:
        return self.iso_volume > 0


def _culprits(cell: Cell, old: PolicyGraph, new: PolicyGraph) -> tuple:
    k = cell.k
    granters = [r for r in cell.new_rules if r.allow and r.tf[k]]
    lost = [r for r in cell.old_rules if (not r.allow) and r.tf[k] and r.rid not in new.rids]
    fresh = [r for r in granters if r.rid not in old.rids]
    pick = [("removed", r) for r in lost] + [("new", r) for r in fresh]
    if not pick:
        pick = [("new", r) for r in granters]
    return tuple(sorted({(t, r.text) for t, r in pick}))


def _allow_only(p: Policy) -> Policy:
    return p.with_rules([r for r in p.rules if r.effect == "allow"])


def analyze(old_p: Policy, new_p: Policy, spec: Spec, interner: Interner | None = None,
            with_latent: bool = False) -> Report:
    it = interner or Interner()
    old, new = PolicyGraph(old_p, it), PolicyGraph(new_p, it)
    cells = diff_cells(old, new)
    ib, pb = iso_boxes(spec), priv_box()
    perm = restr = iso = priv = 0
    groups = {}
    for c in cells:
        v = c.volume
        if c.new_allow and not c.old_allow:
            perm += v
            ci = sum(box_vol(box_inter(c.masks, b)) for b in ib)
            cp = box_vol(box_inter(c.masks, pb))
            iso += ci
            priv += cp
            if ci + cp:
                key = _culprits(c, old, new)
                g = groups.setdefault(key, Group(key))
                g.volume += ci + cp
                g.iso += ci
                g.priv += cp
                if not g.example:
                    hit = next((box_inter(c.masks, b) for b in ib + [pb]
                                if box_vol(box_inter(c.masks, b))), c.masks)
                    g.example, g.example_masks = witness(hit), hit
        else:
            restr += v
    gl = sorted(groups.values(), key=lambda g: -g.volume)
    expo = 0
    if with_latent:
        ao, an = PolicyGraph(_allow_only(old_p), it), PolicyGraph(_allow_only(new_p), it)
        for c in diff_cells(ao, an):
            if c.new_allow and not c.old_allow:
                expo += sum(box_vol(box_inter(c.masks, b)) for b in ib) + box_vol(box_inter(c.masks, pb))
    return Report(not cells, perm, restr, iso, priv, len(cells), gl,
                  (len(new.rules) + len(new.atom_nodes), new.n_edges), expo)


def isolation_report(p: Policy, spec: Spec) -> Report:
    """Absolute check: does one policy allow cross-tenant or low-role privileged requests?"""
    return analyze(Policy(()), p, spec)


def explain(rep: Report, top: int = 3) -> str:
    if rep.equivalent:
        return "No semantic drift: both policies make the same decision for every request."
    head = (f"Drift: {rep.permissive_volume} requests newly allowed, {rep.restrictive_volume} newly "
            f"denied (of {N_POINTS}).")
    if not rep.dangerous:
        return head + " No dangerous drift: no new cross-tenant or low-role privileged access."
    lines = [head, f"DANGEROUS: {rep.iso_volume} cross-tenant and {rep.priv_volume} privileged "
                   f"low-role production requests newly allowed."]
    for g in rep.groups[:top]:
        kind = "tenant isolation" if g.iso else "privilege"
        lines.append(f"- {kind}, {g.volume} requests. Example: {g.example}")
        for tag, text in g.culprits:
            lines.append(f"    {tag}: {text}")
    if len(rep.groups) > top:
        lines.append(f"- and {len(rep.groups) - top} more groups")
    return "\n".join(lines)

"""Policy AST, Rego-subset rendering and parsing, and compilation to attribute masks."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from .domain import (ATTRS, CROSS_MASK, FIELD_PATH, FIELD_VALUES, FULL, FULL_VEC, PATH_FIELD,
                     SAME_MASK, mask_of, pt_lift, rt_lift)

IN, NOT_IN, SAME, CROSS = "in", "not_in", "same", "cross"
_FIELD_ATTR = {"pt": "tp", "rt": "tp", "rel": "tp", "action": "action", "role": "role",
               "env": "env", "rtype": "rtype", "zone": "zone"}


@dataclass(frozen=True)
class Atom:
    fld: str                   # pt, rt, action, role, env, rtype, zone, rel
    op: str                    # in, not_in, same, cross
    vals: tuple = ()

    def mask(self) -> int:
        if self.fld == "rel":
            return SAME_MASK if self.op == SAME else CROSS_MASK
        uni = FIELD_VALUES[self.fld]
        m = mask_of(self.vals, uni)
        if self.op == NOT_IN:
            m = ((1 << len(uni)) - 1) & ~m
        if self.fld == "pt":
            return pt_lift([uni[i] for i in range(len(uni)) if m >> i & 1])
        if self.fld == "rt":
            return rt_lift([uni[i] for i in range(len(uni)) if m >> i & 1])
        return m

    @property
    def attr(self) -> str:
        return _FIELD_ATTR[self.fld]


@dataclass(frozen=True)
class Rule:
    effect: str                # allow or deny (rendered as permit / forbid)
    atoms: tuple
    label: str = ""

    def masks(self) -> tuple:
        out = {a: FULL[a] for a in ATTRS}
        for at in self.atoms:
            out[at.attr] &= at.mask()
        return tuple(out[a] for a in ATTRS)

    def sig(self) -> tuple:
        return (self.effect, self.masks())


@dataclass(frozen=True)
class Policy:
    rules: tuple
    banner: str = ""

    def with_rules(self, rules) -> "Policy":
        return replace(self, rules=tuple(rules))


@dataclass(frozen=True)
class Share:
    src: str
    dst: str
    actions: tuple
    rtypes: tuple


@dataclass(frozen=True)
class Spec:
    """Declared tenant-isolation spec: cross-tenant access is allowed only inside these grants."""
    shares: tuple = ()


# ---------------------------------------------------------------- rendering
def _q(vs) -> str:
    return "{" + ", ".join(f'"{v}"' for v in vs) + "}"


def render_atom(a: Atom) -> str:
    if a.fld == "rel":
        op = "==" if a.op == SAME else "!="
        return f"input.principal.tenant {op} input.resource.tenant"
    p = FIELD_PATH[a.fld]
    if a.op == IN:
        return f'{p} == "{a.vals[0]}"' if len(a.vals) == 1 else f"{p} in {_q(a.vals)}"
    return f'{p} != "{a.vals[0]}"' if len(a.vals) == 1 else f"not {p} in {_q(a.vals)}"


def render(p: Policy, package: str = "delivery.authz") -> str:
    out = [f"package {package}", "", "import rego.v1", "", "default allow := false"]
    for eff, name in (("allow", "permit"), ("deny", "forbid")):
        if not any(r.effect == eff for r in p.rules):
            out.append(f"default {name} := false")
    out.append("")
    if p.banner:
        out += [f"# {p.banner}", ""]
    for r in p.rules:
        name = "permit" if r.effect == "allow" else "forbid"
        if r.label:
            out.append(f"# {r.label}")
        out.append(f"{name} if {{")
        out += [f"    {render_atom(a)}" for a in r.atoms] or ["    true"]
        out += ["}", ""]
    out += ["allow if {", "    permit", "    not forbid", "}", ""]
    return "\n".join(out)


# ---------------------------------------------------------------- parsing
class ParseError(ValueError):
    pass


_LIT = r'"([a-z_0-9]+)"'
_SET = r"\{([^}]*)\}"
_PATHS = "|".join(re.escape(p) for p in PATH_FIELD)
_RE_REL = re.compile(r"^input\.principal\.tenant\s*(==|!=)\s*input\.resource\.tenant$")
_RE_EQ = re.compile(rf"^({_PATHS})\s*(==|!=)\s*{_LIT}$")
_RE_IN = re.compile(rf"^(not\s+)?({_PATHS})\s+in\s+{_SET}$")
_RE_HEAD = re.compile(r"^(permit|forbid)\s+if\s*\{$")


def _check(fld: str, vals) -> tuple:
    for v in vals:
        if v not in FIELD_VALUES[fld]:
            raise ParseError(f"unknown value {v!r} for {fld}")
    return tuple(vals)


def parse_atom(line: str) -> Atom:
    s = line.strip()
    m = _RE_REL.match(s)
    if m:
        return Atom("rel", SAME if m.group(1) == "==" else CROSS)
    m = _RE_EQ.match(s)
    if m:
        f = PATH_FIELD[m.group(1)]
        return Atom(f, IN if m.group(2) == "==" else NOT_IN, _check(f, (m.group(3),)))
    m = _RE_IN.match(s)
    if m:
        f = PATH_FIELD[m.group(2)]
        vals = re.findall(_LIT, m.group(3))
        if not vals:
            raise ParseError(f"empty set: {line!r}")
        return Atom(f, NOT_IN if m.group(1) else IN, _check(f, vals))
    raise ParseError(f"unsupported condition: {line!r}")


def parse(text: str) -> Policy:
    rules, label, banner = [], "", ""
    lines = text.splitlines()
    i, seen_final = 0, False
    while i < len(lines):
        s = lines[i].strip()
        i += 1
        if not s or s.startswith(("package", "import", "default")):
            continue
        if s.startswith("#"):
            c = s[1:].strip()
            if i < len(lines) and not lines[i].strip():
                banner = c
            else:
                label = c
            continue
        if s == "allow if {":
            body = []
            while lines[i].strip() != "}":
                body.append(lines[i].strip())
                i += 1
            i += 1
            if body != ["permit", "not forbid"]:
                raise ParseError("unsupported final allow rule")
            seen_final = True
            continue
        m = _RE_HEAD.match(s)
        if not m:
            raise ParseError(f"unsupported line: {s!r}")
        atoms = []
        while lines[i].strip() != "}":
            b = lines[i].strip()
            i += 1
            if b and b != "true":
                atoms.append(parse_atom(b))
        i += 1
        rules.append(Rule("allow" if m.group(1) == "permit" else "deny", tuple(atoms), label))
        label = ""
    if not seen_final:
        raise ParseError("missing final allow rule")
    return Policy(tuple(rules), banner)


def canonical(p: Policy) -> frozenset:
    """Order- and representation-independent syntactic form: set of (effect, per-attribute masks)."""
    return frozenset(r.sig() for r in p.rules)


def rule_text(r: Rule) -> str:
    return "; ".join(render_atom(a) for a in r.atoms) or "true"

"""Translate OPA's own parse tree of a Rego bundle into a decision formula, or refuse with the construct name.

Parsing is done by OPA (``opa fmt --v0-v1`` then ``opa parse --format json``, see ``opa.py``); this module only
interprets the JSON tree. Supported, with exact semantics over the domain in ``formula.py``:

- rule forms: complete rules whose non-default values are ``true`` with an optional ``default ... := false``;
  partial set rules (``contains`` / ``p[x]``), decided as "non-empty" at an entry point and iterated as a set of
  symbolic elements when referenced as ``p[_]``; several definitions of one rule (disjunction); references to
  rules in the same or an imported package; non-recursive functions, inlined at each call, whose definitions all
  return ``true`` or which have one definition returning a modelled value;
- expressions: ``==``, ``!=``, unification ``=`` with one side ground, ``:=`` / ``=`` binding a variable,
  ``x in <literal collection>``, bare references (true when defined and not ``false``), ``not``, boolean
  literals, ``object.get(<object>, <literal key or key path>, <literal default>)``, and ``sprintf`` with a literal
  format, whose result is a defined but unmodelled value (allowed only as output, e.g. the violation message);
- iteration ``a[_]`` / ``a[i]`` over an ``input`` array, existential (or universal under ``not``), *bounded*: the
  domain holds arrays of length at most ``formula.BOUND``. A policy that iterates is exact within that bound only,
  and is counted separately from one that does not.

Everything else raises ``Unsupported`` with the construct's name; nothing is approximated.
"""
from __future__ import annotations

from itertools import product

import json

from .formula import (BOUND, FALSE, LEN, TRUE, UNDEF, Const, In, Same, Str, conj, defined, disj, key, neg, unkey)


class Unsupported(ValueError):
    def __init__(self, construct: str, detail: str = ""):
        super().__init__(f"{construct}: {detail}" if detail else construct)
        self.construct = construct


SKIP_IMPORTS = {("future",), ("rego",)}


def _ref_name(t) -> str:
    return ".".join(str(x["value"]) for x in t["value"])


def _literal(t):
    ty = t["type"]
    if ty in ("string", "number", "boolean", "null"):
        return t["value"]
    if ty == "array":
        return [_literal(x) for x in t["value"]]
    if ty == "object":
        out = {}
        for k, v in t["value"]:
            kk = _literal(k)
            if not isinstance(kk, str):
                raise Unsupported("non-string object key")
            out[kk] = _literal(v)
        return out
    raise Unsupported("non-literal term", ty)


ABSENT = object()       # a fixed input field that is absent


class PathV:
    """The value at an input path (relative to ``input``; integer segments are array positions)."""
    def __init__(self, path):
        self.path = tuple(path)


class LitV:
    def __init__(self, k):
        self.k = k


class GetV:
    """object.get(path's parent, last key, default): the path's value, or ``default`` when it is undefined."""
    def __init__(self, path, default_key):
        self.path, self.default = tuple(path), default_key


class OutV:
    """A value that is defined (definedness is carried in the condition) but not modelled."""


def _len_in(path, lo):
    return In(tuple(path) + (LEN,), frozenset(key(n) for n in range(lo, BOUND + 1)))


def _sub(k, seg):
    """Key of literal[seg], or None when undefined."""
    v = unkey(k)
    if isinstance(v, dict) and isinstance(seg, str) and seg in v:
        return key(v[seg])
    if isinstance(v, list) and isinstance(seg, int) and not isinstance(seg, bool) and 0 <= seg < len(v):
        return key(v[seg])
    return None


def _items(k):
    """(index key, element key) pairs of a literal collection, or None if it is not one."""
    v = unkey(k)
    if isinstance(v, list):
        return [(key(i), key(x)) for i, x in enumerate(v)]
    if isinstance(v, dict):
        return [(key(i), key(x)) for i, x in v.items()]
    return None


def _fold_call(name, vals):
    """OPA's result for a builtin on literal arguments, as a key; None when undefined (type error)."""
    def strs(*xs):
        return all(isinstance(x, str) for x in xs)
    if name in ("startswith", "endswith", "contains", "trim_suffix", "trim_prefix") and len(vals) == 2:
        a, b = vals
        if not strs(a, b):
            return None
        if name == "startswith":
            return key(a.startswith(b))
        if name == "endswith":
            return key(a.endswith(b))
        if name == "contains":
            return key(b in a)
        if name == "trim_suffix":
            return key(a[:-len(b)] if b and a.endswith(b) else a)
        return key(a[len(b):] if b and a.startswith(b) else a)
    if name in ("lower", "upper") and len(vals) == 1 and strs(vals[0]) and vals[0].isascii():
        return key(vals[0].lower() if name == "lower" else vals[0].upper())
    if name == "count" and len(vals) == 1 and isinstance(vals[0], (str, list, dict)):
        return key(len(vals[0]))
    raise Unsupported("builtin " + name, "on these literal arguments")


FOLDABLE = {"startswith", "endswith", "contains", "trim_suffix", "trim_prefix", "lower", "upper", "count"}


class Bundle:
    def __init__(self, modules, fixed=None):
        self.fixed = dict(fixed or {})
        self.rules = {}
        self.modules = modules
        self.uses = set()
        for m in modules:
            pkg = tuple(x["value"] for x in m["package"]["path"][1:])
            for r in m.get("rules", []):
                h = r["head"]
                if len(h.get("ref", [])) > 1:
                    raise Unsupported("multi-segment rule head")
                self.rules.setdefault((pkg, h["name"]), []).append((r, m))
        self._cache = {}
        self._active = set()
        self.translated = set()

    def note(self, construct):
        self.uses.add(construct)

    # ---------------------------------------------------------------- name resolution
    def scope(self, pkg, module):
        alias = {}
        for imp in module.get("imports", []):
            names = tuple(s["value"] for s in imp["path"]["value"])
            if names[:1] in SKIP_IMPORTS:
                continue
            if names[0] == "input":
                alias[imp.get("alias") or names[-1]] = ("input", names[1:])
            elif names[0] == "data":
                alias[imp.get("alias") or names[-1]] = ("data", names[1:])
            else:
                raise Unsupported("import", ".".join(names))
        return {"pkg": pkg, "alias": alias}

    def _resolve_data(self, segs):
        for i in range(len(segs) - 1, -1, -1):
            if all(isinstance(s, str) for s in segs[:i + 1]):
                pkg, name = tuple(segs[:i]), segs[i]
                if (pkg, name) in self.rules:
                    return pkg, name, i + 1
        raise Unsupported("data reference", ".".join(map(str, segs)))

    def resolve_rule(self, segs, scope):
        """segs: list of constant strings or None (variable) after the head var. Return (pkg, name, used) or None."""
        head = segs[0]
        if head == "data":
            pkg, name, used = self._resolve_data(segs[1:])
            return pkg, name, used + 1
        if head in scope["alias"]:
            kind, target = scope["alias"][head]
            if kind == "data":
                pkg, name, used = self._resolve_data(list(target) + list(segs[1:]))
                return pkg, name, used - len(target) + 1
            return None
        if (scope["pkg"], head) in self.rules:
            return scope["pkg"], head, 1
        return None

    def _defs(self, pkg, name):
        return self.rules[(pkg, name)]

    def is_set_rule(self, pkg, name) -> bool:
        return any("key" in r["head"] and "value" not in r["head"] for r, _ in self._defs(pkg, name))

    def is_function(self, pkg, name) -> bool:
        return any(r["head"].get("args") for r, _ in self._defs(pkg, name))

    def _guard(self, ck):
        if ck in self._active:
            raise Unsupported("recursion")
        self._active.add(ck)

    # ---------------------------------------------------------------- rules
    def rule_formula(self, pkg, name):
        """'rule is true' for a complete rule, 'set is non-empty' for a partial set rule."""
        ck = ("f", pkg, name)
        if ck in self._cache:
            return self._cache[ck]
        if self.is_function(pkg, name):
            raise Unsupported("function used as a value")
        if self.is_set_rule(pkg, name):
            res = disj(*[c for c, _ in self.set_elements(pkg, name)])
        else:
            self._guard(ck)
            try:
                parts = []
                for r, m in self._defs(pkg, name):
                    h = r["head"]
                    self._check_def(r)
                    if r.get("default"):
                        continue
                    if "key" in h:
                        raise Unsupported("partial object rule")
                    v = h.get("value")
                    if not (v and v["type"] == "boolean" and v["value"] is True):
                        raise Unsupported("non-boolean rule value")
                    parts.append(self.body_formula(r.get("body", []), {}, self.scope(pkg, m)))
                res = disj(*parts)
            finally:
                self._active.discard(ck)
        self._cache[ck] = res
        self.translated.add((pkg, name))
        return res

    def _check_def(self, r):
        if r.get("else"):
            raise Unsupported("else")
        if r.get("default"):
            v = r["head"].get("value")
            if not (v and v["type"] == "boolean" and v["value"] is False):
                raise Unsupported("non-false default")

    def set_elements(self, pkg, name):
        """List of (condition, element value) for a partial set rule."""
        ck = ("s", pkg, name)
        if ck in self._cache:
            return self._cache[ck]
        self._guard(ck)
        try:
            out = []
            for r, m in self._defs(pkg, name):
                h = r["head"]
                self._check_def(r)
                if r.get("default"):
                    raise Unsupported("default on a set rule")
                if "value" in h or "key" not in h:
                    raise Unsupported("mixed rule kinds")
                sc = self.scope(pkg, m)
                for c, env in self.body(r.get("body", []), {}, sc):
                    for s, ck2, _ in self.term(h["key"], env, sc):
                        out.append((conj(c, ck2, self._def_of(s)), s))
        finally:
            self._active.discard(ck)
        self._cache[ck] = out
        self.translated.add((pkg, name))
        return out

    def function_values(self, pkg, name, args):
        """List of (condition, value) for a call of a user function with symbolic arguments."""
        alts = []
        boolean = True
        for r, m in self._defs(pkg, name):
            h = r["head"]
            if not h.get("args"):
                raise Unsupported("call of a non-function rule")
            self._check_def(r)
            if r.get("default"):
                continue
            if len(h["args"]) != len(args):
                raise Unsupported("arity")
            env = {}
            for p, a in zip(h["args"], args):
                if p["type"] != "var":
                    raise Unsupported("function argument pattern")
                if p["value"] != "_" and not p["value"].startswith("$"):
                    env[p["value"]] = a
            v = h.get("value") or {"type": "boolean", "value": True}
            if not (v["type"] == "boolean" and v["value"] is True):
                boolean = False
            ck = ("c", pkg, name, id(r))
            self._guard(ck)
            try:
                sc = self.scope(pkg, m)
                for c, benv in self.body(r.get("body", []), env, sc):
                    for s, cv, _ in self.term(v, benv, sc):
                        alts.append((conj(c, cv), s))
            finally:
                self._active.discard(ck)
        if not boolean:
            self.note("function value")
            if len(self._defs(pkg, name)) > 1 or len(alts) > 1:
                raise Unsupported("function with several value-producing branches")
        self.translated.add((pkg, name))
        return alts

    # ---------------------------------------------------------------- terms (lists of alternatives)
    def _def_of(self, s):
        if isinstance(s, PathV) and s.path and not isinstance(s.path[-1], int):
            return defined(s.path)
        return TRUE

    def term(self, t, env, scope):
        """Alternatives [(Sym, condition, bindings)] for a term; iteration yields several."""
        ty = t["type"]
        if ty in ("string", "number", "boolean", "null"):
            return [(LitV(key(t["value"])), TRUE, {})]
        if ty in ("array", "object"):
            try:
                return [(LitV(key(_literal(t))), TRUE, {})]
            except Unsupported:
                return [(OutV(), c, b) for c, b in self.defined_alts(t, env, scope)]
        if ty == "var":
            return self.ref_term({"type": "ref", "value": [t]}, env, scope)
        if ty == "ref":
            return self.ref_term(t, env, scope)
        if ty == "call":
            return self.call_term(t, env, scope)
        if ty == "set":
            raise Unsupported("set literal as a value")
        if "comprehension" in ty:
            raise Unsupported("comprehension")
        raise Unsupported("term", ty)

    def _seg(self, s, env):
        """A ref segment: ('const', value) or ('var', name)."""
        if s["type"] in ("string", "number"):
            return ("const", s["value"])
        if s["type"] == "var":
            v = s["value"]
            if v in env:
                b = env[v]
                if isinstance(b, LitV):

                    val = json.loads(b.k)
                    if isinstance(val, (str, int)) and not isinstance(val, bool):
                        return ("const", val)
                raise Unsupported("dynamic key")
            return ("var", v)
        raise Unsupported("ref segment", s["type"])

    def ref_term(self, t, env, scope):
        segs = t["value"]
        head = segs[0]
        if head["type"] != "var":
            raise Unsupported("ref on a non-variable")
        h = head["value"]
        rest = [self._seg(s, env) for s in segs[1:]]
        if h in env:
            start = [(env[h], TRUE, {})]
        elif h == "input":
            start = [(PathV(()), TRUE, {})]
        elif h in scope["alias"] and scope["alias"][h][0] == "input":
            start = [(PathV(scope["alias"][h][1]), TRUE, {})]
        else:
            consts = []
            for kind, v in rest:
                if kind != "const":
                    break
                consts.append(v)
            hit = self.resolve_rule([h] + consts, scope)
            if hit is None:
                raise Unsupported("unbound variable", h)
            pkg, name, used = hit
            rest = rest[used - 1:]
            if self.is_function(pkg, name):
                raise Unsupported("function used as a value")
            if not self.is_set_rule(pkg, name):
                if rest:
                    raise Unsupported("rule value index")
                return [(LitV(key(True)), self.rule_formula(pkg, name), {})]
            if not rest:
                raise Unsupported("set rule used as a value")
            kind, v = rest[0]
            if kind != "var":
                raise Unsupported("set membership by key")
            self.note("set-rule iteration")
            start = [(s, c, {} if v == "_" else {v: s}) for c, s in self.set_elements(pkg, name)]
            rest = rest[1:]
        out = [(self._fold(s), c, b) for s, c, b in start]
        out = [x for x in out if x[0] is not None]
        for kind, v in rest:
            nxt = []
            for s, c, b in out:
                s = self._as_base(s)
                if isinstance(s, LitV):
                    if kind == "const":
                        k = _sub(s.k, v)
                        if k is not None:
                            nxt.append((LitV(k), c, b))
                        continue
                    items = _items(s.k)
                    if items is None:
                        continue
                    self.note("iteration over a literal")
                    for ik, ek in items:
                        nb = dict(b)
                        if v != "_":
                            if v in nb:
                                raise Unsupported("repeated index variable")
                            nb[v] = LitV(ik)
                        nxt.append((LitV(ek), c, nb))
                    continue
                if kind == "const":
                    if not isinstance(s, PathV):
                        raise Unsupported("index into a non-input value")
                    f = self._fold(PathV(s.path + (v,)))
                    if f is not None:
                        nxt.append((f, c, b))
                    continue
                if not isinstance(s, PathV):
                    raise Unsupported("iteration over a non-input value")
                if v in b:
                    raise Unsupported("repeated index variable")
                self.note("array iteration")
                for i in range(BOUND):
                    nb = dict(b)
                    if v != "_":
                        nb[v] = LitV(key(i))
                    nxt.append((PathV(s.path + (i,)), conj(c, _len_in(s.path, i + 1)), nb))
            out = nxt
        return out

    def _fold(self, s):
        """Replace a path into a fixed input field (constraint parameters) by its literal; None if undefined."""
        if isinstance(s, (PathV, GetV)) and s.path and s.path[0] in self.fixed:
            self.note("fixed parameters")
            fv = self.fixed[s.path[0]]
            k = None if fv is ABSENT else key(fv)
            for seg in s.path[1:]:
                k = _sub(k, seg) if k is not None else None
            if isinstance(s, GetV):
                return LitV(k if k is not None else s.default)
            return LitV(k) if k is not None else None
        return s

    def _as_base(self, s):
        """object.get(..., {}) and object.get(..., []) are interchangeable with the path when indexed further."""
        if isinstance(s, GetV) and s.default in (key({}), key([])):
            return PathV(s.path)
        return s

    def call_term(self, t, env, scope):
        op = t["value"][0]
        name = _ref_name(op)
        args = t["value"][1:]
        if name == "sprintf":
            if args[0]["type"] != "string":
                raise Unsupported("sprintf with a non-literal format")
            if args[1]["type"] != "array":
                raise Unsupported("sprintf with a non-literal argument list")
            self.note("sprintf output")
            return [(OutV(), c, b) for c, b in self.defined_alts(args[1], env, scope)]
        if name == "object.get":
            k = args[1]
            if k["type"] == "string":
                ks = (k["value"],)
            elif k["type"] == "array" and k["value"] and all(x["type"] == "string" for x in k["value"]):
                ks = tuple(x["value"] for x in k["value"])
            else:
                raise Unsupported("object.get with a non-literal key")
            try:
                d = key(_literal(args[2]))
            except Unsupported:
                raise Unsupported("object.get with a non-literal default")
            self.note("object.get")
            out = []
            for base, c, b in self.term(args[0], env, scope):
                base = self._as_base(base)
                if isinstance(base, LitV):
                    k = base.k
                    for seg in ks:
                        k = _sub(k, seg) if k is not None else None
                    out.append((LitV(k if k is not None else d), c, b))
                    continue
                if not isinstance(base, PathV):
                    raise Unsupported("object.get on a non-input value")
                g = self._fold(GetV(base.path + ks, d))
                out.append((g, conj(c, self._def_of(base)), b))
            return out
        if name in FOLDABLE:
            out = []
            for syms, c, b in self._args(args, env, scope):
                if not all(isinstance(x, LitV) for x in syms):
                    raise Unsupported("builtin " + name, "on a non-literal argument")
                self.note("builtin on literals")
                r = _fold_call(name, [unkey(x.k) for x in syms])
                if r is not None:
                    out.append((LitV(r), c, b))
            return out
        hit = self._user_call(op, scope)
        if hit is not None:
            out = []
            for syms, c, b in self._args(args, env, scope):
                for cf, s in self.function_values(hit[0], hit[1], syms):
                    out.append((s, conj(c, cf), b))
            return out
        raise Unsupported("builtin " + name)

    def _user_call(self, op, scope):
        if not all(x["type"] in ("var", "string") for x in op["value"]):
            return None
        segs = [str(x["value"]) for x in op["value"]]
        hit = self.resolve_rule(segs, scope)
        if hit is None:
            return None
        if hit[2] != len(segs):
            raise Unsupported("call through a rule value")
        return hit

    def _args(self, args, env, scope):
        alts = [self.term(a, env, scope) for a in args]
        for combo in product(*alts):
            syms, conds, binds = [], [], {}
            for s, c, b in combo:
                if isinstance(s, OutV):
                    raise Unsupported("unmodelled value passed to a function")
                syms.append(s)
                conds.append(conj(c, self._def_of(s)))
                binds.update(b)
            yield syms, conj(*conds), binds

    def defined_alts(self, t, env, scope):
        """Alternatives [(condition, bindings)] under which a composite term is defined."""
        ty = t["type"]
        if ty in ("string", "number", "boolean", "null"):
            return [(TRUE, {})]
        if ty in ("array", "set", "object"):
            items = t["value"] if ty != "object" else [x for kv in t["value"] for x in kv]
            parts = [self.defined_alts(x, env, scope) for x in items]
            out = []
            for combo in product(*parts):
                b = {}
                for _, bb in combo:
                    b.update(bb)
                out.append((conj(*[c for c, _ in combo]), b))
            return out
        return [(conj(c, self._def_of(s)), b) for s, c, b in self.term(t, env, scope)]

    # ---------------------------------------------------------------- bodies and expressions
    def body(self, exprs, env, scope):
        """Branches [(condition, environment)]: one per combination of iteration choices."""
        branches = [(TRUE, dict(env))]
        for e in exprs:
            nxt = []
            for c, en in branches:
                for c2, en2 in self.expr(e, en, scope):
                    f = conj(c, c2)
                    if f != Const(False):
                        nxt.append((f, en2))
            branches = nxt
            if len(branches) > 4096:
                raise Unsupported("branch explosion")
        return branches

    def body_formula(self, exprs, env, scope):
        return disj(*[c for c, _ in self.body(exprs, env, scope)])

    def expr(self, e, env, scope):
        if e.get("with"):
            raise Unsupported("with")
        if e.get("negated"):
            self.note("negation")
            inner = {k: v for k, v in e.items() if k != "negated"}
            h = self.hoisted(inner["terms"], env, scope)
            f = disj(*[c for c, _ in self.expr(inner, dict(env), scope)])
            return [(conj(h, neg(f)), env)]
        ts = e["terms"]
        if isinstance(ts, dict):
            if "domain" in ts:
                raise Unsupported("every")
            if "symbols" in ts:
                raise Unsupported("some")
            ty = ts.get("type")
            if ty == "boolean":
                return [(Const(bool(ts["value"])), env)]
            if ty in ("somedecl", "some"):
                raise Unsupported("some")
            if ty == "every":
                raise Unsupported("every")
            if ty in ("var", "ref", "call"):
                return [(conj(c, self.truthy(s)), {**env, **b}) for s, c, b in self.term(ts, env, scope)]
            raise Unsupported("expression", ty)
        op, args = ts[0], ts[1:]
        if op["type"] != "ref":
            raise Unsupported("expression operator", op["type"])
        name = _ref_name(op)
        if name in ("assign", "eq"):
            lhs, rhs = args
            if self._free(lhs, env, scope):
                return self.bind(lhs["value"], rhs, env, scope)
            if name == "eq" and self._free(rhs, env, scope):
                return self.bind(rhs["value"], lhs, env, scope)
            if name == "assign":
                raise Unsupported("assignment pattern")
            return self.compare(lhs, rhs, True, env, scope)
        if name in ("equal", "neq"):
            return self.compare(args[0], args[1], name == "equal", env, scope)
        if name == "internal.member_2":
            return self.member(args[0], args[1], env, scope)
        hit = self._user_call(op, scope)
        if hit is not None:
            out = []
            for syms, c, b in self._args(args, env, scope):
                f = disj(*[conj(cf, self.truthy(s)) for cf, s in self.function_values(hit[0], hit[1], syms)])
                out.append((conj(c, f), {**env, **b}))
            return out
        if name == "object.get":
            return [(conj(c, self.truthy(x)), {**env, **b})
                    for x, c, b in self.term({"type": "call", "value": ts}, env, scope)]
        if name in ("startswith", "endswith") and len(args) == 2:
            out = []
            for (a, bb), c, b in self._args(args, env, scope):
                out.append((conj(c, self._affix(name, a, bb)), {**env, **b}))
            return out
        if name in FOLDABLE:
            out = []
            for syms, c, b in self._args(args, env, scope):
                if not all(isinstance(x, LitV) for x in syms):
                    raise Unsupported("builtin " + name, "on a non-literal argument")
                self.note("builtin on literals")
                r = _fold_call(name, [unkey(x.k) for x in syms])
                out.append((conj(c, Const(r is not None and r != key(False))), {**env, **b}))
            return out
        raise Unsupported("builtin " + name)

    def _affix(self, name, a, b):
        op = "prefix" if name == "startswith" else "suffix"
        if isinstance(a, LitV) and isinstance(b, LitV):
            self.note("builtin on literals")
            r = _fold_call(name, [unkey(a.k), unkey(b.k)])
            return Const(r == key(True))
        if not (isinstance(b, LitV) and isinstance(unkey(b.k), str)):
            raise Unsupported("builtin " + name, "with a non-literal affix")
        self.note("startswith/endswith with a literal")
        lit = unkey(b.k)
        if isinstance(a, PathV) and a.path:
            return Str(a.path, op, lit)
        if isinstance(a, GetV):
            d = unkey(a.default)
            dv = isinstance(d, str) and (d.startswith(lit) if op == "prefix" else d.endswith(lit))
            return disj(Str(a.path, op, lit), conj(In(a.path, frozenset({UNDEF})), Const(dv)))
        raise Unsupported("builtin " + name, "on an unmodelled value")

    def hoisted(self, ts, env, scope):
        """Definedness that OPA requires outside a negation.

        OPA's compiler moves the arguments of a call expression (every operator except ``==`` and ``=``, so also
        ``!=``, ``in``, builtins and user functions) and every nested call term out of the negated expression, so
        an undefined argument makes ``not ...`` fail rather than succeed (checked against OPA 1.0 in
        ``tests/test_real_front.py``).
        """
        terms = []
        if isinstance(ts, list):
            name = _ref_name(ts[0]) if ts[0]["type"] == "ref" else ""
            if name not in ("equal", "eq"):
                terms += ts[1:]

        def calls(t):
            if t["type"] == "call":
                yield t
                for x in t["value"][1:]:
                    yield from calls(x)
            elif t["type"] in ("array", "set"):
                for x in t["value"]:
                    yield from calls(x)
            elif t["type"] == "object":
                for k, v in t["value"]:
                    yield from calls(k)
                    yield from calls(v)
        for t in (ts[1:] if isinstance(ts, list) else [ts]):
            terms += [c for c in calls(t) if c not in terms]
        conds = []
        for t in terms:
            if t["type"] in ("string", "number", "boolean", "null"):
                continue
            alts = self.defined_alts(t, env, scope) if t["type"] in ("array", "set", "object") else \
                [(conj(c, self._def_of(s)), b) for s, c, b in self.term(t, env, scope)]
            if len(alts) != 1 or alts[0][1]:
                raise Unsupported("iteration inside a negated call")
            conds.append(alts[0][0])
        if conds:
            self.note("negation with hoisted call arguments")
        return conj(*conds)

    def _free(self, t, env, scope):
        if t["type"] != "var":
            return False
        v = t["value"]
        return v not in env and v != "input" and v not in scope["alias"] and (scope["pkg"], v) not in self.rules

    def bind(self, var, rhs, env, scope):
        out = []
        for s, c, b in self.term(rhs, env, scope):
            en = {**env, **b}
            if var != "_":
                en[var] = s
            out.append((conj(c, self._def_of(s)), en))
        return out

    def truthy(self, s):
        f = key(False)
        if isinstance(s, PathV):
            if not s.path:
                return TRUE
            if isinstance(s.path[-1], int):
                return In(s.path, frozenset({f}), True)
            return In(s.path, frozenset({UNDEF, f}), True)
        if isinstance(s, LitV):
            return Const(s.k != f)
        if isinstance(s, GetV):
            return disj(In(s.path, frozenset({UNDEF, f}), True),
                        conj(In(s.path, frozenset({UNDEF})), Const(s.default != f)))
        return TRUE

    def compare(self, lt, rt, eq, env, scope):
        out = []
        for a, ca, ba in self.term(lt, env, scope):
            for b, cb, bb in self.term(rt, env, scope):
                out.append((conj(ca, cb, self._cmp(a, b, eq)), {**env, **ba, **bb}))
        return out

    def _cmp(self, a, b, eq):
        if isinstance(a, LitV) and not isinstance(b, LitV):
            a, b = b, a
        if isinstance(a, OutV) or isinstance(b, OutV):
            raise Unsupported("comparison with an unmodelled value")
        if isinstance(a, LitV):
            return Const((a.k == b.k) == eq)
        if isinstance(a, PathV) and not a.path or isinstance(b, PathV) and not b.path:
            raise Unsupported("comparison of the whole input")
        if isinstance(a, PathV) and isinstance(b, LitV):
            return In(a.path, frozenset({b.k})) if eq else In(a.path, frozenset({b.k, UNDEF}), True)
        if isinstance(a, GetV) and isinstance(b, LitV):
            if eq:
                return disj(In(a.path, frozenset({b.k})),
                            conj(In(a.path, frozenset({UNDEF})), Const(a.default == b.k)))
            return disj(In(a.path, frozenset({b.k, UNDEF}), True),
                        conj(In(a.path, frozenset({UNDEF})), Const(a.default != b.k)))
        if isinstance(a, PathV) and isinstance(b, PathV):
            self.note("relational comparison")
            s = Same(a.path, b.path) if repr(a.path) < repr(b.path) else Same(b.path, a.path)
            return conj(self._def_of(a), self._def_of(b), s if eq else neg(s))
        raise Unsupported("comparison of object.get results")

    def member(self, lt, rt, env, scope):
        keys = None
        if rt["type"] in ("set", "array", "object"):
            vals = rt["value"] if rt["type"] != "object" else [v for _, v in rt["value"]]
            try:
                keys = frozenset(key(_literal(v)) for v in vals)
            except Unsupported:
                raise Unsupported("membership in a non-literal collection")
        else:
            alts = self.term(rt, env, scope)
            if len(alts) == 1 and isinstance(alts[0][0], LitV) and alts[0][1] == TRUE \
                    and _items(alts[0][0].k) is not None:
                keys = frozenset(e for _, e in _items(alts[0][0].k))
            elif not alts:
                return []
            else:
                raise Unsupported("membership in a non-literal collection")
        self.note("membership")
        out = []
        for a, c, b in self.term(lt, env, scope):
            if isinstance(a, LitV):
                f = Const(a.k in keys)
            elif isinstance(a, PathV) and a.path:
                f = In(a.path, keys)
            elif isinstance(a, GetV):
                f = disj(In(a.path, keys), conj(In(a.path, frozenset({UNDEF})), Const(a.default in keys)))
            else:
                raise Unsupported("membership of an unmodelled value")
            out.append((conj(c, f), {**env, **b}))
        return out


ENTRY_NAMES = ("violation", "deny", "allow")


def entries(bundle: Bundle):
    return sorted(k for k in bundle.rules if k[1] in ENTRY_NAMES)


def allowed_formula(bundle: Bundle, pkg, name):
    """'The request is allowed': the set is empty for violation/deny sets, the rule is true for allow."""
    if name == "allow":
        if bundle.is_set_rule(pkg, name):
            raise Unsupported("allow as a set rule")
        return bundle.rule_formula(pkg, name)
    return neg(bundle.rule_formula(pkg, name))


def file_support(bundle: Bundle, module, in_context=frozenset()) -> list:
    """[(rule name, blocking construct or None)] for one module. A rule is supported when it translates on its own
    (functions with symbolic arguments) or when it is in ``in_context``, the rules translated while translating a
    supported entry point of the bundle (e.g. a helper only ever called with a literal argument)."""
    pkg = tuple(x["value"] for x in module["package"]["path"][1:])
    names = []
    for r in module.get("rules", []):
        if r["head"]["name"] not in names:
            names.append(r["head"]["name"])
    out = []
    for name in names:
        if (pkg, name) in in_context:
            out.append((name, None))
            continue
        try:
            if bundle.is_function(pkg, name):
                n = max(len(r["head"].get("args") or []) for r, _ in bundle._defs(pkg, name))
                bundle.function_values(pkg, name, [PathV(("$arg" + str(i),)) for i in range(n)])
            elif bundle.is_set_rule(pkg, name):
                bundle.set_elements(pkg, name)
            else:
                bundle.rule_formula(pkg, name)
            out.append((name, None))
        except Unsupported as ex:
            out.append((name, ex.construct))
    return out

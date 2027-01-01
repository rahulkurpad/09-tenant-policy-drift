"""Propositional decision formulas over input paths, their finite domain, and concrete evaluation.

A formula is built from ``In(path, keys, neg)`` (the value at an ``input`` path is, or with ``neg`` is not, one of
``keys``), ``Str(path, op, lit)`` (a test of one value: string prefix, suffix, substring or RE2 search, an order
comparison with a number in OPA's total order of values, or a type test; see ``test_holds``), ``Same(a, b)`` (the
values at two paths are equal), ``And``, ``Or``, ``Not`` and ``Const``. A path value
is a canonical JSON key or ``UNDEF`` (the path is absent). Paths stay separate attributes: two tenant fields compared
by ``Same`` remain two attributes here, and only the graph engine fuses them.

``Domain`` gives every path a finite value list: ``UNDEF``, every literal the formulas compare it with, and fresh
values that equal no literal (one per path, or one per path in a ``Same`` group so that every equality pattern of the
group is realisable). For formulas in this language that list is exact: a request whose values are not literals
behaves like the request with fresh values in the same equality pattern. A path with tests other than prefix and
suffix gets witnesses instead (``Domain._witnesses``): one value for every combination of test outcomes that some
JSON value realises. Intermediate objects on modelled paths are
assumed present, which is the one restriction of the input space; ``Domain.request`` builds OPA inputs that way.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from itertools import product

from . import relang

UNDEF = "\x00undef"
LEN = "\x00len"          # path segment: the length of the array at the parent path
STATE = "\x00state"      # path segment: absent / scalar / object state of a tested object
OBJECT = "\x00object"    # STATE value: the path holds an object
BOUND = 2                # arrays in the domain have at most this many elements


def key(v) -> str:
    """Canonical key of a JSON value; numbers that are whole are written as integers, as OPA compares them."""
    def norm(x):
        if isinstance(x, bool) or x is None or isinstance(x, str):
            return x
        if isinstance(x, (int, float)):
            return int(x) if float(x).is_integer() else float(x)
        if isinstance(x, list):
            return [norm(y) for y in x]
        if isinstance(x, dict):
            return {k: norm(y) for k, y in x.items()}
        raise TypeError(type(x))
    return json.dumps(norm(v), sort_keys=True, separators=(",", ":"))


def unkey(k: str):
    return json.loads(k)


FALSE_KEY = key(False)


@dataclass(frozen=True)
class Const:
    val: bool


@dataclass(frozen=True)
class In:
    path: tuple
    keys: frozenset
    neg: bool = False


@dataclass(frozen=True)
class Str:
    """A test of the value at ``path`` (see ``test_holds`` for the exact meaning of each ``op``).

    ``prefix``, ``suffix``, ``contains`` (literal string ``lit``) and ``regex`` (RE2 pattern ``lit``, unanchored
    search) hold only for strings; ``lt``, ``le``, ``gt``, ``ge`` compare with the number whose key is ``lit`` in
    OPA's order (null < booleans < numbers < strings < arrays < objects); ``type`` holds when the JSON type is
    ``lit`` (``string``, ``number``, ``boolean``, ``null``, ``array``, ``object``).
    """
    path: tuple
    op: str
    lit: str


@dataclass(frozen=True)
class Same:
    a: tuple
    b: tuple


@dataclass(frozen=True)
class And:
    items: tuple


@dataclass(frozen=True)
class Or:
    items: tuple


@dataclass(frozen=True)
class Not:
    item: object


TRUE, FALSE = Const(True), Const(False)


def conj(*fs):
    out = []
    for f in fs:
        if f == FALSE:
            return FALSE
        if f == TRUE:
            continue
        out.extend(f.items if isinstance(f, And) else (f,))
    return TRUE if not out else out[0] if len(out) == 1 else And(tuple(out))


def disj(*fs):
    out = []
    for f in fs:
        if f == TRUE:
            return TRUE
        if f == FALSE:
            continue
        out.extend(f.items if isinstance(f, Or) else (f,))
    return FALSE if not out else out[0] if len(out) == 1 else Or(tuple(out))


def neg(f):
    if isinstance(f, Const):
        return Const(not f.val)
    if isinstance(f, Not):
        return f.item
    return Not(f)


def defined(path) -> In:
    return In(tuple(path), frozenset({UNDEF}), True)


def atoms(f):
    if isinstance(f, (In, Same, Str)):
        yield f
    elif isinstance(f, (And, Or)):
        for g in f.items:
            yield from atoms(g)
    elif isinstance(f, Not):
        yield from atoms(f.item)


STRING_OPS = ("prefix", "suffix", "contains", "regex")
ORDER_OPS = ("lt", "le", "gt", "ge")
TYPES = ("null", "boolean", "number", "string", "array", "object")


def type_name(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    return "array" if isinstance(v, list) else "object"


def opa_order(a, b) -> int:
    """-1, 0 or 1 as OPA orders two JSON values; only scalars are compared within their type (arrays and objects
    are ordered only against other types, which is all an order test with a numeric literal needs)."""
    ra, rb = TYPES.index(type_name(a)), TYPES.index(type_name(b))
    if ra != rb:
        return -1 if ra < rb else 1
    if ra >= 4:
        raise ValueError("order of two composite values is not modelled")
    if isinstance(a, str):            # Go compares strings by bytes; UTF-8 keeps code-point order
        return (a > b) - (a < b)
    return (a > b) - (a < b)


@lru_cache(maxsize=None)
def _nfa(op, lit):
    return relang.NFA(relang.language(op, lit))


def test_holds(k: str, op: str, lit: str) -> bool:
    if k == UNDEF or k.startswith("\x00"):
        return False
    v = unkey(k)
    if op in STRING_OPS:
        if not isinstance(v, str):
            return False                  # OPA: a type error in a builtin makes the expression undefined
        if op == "prefix":
            return v.startswith(lit)
        if op == "suffix":
            return v.endswith(lit)
        if op == "contains":
            return lit in v
        return _nfa("regex", lit).matches(v)
    if op in ORDER_OPS:
        c = opa_order(v, unkey(lit))
        return {"lt": c < 0, "le": c <= 0, "gt": c > 0, "ge": c >= 0}[op]
    if op == "type":
        return type_name(v) == lit
    raise ValueError(op)


str_holds = test_holds


# ---------------------------------------------------------------- concrete evaluation
def lookup(request: dict, path) -> str:
    cur = request
    for p in path:
        if p == LEN:
            if isinstance(cur, list):
                return key(len(cur))
            return "\x00notarray"
        if isinstance(p, int):
            if not isinstance(cur, list) or not 0 <= p < len(cur):
                return UNDEF
        elif not isinstance(cur, dict) or p not in cur:
            return UNDEF
        cur = cur[p]
    return key(cur)


def evaluate(f, request: dict) -> bool:
    """Evaluate on a concrete JSON input. Independent of ``Domain``: used to test the domain abstraction."""
    if isinstance(f, Const):
        return f.val
    if isinstance(f, In):
        return (lookup(request, f.path) in f.keys) != f.neg
    if isinstance(f, Same):
        return lookup(request, f.a) == lookup(request, f.b)
    if isinstance(f, Str):
        return str_holds(lookup(request, f.path), f.op, f.lit)
    if isinstance(f, And):
        return all(evaluate(g, request) for g in f.items)
    if isinstance(f, Or):
        return any(evaluate(g, request) for g in f.items)
    return not evaluate(f.item, request)


# ---------------------------------------------------------------- domain
class DomainError(ValueError):
    pass


def _pk(p):
    return tuple((0, x) if isinstance(x, int) else (1, x) for x in p)


class Domain:
    """Finite value lists for every path used by a set of formulas (one domain per compared policy pair).

    Leaf paths get ``UNDEF``, their literals and fresh values; array lengths (``path + (LEN,)``) get ``UNDEF`` and
    ``0..BOUND``; leaves that are array elements cannot be undefined while the element exists, so they get no
    ``UNDEF`` (in a ``Same`` group with fields the lists then differ only by ``UNDEF``, and gates compare values,
    not positions). A path that is a prefix of another path is an object (or an array, when it has a length). An object
    that a formula tests itself (``has_field``, truthiness) gets a state attribute ``path + (STATE,)`` with values
    absent, each scalar literal it is compared with, and ``OBJECT``; every atom below it is guarded by that state,
    so a non-object state makes the descendants undefined (``simplify``). Objects that no formula tests are always
    present: absence and an object with no modelled field agree on every atom below them.
    """

    def __init__(self, formulas, fixed=None):
        self.fixed = dict(fixed or {})
        lits, groups, strs = {}, {}, {}
        for f in formulas:
            for a in atoms(f):
                if isinstance(a, Str):
                    lits.setdefault(a.path, set())
                    strs.setdefault(a.path, set()).add((a.op, a.lit))
                elif isinstance(a, In):
                    lits.setdefault(a.path, set()).update(a.keys)
                else:
                    lits.setdefault(a.a, set())
                    lits.setdefault(a.b, set())
                    groups.setdefault(a.a, {a.a}).add(a.b)
                    groups.setdefault(a.b, {a.b}).add(a.a)
        for p in list(lits):                 # every array path also gets a length attribute
            for j, seg in enumerate(p):
                if isinstance(seg, int):
                    lits.setdefault(p[:j] + (LEN,), set())
        allp = sorted(lits, key=_pk)
        self.arrays = {p[:-1] for p in allp if p and p[-1] == LEN}
        self.objects, self.tested = set(), set()
        for p in allp:
            if p and p[-1] == LEN:
                continue
            if p in self.arrays or any(q != p and q[:len(p)] == p for q in allp):
                if any(k != UNDEF and isinstance(unkey(k), (dict, list)) for k in lits[p]) or p in groups \
                        or p in strs:
                    raise DomainError(f"path {p} is compared as a value and is also an object or array")
                if p not in self.arrays:
                    self.objects.add(p)
                    if lits[p]:
                        self.tested.add(p)
        self._lits = lits
        paths = [p for p in allp if p not in self.objects and p not in self.arrays]
        paths += [o + (STATE,) for o in sorted(self.tested, key=_pk)]
        paths.sort(key=_pk)
        comp = {p: {p} for p in paths}
        for p, g in groups.items():
            merged = set().union(*(comp[x] for x in g))
            for x in merged:
                comp[x] = merged
        self.paths = tuple(paths)
        self.groups = []
        seen = set()
        for p in paths:
            c = frozenset(comp[p])
            if c not in seen:
                seen.add(c)
                self.groups.append(tuple(sorted(c, key=_pk)))
        self.values = {}
        for g in self.groups:
            if g[0][-1] == LEN:
                self.values[g[0]] = (UNDEF,) + tuple(key(n) for n in range(BOUND + 1))
                continue
            if g[0][-1] == STATE:
                o = g[0][:-1]
                sc = tuple(sorted(k for k in lits[o] if k != UNDEF))
                self.values[g[0]] = (sc + (OBJECT,)) if isinstance(o[-1], int) else (UNDEF,) + sc + (OBJECT,)
                continue
            ks = set().union(*(lits[p] for p in g)) - {UNDEF}
            nfresh = len(g)
            if any(p in strs for p in g):
                if len(g) > 1:
                    raise DomainError("value test on a path compared with another path")
                if all(op in ("prefix", "suffix") for op, _ in strs[g[0]]):
                    ks |= self._string_witnesses(ks, strs[g[0]])
                else:
                    ks |= self._witnesses(ks, strs[g[0]])
                    nfresh = 0
            fresh, i = [], 0
            while len(fresh) < nfresh:
                k = key(f"other{i}")
                i += 1
                if k not in ks:
                    fresh.append(k)
            vals = tuple(sorted(ks)) + tuple(fresh)
            for p in g:
                self.values[p] = vals if isinstance(p[-1], int) else (UNDEF,) + vals
        self.sizes = tuple(len(self.values[p]) for p in self.paths)

    def _guard(self, path):
        """Condition that every tested object strictly above ``path`` is an object."""
        return conj(*[In(o + (STATE,), frozenset({OBJECT})) for o in sorted(self.tested, key=_pk)
                      if len(o) < len(path) and path[:len(o)] == o])

    @staticmethod
    def _string_witnesses(ks, tests):
        """Values that realise every combination of prefix and suffix tests that some string realises.

        For a string x that equals no literal, let p be the longest tested prefix of x and s the longest tested
        suffix. ``p + sep + s``, with ``sep`` a character in no literal, has exactly the tested prefixes of p (any
        longer one would contain ``sep``), exactly the tested suffixes of s, and equals no literal; so it agrees
        with x on every atom. A non-string value is added because it fails even the empty prefix.
        """
        texts = [unkey(k) for k in ks if isinstance(unkey(k), str)] + [lit for _, lit in tests]
        sep = next(c for c in "~|^#%" + "".join(chr(0x100 + i) for i in range(64)) if not any(c in t for t in texts))
        pre = sorted({lit for op, lit in tests if op == "prefix"} | {""})
        suf = sorted({lit for op, lit in tests if op == "suffix"} | {""})
        out = {key(a + sep + b) for a in pre for b in suf}
        n = 7
        while key(n) in ks:
            n += 1
        out.add(key(n))
        return out

    @staticmethod
    def _witnesses(ks, tests):
        """Non-literal values realising every combination of outcomes of ``tests`` that a non-literal JSON value
        realises (a literal is in the domain already).

        Candidates cover each kind of value: strings from the product automaton of the string tests and of
        equality with each string literal (``relang.witnesses``, complete for strings); numbers at each order
        threshold and numeric literal, between consecutive ones and beyond both ends (every number lies in one of
        those intervals or is a threshold); ``null``, ``true`` and ``false``; and an array and an object when a type
        test is present (otherwise they test like a non-literal string). One candidate is kept per outcome vector.
        """
        tests = sorted(tests)
        lit_vals = [unkey(k) for k in ks]
        cands = []
        str_tests = [(op, lit) for op, lit in tests if op in STRING_OPS]
        str_lits = sorted(v for v in lit_vals if isinstance(v, str))
        try:
            langs = [relang.language(op, lit) for op, lit in str_tests] + \
                [relang.language("equal", v) for v in str_lits]
            ws = relang.witnesses(langs)
        except relang.RegexUnsupported as ex:
            raise DomainError(str(ex))
        n = len(str_tests)
        cands += [w for vec, w in sorted(ws.items(), key=lambda x: (len(x[1]), x[1])) if not any(vec[n:])]
        nums = sorted({unkey(lit) for op, lit in tests if op in ORDER_OPS} |
                      {v for v in lit_vals if type_name(v) == "number"})
        if nums:
            cands += [nums[0] - 1, nums[-1] + 1] + nums
            for a, b in zip(nums, nums[1:]):
                m = (a + b) / 2
                if not a < m < b:
                    raise DomainError("numeric thresholds too close to separate")
                cands.append(m)
        else:
            cands.append(7)
        cands += [None, True, False]
        if any(op == "type" for op, _ in tests):
            cands += [["w"], {"w": 0}]
        out, seen = set(), set()
        for c in cands:
            k = key(c)
            if k in ks:
                continue
            sig = tuple(test_holds(k, op, lit) for op, lit in tests)
            if sig not in seen:
                seen.add(sig)
                out.add(k)
        return out

    def simplify(self, f):
        """Rewrite atoms to the domain's attributes: object and array tests become state or length tests, and
        every atom below a tested object is guarded by that object's state."""
        if isinstance(f, In):
            path, ks = f.path, f.keys
            if path in self.objects and path not in self.tested:
                base = Const(f.neg)          # always present as an object: equals no scalar literal, not UNDEF
                return base
            if path in self.tested:
                atom = In(path + (STATE,), ks, f.neg)
            elif path in self.arrays:
                atom = In(path + (LEN,), frozenset({UNDEF})) if UNDEF in ks else FALSE
                atom = neg(atom) if f.neg else atom
            else:
                atom = f
            g = self._guard(path)
            if g == TRUE:
                return atom
            return disj(conj(g, atom), conj(neg(g), Const((UNDEF in ks) != f.neg)))
        if isinstance(f, Str):
            return conj(self._guard(f.path), f)
        if isinstance(f, Same):
            ga, gb = self._guard(f.a), self._guard(f.b)
            if ga == TRUE and gb == TRUE:
                return f
            ua, ub = In(f.a, frozenset({UNDEF})), In(f.b, frozenset({UNDEF}))
            return disj(conj(ga, gb, f), conj(neg(ga), neg(gb)), conj(neg(ga), gb, ub), conj(ga, neg(gb), ua))
        if isinstance(f, (And, Or)):
            parts = [self.simplify(g) for g in f.items]
            return conj(*parts) if isinstance(f, And) else disj(*parts)
        if isinstance(f, Not):
            return neg(self.simplify(f.item))
        return f

    def eval_point(self, f, point) -> bool:
        """Evaluate a simplified formula at a domain point (attribute value indices)."""
        val = {p: self.values[p][i] for p, i in zip(self.paths, point)}

        def ev(g):
            if isinstance(g, Const):
                return g.val
            if isinstance(g, In):
                return (val[g.path] in g.keys) != g.neg
            if isinstance(g, Str):
                return str_holds(val[g.path], g.op, g.lit)
            if isinstance(g, Same):
                return val[g.a] == val[g.b]
            if isinstance(g, And):
                return all(ev(x) for x in g.items)
            if isinstance(g, Or):
                return any(ev(x) for x in g.items)
            return not ev(g.item)
        return ev(f)

    @property
    def n_points(self) -> int:
        n = 1
        for s in self.sizes:
            n *= s
        return n

    def points(self):
        return product(*(range(s) for s in self.sizes))

    def request(self, point) -> dict:
        """The JSON input for a domain point (dead elements, absent arrays and absent objects are dropped)."""
        tree: dict = {}

        def node(pre):
            cur = tree
            for seg in pre:
                cur = cur.setdefault(seg, {})
            return cur

        for o in sorted(self.objects, key=_pk):
            node(o)
        vals = dict(zip(self.paths, point))
        for p in self.paths:
            node(p[:-1])
            if p[-1] in (LEN, STATE):
                continue
            k = self.values[p][vals[p]]
            if k != UNDEF:
                node(p[:-1])[p[-1]] = unkey(k)

        def build(n, path):
            if path in self.tested:
                k = self.values[path + (STATE,)][vals[path + (STATE,)]]
                if k == UNDEF:
                    return UNDEF
                if k != OBJECT:
                    return unkey(k)
            if path in self.arrays:
                k = self.values[path + (LEN,)][vals[path + (LEN,)]]
                if k == UNDEF:
                    return UNDEF
                out = []
                for i in range(unkey(k)):
                    v = n.get(i, {}) if isinstance(n, dict) else {}
                    out.append(build(v, path + (i,)) if isinstance(v, dict) else v)
                return out
            if not isinstance(n, dict):
                return n
            res = {}
            for kk, v in n.items():
                b = build(v, path + (kk,))
                if b is not UNDEF:
                    res[kk] = b
            return res

        out = build(tree, ())
        for k, v in self.fixed.items():
            if not isinstance(v, (dict, list, str, int, float, bool)) and v is not None:
                continue                  # front.ABSENT: the field is absent
            if k in out:
                raise DomainError(f"fixed input field {k} is also modelled")
            out[k] = json.loads(json.dumps(v))
        return out

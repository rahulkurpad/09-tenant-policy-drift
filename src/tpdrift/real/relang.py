"""Regular string languages for the real-policy front end: a parser for a stated subset of RE2 syntax, Thompson
NFAs, and witness strings for every realisable combination of membership in several languages.

``regex.match(pattern, s)`` in OPA is an unanchored RE2 search. The supported subset is: literal characters,
``.`` (any character except newline), bracket classes with ranges and negation, the Perl classes ``\\d \\w \\s``
and their negations, escaped punctuation, ``\\n \\t \\r \\f \\v``, grouping ``( )``, ``(?: )`` and ``(?P<name> )``,
alternation, the repetitions ``* + ?`` (greedy or lazy, which match the same language) and ``{n}``, ``{n,}``,
``{n,m}`` with bounds up to 32, and ``^`` / ``$`` meaning start and end of the text (RE2 without the ``m`` flag).
Everything else (flags, ``\\b``, Unicode classes, ``\\A``/``\\z``, octal or hex escapes) raises
``RegexUnsupported``.

Prefix, suffix and substring tests and equality with a literal are built as languages of the same kind, so one
product construction (``witnesses``) yields, for a list of languages, one shortest string for each vector of
memberships that some string realises. That set is complete by construction: the breadth-first search visits every
reachable state of the product of the subset automata, over a partition of the code points into classes that no
language distinguishes.
"""
from __future__ import annotations

from collections import deque

MAXCP = 0x10FFFF
SURR = (0xD800, 0xDFFF)
REPEAT_MAX = 32
PERL = {
    "d": ((48, 57),),
    "w": ((48, 57), (65, 90), (95, 95), (97, 122)),
    "s": ((9, 10), (12, 13), (32, 32)),
}


class RegexUnsupported(ValueError):
    pass


def _norm(iv):
    out = []
    for a, b in sorted(iv):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return tuple(out)


def _neg(iv):
    out, lo = [], 0
    for a, b in _norm(iv):
        if a > lo:
            out.append((lo, a - 1))
        lo = b + 1
    if lo <= MAXCP:
        out.append((lo, MAXCP))
    return tuple(out)


ANY = ((0, MAXCP),)
DOT = _neg(((10, 10),))


# ---------------------------------------------------------------- parser (AST: tuples)
# ("set", intervals) | ("cat", [..]) | ("alt", [..]) | ("rep", node, lo, hi or None) | ("bol",) | ("eol",) | ("eps",)
class _P:
    def __init__(self, s):
        self.s, self.i = s, 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else None

    def take(self):
        c = self.peek()
        if c is None:
            raise RegexUnsupported("unexpected end of pattern")
        self.i += 1
        return c

    def alt(self):
        items = [self.cat()]
        while self.peek() == "|":
            self.i += 1
            items.append(self.cat())
        return items[0] if len(items) == 1 else ("alt", items)

    def cat(self):
        items = []
        while self.peek() not in (None, "|", ")"):
            items.append(self.repeat())
        return ("eps",) if not items else items[0] if len(items) == 1 else ("cat", items)

    def repeat(self):
        node = self.atom()
        done = False
        while True:
            c = self.peek()
            if c in ("*", "+", "?"):
                self.i += 1
                lo, hi = {"*": (0, None), "+": (1, None), "?": (0, 1)}[c]
            elif c == "{" and self._is_bound():
                lo, hi = self._bound()
            else:
                return node
            if done:
                raise RegexUnsupported("nested repetition")      # RE2 rejects a** and a{2}{3}
            done = True
            if node[0] in ("bol", "eol"):
                raise RegexUnsupported("repeated anchor")
            if self.peek() == "?":
                self.i += 1          # lazy: same language
            node = ("rep", node, lo, hi)

    def _is_bound(self):
        j = self.s.find("}", self.i)
        body = self.s[self.i + 1:j] if j > 0 else ""
        parts = body.split(",")
        return j > 0 and len(parts) <= 2 and parts[0].isdigit() and all(p.isdigit() or p == "" for p in parts[1:])

    def _bound(self):
        j = self.s.index("}", self.i)
        parts = self.s[self.i + 1:j].split(",")
        self.i = j + 1
        lo = int(parts[0])
        hi = lo if len(parts) == 1 else (None if parts[1] == "" else int(parts[1]))
        if lo > REPEAT_MAX or (hi is not None and (hi > REPEAT_MAX or hi < lo)):
            raise RegexUnsupported("repetition bound")
        return lo, hi

    def atom(self):
        c = self.take()
        if c == "(":
            if self.s.startswith("?:", self.i):
                self.i += 2
            elif self.s.startswith("?P<", self.i):
                j = self.s.find(">", self.i)
                if j < 0:
                    raise RegexUnsupported("group name")
                self.i = j + 1
            elif self.peek() == "?":
                raise RegexUnsupported("group flags")
            node = self.alt()
            if self.take() != ")":
                raise RegexUnsupported("unbalanced group")
            return node
        if c == ")":
            raise RegexUnsupported("unbalanced group")
        if c == "^":
            return ("bol",)
        if c == "$":
            return ("eol",)
        if c == ".":
            return ("set", DOT)
        if c == "[":
            return ("set", self.cls())
        if c == "\\":
            return ("set", self.escape(False))
        if c in "*+?":
            raise RegexUnsupported("missing argument to repetition")
        return ("set", ((ord(c), ord(c)),))

    def escape(self, in_class):
        c = self.take()
        if c.lower() in PERL:
            iv = PERL[c.lower()]
            return _neg(iv) if c.isupper() else iv
        simple = {"n": 10, "t": 9, "r": 13, "f": 12, "v": 11}
        if c in simple:
            return ((simple[c], simple[c]),)
        if not c.isalnum() and c.isascii():
            return ((ord(c), ord(c)),)
        raise RegexUnsupported("escape \\" + c)

    def cls(self):
        neg = False
        if self.peek() == "^":
            neg, self.i = True, self.i + 1
        iv, first = [], True
        while True:
            c = self.take()
            if c == "]" and not first:
                break
            first = False
            if c == "[" and self.peek() == ":":
                raise RegexUnsupported("POSIX class")
            if c == "\\":
                lo_iv = self.escape(True)
            else:
                lo_iv = ((ord(c), ord(c)),)
            if self.peek() == "-" and self.i + 1 < len(self.s) and self.s[self.i + 1] != "]":
                if len(lo_iv) != 1 or lo_iv[0][0] != lo_iv[0][1]:
                    raise RegexUnsupported("range from a class")
                self.i += 1
                d = self.take()
                hi_iv = self.escape(True) if d == "\\" else ((ord(d), ord(d)),)
                if len(hi_iv) != 1 or hi_iv[0][0] != hi_iv[0][1] or hi_iv[0][0] < lo_iv[0][0]:
                    raise RegexUnsupported("character range")
                iv.append((lo_iv[0][0], hi_iv[0][0]))
            else:
                iv.extend(lo_iv)
        iv = _norm(iv)
        return _neg(iv) if neg else iv


def parse(pattern: str):
    p = _P(pattern)
    node = p.alt()
    if p.i != len(pattern):
        raise RegexUnsupported("unbalanced group")
    return node


def literal(s: str):
    return ("cat", [("set", ((ord(c), ord(c)),)) for c in s]) if s else ("eps",)


def language(op: str, arg: str):
    """AST of the strings with: op 'regex' (RE2 search for ``arg``), 'prefix', 'suffix', 'contains', 'equal'."""
    star = ("rep", ("set", ANY), 0, None)
    if op == "regex":
        return ("cat", [star, parse(arg), star])
    lit = literal(arg)
    return {"prefix": ("cat", [("bol",), lit, star]), "suffix": ("cat", [star, lit, ("eol",)]),
            "contains": ("cat", [star, lit, star]), "equal": ("cat", [("bol",), lit, ("eol",)])}[op]


# ---------------------------------------------------------------- Thompson NFA
class NFA:
    """States 0..n-1; ``chars[s]`` = [(intervals, t)], ``eps[s]`` = [(kind, t)] with kind '', 'bol' or 'eol'.

    The pattern is embedded in a search for ``regex``; for the other ops the AST anchors itself with bol/eol.
    """

    def __init__(self, ast):
        self.chars, self.eps = [], []
        self.start, self.accept = self._build(ast)

    def _new(self):
        self.chars.append([])
        self.eps.append([])
        return len(self.chars) - 1

    def _build(self, n):
        k = n[0]
        if k == "set":
            a, b = self._new(), self._new()
            self.chars[a].append((n[1], b))
            return a, b
        if k in ("eps", "bol", "eol"):
            a, b = self._new(), self._new()
            self.eps[a].append(("" if k == "eps" else k, b))
            return a, b
        if k == "cat":
            s, e = self._build(n[1][0])
            for x in n[1][1:]:
                s2, e2 = self._build(x)
                self.eps[e].append(("", s2))
                e = e2
            return s, e
        if k == "alt":
            a, b = self._new(), self._new()
            for x in n[1]:
                s, e = self._build(x)
                self.eps[a].append(("", s))
                self.eps[e].append(("", b))
            return a, b
        _, sub, lo, hi = n
        a = self._new()
        cur = a
        for _ in range(lo):
            s, e = self._build(sub)
            self.eps[cur].append(("", s))
            cur = e
        if hi is None:
            s, e = self._build(sub)
            self.eps[cur].append(("", s))
            self.eps[e].append(("", s))
            b = self._new()
            self.eps[cur].append(("", b))
            self.eps[e].append(("", b))
            return a, b
        b = self._new()
        self.eps[cur].append(("", b))
        for _ in range(hi - lo):
            s, e = self._build(sub)
            self.eps[cur].append(("", s))
            self.eps[e].append(("", b))
            cur = e
        return a, b

    def closure(self, states, at_start, at_end=False):
        seen, stack = set(states), list(states)
        while stack:
            s = stack.pop()
            for kind, t in self.eps[s]:
                if t in seen or (kind == "bol" and not at_start) or (kind == "eol" and not at_end):
                    continue
                seen.add(t)
                stack.append(t)
        return frozenset(seen)

    def step(self, states, cp):
        return frozenset(t for s in states for iv, t in self.chars[s] if any(a <= cp <= b for a, b in iv))

    def accepts_from(self, states, at_start):
        return self.accept in self.closure(states, at_start, True)

    def matches(self, text: str) -> bool:
        cur = self.closure({self.start}, True)
        for ch in text:
            cur = self.closure(self.step(cur, ord(ch)), False)
            if not cur:
                return False
        return self.accepts_from(cur, not text)


def _all_intervals(nfas):
    for m in nfas:
        for row in m.chars:
            for iv, _ in row:
                yield iv


def alphabet(nfas) -> list:
    """One representative code point for every class of code points that no transition distinguishes."""
    cuts = {0, MAXCP + 1, SURR[0], SURR[1] + 1}
    for iv in _all_intervals(nfas):
        for a, b in iv:
            cuts.add(a)
            cuts.add(b + 1)
    cuts = sorted(cuts)
    reps = []
    for a, b in zip(cuts, cuts[1:]):
        lo, hi = a, b - 1
        if SURR[0] <= lo <= SURR[1]:
            continue
        if lo <= 0x7A and hi >= 0x61:
            reps.append(max(lo, 0x61))          # a lower-case letter when the class has one
        elif lo <= 0x7E and hi >= 0x20:
            reps.append(max(lo, 0x20))          # else printable ASCII
        else:
            reps.append(lo)
    return sorted(reps, key=lambda c: (not 0x20 <= c <= 0x7E, c))   # printable first, so witnesses read well


MAX_STATES = 200_000


def witnesses(asts) -> dict:
    """{membership vector: shortest string realising it} for the languages ``asts`` (breadth-first, so shortest)."""
    nfas = [NFA(a) for a in asts]
    reps = alphabet(nfas)
    init = tuple(m.closure({m.start}, True) for m in nfas)
    out = {}

    def vec(state, at_start):
        return tuple(m.accepts_from(s, at_start) for m, s in zip(nfas, state))

    seen = {(True, init): ""}           # the start flag is part of the state: '^' edges differ at position 0
    q = deque([(True, init)])
    while q:
        node = q.popleft()
        first, st = node
        w = seen[node]
        out.setdefault(vec(st, first), w)
        for cp in reps:
            nxt = (False, tuple(m.closure(m.step(s, cp), False) for m, s in zip(nfas, st)))
            if nxt not in seen:
                if len(seen) >= MAX_STATES:
                    raise RegexUnsupported("string language product too large")
                seen[nxt] = w + chr(cp)
                q.append(nxt)
    return out

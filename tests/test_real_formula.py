"""Domain abstraction for real policies: every concrete input behaves like some domain point, and domain points
evaluate the same through the attribute view and through the JSON input they stand for."""
import random
from itertools import product

from tpdrift.real import formula as FM
from tpdrift.real import gates as G
from tpdrift.real.formula import UNDEF, And, In, Not, Or, Same, Str, key

PATHS = [("a",), ("b", "c"), ("b", "d"), ("e",)]
LITS = ["x", "xy", "yx", 1, True, False]


def rand_atom(rng):
    k = rng.random()
    p = rng.choice(PATHS)
    if k < 0.15:
        q = rng.choice([x for x in PATHS if x != p])
        return Same(*sorted([p, q]))
    if k < 0.3 and p != ("a",):
        return Str(p, rng.choice(["prefix", "suffix"]), rng.choice(["x", "y", "xy"]))
    ks = {key(v) for v in rng.sample(LITS, rng.randint(1, 2))}
    if rng.random() < 0.3:
        ks.add(UNDEF)
    return In(p, frozenset(ks), rng.random() < 0.4)


def rand_formula(rng, depth=3):
    if depth == 0 or rng.random() < 0.3:
        return rand_atom(rng)
    k = rng.random()
    if k < 0.2:
        return Not(rand_formula(rng, depth - 1))
    items = tuple(rand_formula(rng, depth - 1) for _ in range(rng.randint(2, 3)))
    return And(items) if k < 0.6 else Or(items)


def rand_input(rng):
    pool = LITS + ["xzy", "yy", "", 7, None, [1], {"q": 1}]
    out = {}
    for p in PATHS:
        if rng.random() < 0.25:
            continue
        cur = out
        for seg in p[:-1]:
            cur = cur.setdefault(seg, {})
        cur[p[-1]] = rng.choice(pool)
    return out


def domain_or_none(fs):
    """Domains the front end would refuse (string tests on a path in a Same group) are skipped and counted."""
    try:
        return FM.Domain(fs)
    except FM.DomainError:
        return None


def test_points_agree_with_their_inputs():
    rng = random.Random(1)
    n = 0
    for _ in range(150):
        f = rand_formula(rng)
        dom = domain_or_none([f])
        if dom is None:
            continue
        n += 1
        g = dom.simplify(f)
        for p in dom.points():
            assert dom.eval_point(g, p) == FM.evaluate(f, dom.request(p))
    assert n > 100


def test_every_concrete_input_has_a_matching_point():
    rng = random.Random(2)
    for _ in range(80):
        fs = [rand_formula(rng) for _ in range(2)]
        ats = sorted({a for f in fs for a in FM.atoms(f)}, key=repr)
        dom = domain_or_none(fs)
        if dom is None:
            continue
        seen = {tuple(FM.evaluate(a, dom.request(p)) for a in ats) for p in dom.points()}
        for _ in range(200):
            x = rand_input(rng)
            assert tuple(FM.evaluate(a, x) for a in ats) in seen


def test_arrays_and_tested_objects():
    f = And((In(("o",), frozenset({UNDEF}), True), In(("o", "k"), frozenset({key(1)})),
             In(("l", 0, "v"), frozenset({key("x")})), In(("l", FM.LEN), frozenset({key(1), key(2)}))))
    dom = FM.Domain([f])
    assert ("o",) in dom.tested and ("l",) in dom.arrays
    g = dom.simplify(f)
    hits = [dom.request(p) for p in dom.points() if dom.eval_point(g, p)]
    assert hits and all(FM.evaluate(f, r) for r in hits)
    assert {"o": {"k": 1}, "l": [{"v": "x"}]} in hits


def test_gates_agree_on_random_pairs():
    rng = random.Random(3)
    for _ in range(60):
        a, b = rand_formula(rng), rand_formula(rng)
        dom = domain_or_none([a, b])
        if dom is None:
            continue
        ga, gb = dom.simplify(a), dom.simplify(b)
        dense = G.dense_compare(dom, ga, gb)
        bdd = G.bdd_compare(dom, ga, gb)
        smt = G.smt_compare(dom, ga, gb)
        graph, _, _ = G.graph_compare(dom, ga, gb, "allow")
        vols = (dense["permissive_volume"], dense["restrictive_volume"])
        assert (bdd["permissive_volume"], bdd["restrictive_volume"]) == vols
        assert (graph["permissive_volume"], graph["restrictive_volume"]) == vols
        assert (smt["permissive"], smt["restrictive"]) == (vols[0] > 0, vols[1] > 0)
        deny, _, _ = G.graph_compare(dom, ga, gb, "deny")
        assert (deny["permissive_volume"], deny["restrictive_volume"]) == vols


# ---------------------------------------------------------------- value tests beyond prefix and suffix
RICH_PATHS = [("a",), ("b", "c"), ("e",), ("l", 0), ("l", 1)]
RICH_LITS = ["x", "ab*", "ext/v1", 1, 2.5, 7, True, False, None]
RICH_TESTS = [("contains", "*"), ("regex", "^ext/v[0-9]+$"), ("regex", "@[a-z]+:[a-f0-9]{2,}"), ("prefix", "e"),
              ("suffix", "1"), ("lt", key(2)), ("ge", key(2.5)), ("gt", key(-1)), ("type", "string"),
              ("type", "number"), ("type", "null"), ("type", "array"), ("type", "object"), ("type", "boolean")]


def _guard(atom, paths):
    """Element atoms hold only under their length condition, as the front end always writes them."""
    gs = [In(("l", FM.LEN), frozenset(key(n) for n in range(q[1] + 1, FM.BOUND + 1))) for q in paths if q[0] == "l" and isinstance(q[1], int)]
    return And(tuple(gs) + (atom,)) if gs else atom


def rich_atom(rng):
    a = _rich_atom(rng)
    paths = [a.a, a.b] if isinstance(a, Same) else [a.path]
    return _guard(a, paths)


def _rich_atom(rng):
    k = rng.random()
    p = rng.choice(RICH_PATHS)
    if k < 0.1:
        q = rng.choice([x for x in RICH_PATHS if x != p])
        return Same(*sorted([p, q], key=repr))
    if k < 0.55:
        op, lit = rng.choice(RICH_TESTS)
        return Str(p, op, lit)
    if k < 0.65:
        return In(("l", FM.LEN), frozenset({key(n) for n in rng.sample([0, 1, 2], 2)}))
    ks = {key(v) for v in rng.sample(RICH_LITS, rng.randint(1, 2))}
    if rng.random() < 0.3 and p[0] != "l":
        ks.add(UNDEF)
    return In(p, frozenset(ks), rng.random() < 0.4)


def rich_formula(rng, depth=3):
    if depth == 0 or rng.random() < 0.3:
        return rich_atom(rng)
    k = rng.random()
    if k < 0.2:
        return Not(rich_formula(rng, depth - 1))
    items = tuple(rich_formula(rng, depth - 1) for _ in range(rng.randint(2, 3)))
    return And(items) if k < 0.6 else Or(items)


def rich_input(rng):
    pool = RICH_LITS + ["", "e1", "ext/v12", "ext/v", "q@ab:ff", "e*1", -3, 0, 2, 3, 100, [], ["x"], {}, {"q": 1}]
    out = {}
    for p in (("a",), ("b", "c"), ("e",)):
        if rng.random() < 0.25:
            continue
        cur = out
        for seg in p[:-1]:
            cur = cur.setdefault(seg, {})
        cur[p[-1]] = rng.choice(pool)
    if rng.random() < 0.8:
        out["l"] = [rng.choice(pool) for _ in range(rng.randint(0, FM.BOUND))]
    return out


def test_rich_tests_points_agree_with_their_inputs():
    rng = random.Random(11)
    n = 0
    for _ in range(120):
        f = rich_formula(rng)
        dom = domain_or_none([f])
        if dom is None:
            continue
        n += 1
        g = dom.simplify(f)
        for p in dom.points():
            assert dom.eval_point(g, p) == FM.evaluate(f, dom.request(p))
    assert n > 80


def test_rich_tests_every_concrete_input_has_a_matching_point():
    """Witnesses are complete: random JSON values (strings, numbers, null, booleans, arrays, objects) never show
    an outcome vector that no domain point has."""
    rng = random.Random(12)
    n = 0
    for _ in range(100):
        fs = [rich_formula(rng) for _ in range(2)]
        ats = sorted({a for f in fs for a in FM.atoms(f)}, key=repr)
        dom = domain_or_none(fs)
        if dom is None or dom.n_points > 200000:
            continue
        n += 1
        seen = {tuple(FM.evaluate(a, dom.request(p)) for a in ats) for p in dom.points()}
        for _ in range(300):
            x = rich_input(rng)
            assert tuple(FM.evaluate(a, x) for a in ats) in seen, x
    assert n > 40


def test_rich_gates_agree_on_random_pairs():
    rng = random.Random(13)
    n = 0
    for _ in range(100):
        a, b = rich_formula(rng), rich_formula(rng)
        dom = domain_or_none([a, b])
        if dom is None or dom.n_points > 2_000_000:
            continue
        n += 1
        ga, gb = dom.simplify(a), dom.simplify(b)
        dense = G.dense_compare(dom, ga, gb)
        vols = (dense["permissive_volume"], dense["restrictive_volume"])
        bdd = G.bdd_compare(dom, ga, gb)
        assert (bdd["permissive_volume"], bdd["restrictive_volume"]) == vols
        smt = G.smt_compare(dom, ga, gb)
        assert (smt["permissive"], smt["restrictive"]) == (vols[0] > 0, vols[1] > 0)
        for kind in ("allow", "deny"):
            graph, _, _ = G.graph_compare(dom, ga, gb, kind)
            assert (graph["permissive_volume"], graph["restrictive_volume"]) == vols
    assert n > 30


def test_memoised_graph_gate_returns_the_tree_cells_in_order():
    rng = random.Random(14)
    n = 0
    for _ in range(80):
        a, b = rich_formula(rng), rich_formula(rng)
        dom = domain_or_none([a, b])
        if dom is None or dom.n_points > 500_000:
            continue
        ga, gb = dom.simplify(a), dom.simplify(b)
        for kind in ("allow", "deny"):
            tree, tc, _ = G.graph_compare(dom, ga, gb, kind, memo=False)
            dag, dc, _ = G.graph_compare(dom, ga, gb, kind, memo=True)
            assert dc == tc
            assert {k: dag[k] for k in tree} == tree
            n += 1
    assert n > 60


def _cube_points(cubes):
    out = set()
    for c in cubes:
        out |= set(product(*[[j for j in range(m.bit_length()) if m >> j & 1] for m in c]))
    return out


def test_absorption_keeps_the_union():
    rng = random.Random(15)
    n = 0
    for _ in range(300):
        f = Or(tuple(rich_formula(rng, 3) for _ in range(3)))
        dom = domain_or_none([f])
        if dom is None:
            continue
        cubes = G.dnf(dom.simplify(f), G.Fused(dom))
        if 1 < len(cubes) < 200:
            kept = G.absorb(cubes)
            assert len(kept) <= len(cubes) and _cube_points(kept) == _cube_points(cubes)
            n += 1
    assert n > 20

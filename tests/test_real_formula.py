"""Domain abstraction for real policies: every concrete input behaves like some domain point, and domain points
evaluate the same through the attribute view and through the JSON input they stand for."""
import random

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

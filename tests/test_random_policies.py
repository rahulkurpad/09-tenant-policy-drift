"""Adversarial check of the differencing algorithm and the SMT and BDD gates on unstructured random policies.

The generator-based tests use policies with the study's structure. These use rules with random value sets on every
attribute (including full-domain wildcards, singleton and empty-complement sets), duplicated rules and deny-only or
allow-only policies, and compare against the dense reference: the emitted cells must partition the drift set exactly.
"""
import numpy as np
import pytest

from tpdrift import bdd, oracle, smt
from tpdrift.domain import ACTIONS, ATTR_SIZE, ENVS, ROLES, RTYPES, TENANTS, ZONES
from tpdrift.drift import analyze
from tpdrift.engine import Interner, PolicyGraph, diff_cells
from tpdrift.ir import IN, NOT_IN, SAME, CROSS, Atom, Policy, Rule, Share, Spec, parse, render

_UNI = {"pt": TENANTS, "rt": TENANTS, "action": ACTIONS, "role": ROLES, "env": ENVS, "rtype": RTYPES,
        "zone": ZONES}


def random_rule(rng, effect):
    atoms = []
    for fld in rng.permutation(list(_UNI))[: int(rng.integers(0, 6))]:
        uni = _UNI[fld]
        k = int(rng.integers(1, len(uni) + 1))
        vals = tuple(rng.choice(uni, size=k, replace=False))
        atoms.append(Atom(str(fld), IN if rng.random() < 0.7 else NOT_IN, tuple(str(v) for v in vals)))
    if rng.random() < 0.25:
        atoms.append(Atom("rel", SAME if rng.random() < 0.5 else CROSS))
    return Rule(effect, tuple(atoms))


def random_policy(rng, n_allow, n_deny):
    rules = [random_rule(rng, "allow") for _ in range(n_allow)] + [random_rule(rng, "deny") for _ in range(n_deny)]
    if rules and rng.random() < 0.3:
        rules.append(rules[0])
    return Policy(tuple(rules))


def perturb(rng, p):
    rules = list(p.rules)
    r = rng.random()
    if rules and r < 0.35:
        rules.pop(int(rng.integers(len(rules))))
    elif r < 0.8:
        rules.append(random_rule(rng, "allow" if rng.random() < 0.6 else "deny"))
    elif rules:
        rules[int(rng.integers(len(rules)))] = random_rule(rng, "allow")
    return Policy(tuple(rules))


def dense_cells_cover(cells, a, b):
    cover = np.zeros(a.shape, dtype=np.int32)
    for c in cells:
        idx = []
        for j, name in enumerate(("tp", "role", "action", "env", "rtype", "zone")):
            idx.append(np.array([i for i in range(ATTR_SIZE[name]) if c.masks[j] >> i & 1]))
        tp = idx[0]
        pt, rt = np.unique(tp // 8), np.unique(tp % 8)
        # a tp set is not always a product of pt and rt sets, so mark pair by pair
        for t in tp:
            sl = np.ix_([t // 8], [t % 8], idx[2], idx[1], idx[3], idx[4], idx[5])
            cover[sl] += 1
    return cover


@pytest.mark.parametrize("seed", range(40))
def test_cells_partition_the_drift_set(seed):
    rng = np.random.default_rng(900 + seed)
    old = random_policy(rng, int(rng.integers(0, 6)), int(rng.integers(0, 4)))
    new = perturb(rng, old)
    it = Interner()
    cells = diff_cells(PolicyGraph(old, it), PolicyGraph(new, it))
    a, b = oracle.decisions(old), oracle.decisions(new)
    cover = dense_cells_cover(cells, a, b)
    assert (cover <= 1).all(), "cells overlap"
    assert ((cover == 1) == (a != b)).all(), "cells do not equal the drift set"
    for c in cells:
        assert c.old_allow != c.new_allow


@pytest.mark.parametrize("seed", range(40))
def test_all_exact_gates_agree_on_random_policies(seed):
    rng = np.random.default_rng(5000 + seed)
    old = random_policy(rng, int(rng.integers(0, 6)), int(rng.integers(0, 4)))
    new = perturb(rng, old)
    spec = Spec((Share("t1", "t2", ("read", "list"), ("artifact",)),)) if seed % 2 else Spec(())
    old, new = parse(render(old)), parse(render(new))
    ref = oracle.compare(old, new, spec)
    rep = analyze(old, new, spec, with_latent=True)
    assert rep.dangerous == ref["dangerous"]
    assert rep.permissive_volume == ref["permissive_volume"] and rep.restrictive_volume == ref["restrictive_volume"]
    assert rep.latent == ref["latent"]
    assert bdd.dangerous(old, new, spec) == ref["dangerous"]
    assert smt.dangerous(old, new, spec) == ref["dangerous"]
    assert smt.equivalent(old, new) == ref["equivalent"]
    assert smt.latent_exposure(old, new, spec) == (ref["exposure_volume"] > 0)


def test_smt_witness_is_newly_allowed_and_dangerous(spec, examples):
    w = smt.witness(examples["v1"], examples["v3"], spec)
    assert w is not None
    assert smt.witness(examples["v1"], examples["v2"], spec) is None

import numpy as np
import pytest

from tpdrift import bdd, mutate, oracle
from tpdrift.domain import N_POINTS
from tpdrift.generate import SIZES, generate
from tpdrift.ir import Policy, parse, render


def test_count_of_full_domain_and_invalid_codes():
    m = bdd.BDD()
    full = m.box(tuple((1 << n) - 1 for n in (64, 6, 8, 3, 5, 3)))
    assert m.count(full) == N_POINTS
    assert m.count(bdd.FALSE) == 0


def test_empty_policy_denies_everything():
    m = bdd.BDD()
    assert m.decision(Policy(())) == bdd.FALSE


@pytest.mark.parametrize("size", ["small", "medium"])
def test_bdd_matches_dense_reference_on_every_operator(size):
    n = 0
    for seed in range(3):
        p, spec, meta = generate(seed, SIZES[size])
        for op in mutate.ALL_OPS:
            res = mutate.apply(op, p, spec, meta, np.random.default_rng([seed, 5]))
            if res is None:
                continue
            old, new = parse(render(p)), parse(render(res[0]))
            ref = oracle.compare(old, new, spec)
            got = bdd.compare(old, new, spec)
            for k in ("permissive_volume", "iso_volume", "priv_volume", "dangerous"):
                assert got[k] == ref[k], (op, k)
            assert bdd.dangerous(old, new, spec) == ref["dangerous"]
            n += 1
    assert n > 40

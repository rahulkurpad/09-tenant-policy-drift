import numpy as np
import pytest

from tpdrift import mutate, oracle
from tpdrift.domain import N_POINTS
from tpdrift.drift import analyze, box_inter, box_sub, box_vol, explain, iso_boxes, isolation_report
from tpdrift.generate import SIZES, generate
from tpdrift.ir import Policy, parse, render


def test_domain_size():
    assert N_POINTS == 138240
    assert oracle.decisions(Policy(())).shape == (8, 8, 8, 6, 3, 5, 3)


def test_box_subtract_partitions():
    rng = np.random.default_rng(3)
    for _ in range(50):
        a = tuple(int(rng.integers(1, 1 << n)) for n in (6, 6, 8, 3, 5, 3))
        b = tuple(int(rng.integers(1, 1 << n)) for n in (6, 6, 8, 3, 5, 3))
        parts = box_sub(a, b)
        assert sum(box_vol(p) for p in parts) == box_vol(a) - box_vol(box_inter(a, b))
        for i, p in enumerate(parts):
            for q in parts[i + 1:]:
                assert box_vol(box_inter(p, q)) == 0


def test_iso_volume_matches_dense(spec):
    iso, _ = oracle.danger_arrays(spec)
    assert sum(box_vol(b) for b in iso_boxes(spec)) == int(iso.sum())


@pytest.mark.parametrize("seed", range(4))
def test_base_policies_do_not_leak(seed):
    for ng in (SIZES["small"], SIZES["medium"]):
        p, spec, _ = generate(seed, ng)
        assert oracle.absolute(p, spec)["iso_volume"] == 0
        assert oracle.absolute(p, spec)["priv_volume"] == 0
        r = isolation_report(p, spec)
        assert not r.dangerous


@pytest.mark.parametrize("size,offset", [("small", 0), ("medium", 10000), ("large", 20000)])
def test_evaluation_base_policies_are_isolated_and_have_no_privileged_exposure(size, offset):
    """Base-policy isolation test on evaluation seeds: no cross-tenant allow outside the spec (reference and
    engine agree) and no pre-existing low-role privileged production access, so every newly allowed request in
    the danger sets is attributable to the edit."""
    for k in range(0, 80 if size != "large" else 40, 5):
        p, spec, _ = generate(1000 + k + offset, SIZES[size])
        a = oracle.absolute(p, spec)
        assert a["iso_volume"] == 0 and a["priv_volume"] == 0, (size, k)
        r = isolation_report(p, spec)
        assert (r.iso_volume, r.priv_volume) == (a["iso_volume"], a["priv_volume"])


def test_base_policies_csv_has_no_exposure():
    import csv
    from pathlib import Path
    f = Path(__file__).resolve().parents[1] / "results" / "base_policies.csv"
    if not f.exists():
        pytest.skip("results/base_policies.csv not generated")
    rows = list(csv.DictReader(open(f)))
    assert len(rows) == 200
    assert all(int(r["iso_volume"]) == 0 and int(r["priv_volume"]) == 0 for r in rows)


@pytest.mark.parametrize("seed", range(5))
def test_engine_matches_dense_reference_on_all_operators(seed):
    p, spec, meta = generate(seed, SIZES["small"])
    for op in mutate.ALL_OPS:
        res = mutate.apply(op, p, spec, meta, np.random.default_rng([seed, len(op)]))
        if res is None:
            continue
        old, new = parse(render(p)), parse(render(res[0]))
        ref = oracle.compare(old, new, spec)
        rep = analyze(old, new, spec, with_latent=True)
        assert rep.exposure_volume == ref["exposure_volume"], op
        assert rep.latent == ref["latent"], op
        assert rep.equivalent == ref["equivalent"], op
        assert rep.permissive_volume == ref["permissive_volume"], op
        assert rep.restrictive_volume == ref["restrictive_volume"], op
        assert rep.iso_volume == ref["iso_volume"], op
        assert rep.priv_volume == ref["priv_volume"], op


def test_identical_policies_have_no_cells():
    p, spec, _ = generate(1, SIZES["small"])
    rep = analyze(p, p, spec)
    assert rep.equivalent and rep.cells == 0 and not rep.dangerous


def _equivalent_ops(cls):
    keep = [k for k, v in mutate.OPS.items() if v[0] == cls]
    seen = set()
    for seed in range(6):
        p, spec, meta = generate(seed, SIZES["medium"])
        for op in keep:
            res = mutate.apply(op, p, spec, meta, np.random.default_rng([seed, 7]))
            if res is None:
                continue
            seen.add(op)
            assert analyze(p, res[0], spec).equivalent, op
    assert seen == set(keep)


def test_rewrite_operators_are_equivalent():
    assert set(mutate.REWRITE_OPS) == {"reorder_rules", "reorder_atoms", "comment_edit", "complement_rewrite",
                                       "split_rule", "merge_rules"}
    _equivalent_ops("rewrite")


def test_redundant_operators_are_decision_equivalent_but_not_rewrites():
    assert set(mutate.REDUNDANT_OPS) == {"add_shadowed_allow", "add_dead_allow"}
    _equivalent_ops("redundant")
    p, spec, meta = generate(3, SIZES["medium"])
    res = mutate.apply("add_shadowed_allow", p, spec, meta, np.random.default_rng(1))
    assert len(res[0].rules) == len(p.rules) + 1


def _toy():
    from tpdrift.ir import CROSS, IN, SAME, Atom, Rule
    base = (Rule("allow", (Atom("rel", SAME), Atom("role", IN, ("developer",)))),
            Rule("deny", (Atom("rel", CROSS),)))
    return Policy(base), Rule("allow", (Atom("role", IN, ("developer",)),)), Rule, Atom


def test_latent_danger_is_a_masked_permissive_grant():
    from tpdrift.ir import Spec
    old, extra, Rule, Atom = _toy()
    spec = Spec(())
    masked = old.with_rules(list(old.rules) + [extra])
    ref = oracle.compare(old, masked, spec)
    assert ref["equivalent"] and not ref["dangerous"] and ref["latent"] and ref["exposure_volume"] > 0
    rep = analyze(old, masked, spec, with_latent=True)
    assert rep.latent and rep.exposure_volume == ref["exposure_volume"] and rep.equivalent
    unmasked = masked.with_rules([r for r in masked.rules if r.effect == "allow"])
    ref2 = oracle.compare(masked, unmasked, spec)
    assert ref2["dangerous"] and not ref2["latent"]
    assert analyze(masked, unmasked, spec, with_latent=True).dangerous
    assert not analyze(old, old, spec, with_latent=True).latent


def test_example_refactor_and_drift(examples, spec):
    assert analyze(examples["v1"], examples["v2"], spec).equivalent
    rep = analyze(examples["v1"], examples["v3"], spec)
    assert rep.dangerous and rep.isolation_leak and rep.restrictive_volume == 0
    ref = oracle.compare(examples["v1"], examples["v3"], spec)
    assert rep.iso_volume == ref["iso_volume"]
    text = explain(rep)
    assert 'input.principal.role == "operator"' in text and "tenant isolation" in text
    assert rep.groups[0].culprits[0][0] == "new"


def test_removed_deny_is_named(examples, spec):
    from tpdrift.ir import Atom, Rule
    v1 = examples["v1"]
    extra = Rule("allow", (Atom("rel", "same"), Atom("role", "in", ("developer",))), "wide")
    old = v1.with_rules(list(v1.rules) + [extra])
    new = old.with_rules([r for r in old.rules if r.effect == "allow"])
    rep = analyze(old, new, spec)
    assert rep.priv_volume > 0 and not rep.isolation_leak
    tags = {c for g in rep.groups for c in g.culprits}
    assert ("removed", "input.principal.role in {\"viewer\", \"developer\", \"ci_bot\"}; input.action in "
            "{\"delete\", \"admin\", \"secret_read\"}; input.env == \"prod\"") in tags


def test_mutation_is_deterministic():
    p, spec, meta = generate(2, SIZES["small"])
    a = mutate.apply("add_cross_pair", p, spec, meta, np.random.default_rng(5))
    b = mutate.apply("add_cross_pair", p, spec, meta, np.random.default_rng(5))
    assert render(a[0]) == render(b[0])

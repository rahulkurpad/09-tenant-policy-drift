import numpy as np

from tpdrift import detectors
from tpdrift.ir import render
from tpdrift.generate import SIZES, generate
from tpdrift import mutate, oracle


def flags(old, new, spec):
    return {k: v[0] for k, v in detectors.run_all(render(old), render(new), spec, 1).items()}


def test_refactor_is_only_flagged_by_syntactic_gates(examples, spec):
    f = flags(examples["v1"], examples["v2"], spec)
    assert f["text"] and f["text_nc"] and f["canonical"]
    assert not (f["graph"] or f["exhaustive"] or f["sample_1k"] or f["sample_10k"])


def test_leak_is_flagged_by_semantic_gates(examples, spec):
    f = flags(examples["v1"], examples["v3"], spec)
    assert f["graph"] and f["exhaustive"] and f["lint"] and f["canonical"]
    assert f["sample_10k"]


def test_text_diff_ignores_blank_lines_only(examples, spec):
    t = render(examples["v1"])
    assert not detectors.text(t, t.replace("\n\n", "\n\n\n"), spec, None)
    assert detectors.text(t, t.replace("permit if", "permit  if", 1) + "# x\n", spec, None)
    assert not detectors.text_nc(t, t + "# x\n", spec, None)


def test_graph_agrees_with_reference_on_generated_pairs():
    n = 0
    for seed in range(4):
        p, spec, meta = generate(seed, SIZES["small"])
        for op in mutate.ALL_OPS:
            res = mutate.apply(op, p, spec, meta, np.random.default_rng([seed, 11]))
            if res is None or render(res[0]) == render(p):
                continue
            f = detectors.run_all(render(p), render(res[0]), spec, seed)
            assert f["graph"][0] == f["exhaustive"][0], op
            n += 1
    assert n > 40


def test_sampling_is_seeded(examples, spec):
    a = detectors.sample_1k(render(examples["v1"]), render(examples["v3"]), spec, np.random.default_rng(4))
    b = detectors.sample_1k(render(examples["v1"]), render(examples["v3"]), spec, np.random.default_rng(4))
    assert a == b


def test_bdd_and_targeted_gates_on_example(examples, spec):
    f = flags(examples["v1"], examples["v3"], spec)
    assert f["bdd"] and f["boundary_1k"]
    g = flags(examples["v1"], examples["v2"], spec)
    assert not (g["bdd"] or g["boundary_1k"])


def test_exact_gates_agree_and_samplers_are_sound():
    n = 0
    for seed in range(4):
        for ng in (SIZES["small"], SIZES["medium"]):
            p, spec, meta = generate(seed, ng)
            for op in mutate.ALL_OPS:
                res = mutate.apply(op, p, spec, meta, np.random.default_rng([seed, 13]))
                if res is None or render(res[0]) == render(p):
                    continue
                f = detectors.run_all(render(p), render(res[0]), spec, seed)
                assert f["bdd"][0] == f["exhaustive"][0] == f["graph"][0], op
                for g in ("sample_1k", "sample_10k", "boundary_1k"):
                    assert (not f[g][0]) or f["exhaustive"][0], (g, op)
                n += 1
    assert n > 100


def test_targeted_sampler_finds_a_single_request_leak_that_random_testing_misses():
    from tpdrift.ir import IN, Atom, Rule
    one = Rule("allow", (Atom("pt", IN, ("t1",)), Atom("rt", IN, ("t2",)), Atom("role", IN, ("ci_bot",)),
                         Atom("action", IN, ("admin",)), Atom("env", IN, ("stage",)), Atom("rtype", IN, ("secret",)),
                         Atom("zone", IN, ("partner",))), "audit")
    for seed in range(50):
        p, spec, _ = generate(seed, SIZES["small"])
        q = p.with_rules(list(p.rules) + [one])
        if oracle.compare(p, q, spec)["iso_volume"] == 1:
            break
    else:
        raise AssertionError("no seed where the audit rule leaks one request")
    old, new = render(p), render(q)
    assert detectors.boundary_1k(old, new, spec, np.random.default_rng(0))
    assert not detectors.sample_1k(old, new, spec, np.random.default_rng(0))


def test_targeted_sampler_is_seeded_and_quiet_without_a_rule_change(examples, spec):
    t = render(examples["v1"])
    assert not detectors.boundary_1k(t, t, spec, np.random.default_rng(0))
    a = detectors.boundary_1k(t, render(examples["v3"]), spec, np.random.default_rng(3))
    b = detectors.boundary_1k(t, render(examples["v3"]), spec, np.random.default_rng(3))
    assert a == b

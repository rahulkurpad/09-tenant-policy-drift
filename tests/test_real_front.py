"""OPA-tree front end: each supported construct agrees with OPA at every domain point; others are refused by name.

Needs an OPA binary (``OPA``, ``opa`` on PATH or ``.tools/opa``); skipped otherwise, like ``test_opa.py``.
"""
import numpy as np
import pytest

from tpdrift import oracle
from tpdrift.generate import SIZES, generate
from tpdrift.ir import render
from tpdrift.mutate import OPS, apply
from tpdrift.real import formula as FM
from tpdrift.real import front as F
from tpdrift.real import gates as G
from tpdrift.real import opa as O

OPA = O.find_opa()
pytestmark = pytest.mark.skipif(not OPA, reason="opa binary not found")

LIB = """package lib.x
is_update(review) if { review.operation == "UPDATE" }
"""

CASES = {
    "equality_and_defaults": """package t
default allow := false
allow if { input.a == "x"; input.b != 2 }
allow if { input.c = true }
""",
    "membership": """package t
allow if { input.a in {"x", "y"} }
allow if { not input.b in ["p"] }
""",
    "negation_hoists_call_arguments": """package t
f(x) if { x == 1 }
allow if { not f(input.y) }
allow if { not input.z != 1 }
allow if { not input.w == 1 }
""",
    "bare_refs_and_has_field": """package t
has_field(o, k) if { o[k] }
allow if { input.o.flag }
allow if { not has_field(input.o, "k") }
""",
    "object_get": """package t
allow if { object.get(input, "a", "d") == "d" }
allow if { object.get(input.o, ["p", "q"], false) }
""",
    "string_affixes": """package t
allow if { startswith(input.img, "safe/"); not endswith(input.img, ":latest") }
""",
    "relational_and_functions": """package t
same(a, b) if { a == b }
allow if { same(input.principal.tenant, input.resource.tenant) }
""",
    "set_rules_and_iteration": """package t
items contains c if { c := input.spec.containers[_] }
items contains c if { c := input.spec.init[_] }
violation contains msg if { c := items[_]; c.privileged; msg := sprintf("%v", [input.spec.name]) }
""",
    "imported_helper": """package t
import data.lib.x.is_update
violation contains {"msg": "m"} if { not is_update(input.review); input.review.kind == "Pod" }
""",
}


def check(texts, fixed=None):
    parsed = [O.parse_text(OPA, t) for t in texts]
    dia = "v0" if any(d == "v0" for d, _ in parsed) else "v1"
    b = F.Bundle([a for _, a in parsed], fixed)
    (pkg, name), = F.entries(b)
    f = F.allowed_formula(b, pkg, name)
    dom = FM.Domain([f], fixed)
    g = dom.simplify(f)
    pts = list(dom.points())
    assert len(pts) <= 20000
    reqs = [dom.request(p) for p in pts]
    got = O.evaluate(OPA, texts, dia, pkg, name, reqs)
    assert got == [dom.eval_point(g, p) for p in pts]
    assert 0 < sum(got) < len(got) or name == "violation"
    return b


@pytest.mark.parametrize("name", sorted(CASES))
def test_construct_agrees_with_opa(name):
    texts = [CASES[name]] + ([LIB] if "lib.x" in CASES[name] else [])
    check(texts)


def test_fixed_parameters_are_folded():
    text = """package t
violation contains "m" if {
  img := input.image
  not startswith(img, input.parameters.prefix)
  not img in input.parameters.allowed
}
"""
    b = check([text], {"parameters": {"prefix": "ok/", "allowed": ["a", "b"]}})
    assert "fixed parameters" in b.uses


def test_v0_syntax_is_accepted():
    check(["package t\n\ndefault allow = false\n\nallow { input.a == 1 }\n"])


@pytest.mark.parametrize("text,construct", [
    ('allow if { [x | x := input.a[_]] == [] }', "comprehension"),
    ('allow if { regex.match("a", input.a) }', "builtin regex.match"),
    ('allow if { input.a > 1 }', "builtin gt"),
    ('allow if { input.a == 1 } else := false', "else"),
    ('allow if { every x in input.a { x == 1 } }', "every"),
    ('allow if { data.cfg.on }', "data reference"),
    ('allow if { k := input.key; input.obj[k] == 1 }', "dynamic key"),
])
def test_unsupported_constructs_are_refused_by_name(text, construct):
    _, ast = O.parse_text(OPA, "package t\n" + text + "\n")
    b = F.Bundle([ast])
    with pytest.raises(F.Unsupported) as ex:
        F.allowed_formula(b, ("t",), "allow")
    assert ex.value.construct == construct


def test_synthetic_policies_through_opa_keep_tenant_fields_separate():
    """Rendered study policies and mutants: the OPA front end gives the oracle's change flags, with the two tenant
    fields as two attributes linked by a Same group (fused only inside the graph gate)."""
    rng = np.random.default_rng(4)
    p, spec, meta = generate(3, SIZES["small"])
    for op in sorted(OPS):
        res = apply(op, p, spec, meta, rng)
        if res is None:
            continue
        q = res[0]
        fs = []
        for pol in (p, q):
            _, ast = O.parse_text(OPA, render(pol))
            fs.append(F.allowed_formula(F.Bundle([ast]), ("delivery", "authz"), "allow"))
        dom = FM.Domain(fs)
        tenants = [g for g in dom.groups if ("principal", "tenant") in g]
        assert tenants == [(("principal", "tenant"), ("resource", "tenant"))]
        a, b = dom.simplify(fs[0]), dom.simplify(fs[1])
        smt = G.smt_compare(dom, a, b)
        bdd = G.bdd_compare(dom, a, b)
        graph, _, _ = G.graph_compare(dom, a, b, "allow")
        da, db = oracle.decisions(p), oracle.decisions(q)
        perm, restr = bool((db & ~da).any()), bool((da & ~db).any())
        # The real domain is a superset of the synthetic request space (absent fields, values outside the
        # enumerated lists), so every synthetic drift appears here; extra drift can only come from those inputs.
        assert smt["permissive"] >= perm and smt["restrictive"] >= restr
        assert (bdd["permissive_volume"] > 0, bdd["restrictive_volume"] > 0) == (smt["permissive"], smt["restrictive"])
        assert (graph["permissive_volume"], graph["restrictive_volume"]) == \
            (bdd["permissive_volume"], bdd["restrictive_volume"])

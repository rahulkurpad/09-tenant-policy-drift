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
    "numeric_comparisons": """package t
allow if { input.n > 5; input.m <= 2.5 }
allow if { not input.k >= 0 }
allow if { object.get(input, "q", 3) < 4; 10 > input.z }
""",
    "numeric_comparison_across_types": """package t
allow if { input.v < 1; input.v != false }
allow if { input.w >= 2; not is_string(input.w) }
""",
    "array_length": """package t
allow if { count(input.items) > 0; input.items[_] == "x" }
allow if { count(input.tags) == 1 }
allow if { not count(input.more) >= 1 }
""",
    "regular_expressions": """package t
allow if { regex.match("^(ext|net\\\\.io)/v[0-9]+$", input.api) }
allow if { input.img != "a@b:ff"; not regex.match("@[a-z]+:[a-f0-9]{2,}", input.img) }
""",
    "substring_and_any_affix": """package t
allow if { contains(input.host, "*") }
allow if { strings.any_prefix_match(input.img, ["reg.io/", "x/"]); not strings.any_suffix_match(input.img, ":latest") }
""",
    "type_tests": """package t
allow if { is_number(input.v); input.v > 1 }
allow if { is_string(input.w); not is_null(input.u) }
allow if { is_array(input.a); input.b == 1 }
""",
    "boolean_values": """package t
allow if { x := input.n > 5; x == false }
allow if { b := regex.match("^a", input.s); b }
allow if { c := startswith(input.s, "b"); c == false; input.n == 2 }
""",
    "comparison_as_rule_value": """package t
allow := input.n >= 3
""",
    "functions_with_several_values": """package t
level(r) := 3 if { r == "admin" }
level(r) := 2 if { r == "editor" }
level(r) := 1 if { not r in {"admin", "editor"} }
allow if { level(input.role) >= 2 }
allow if { level(input.role) == 1; input.n < 0 }
""",
    "rule_values_and_defaults": """package t
default tier := "free"
tier := "paid" if { input.plan == "p" }
allow if { tier == "free"; input.n < 3 }
allow if { tier == "paid"; input.ok }
""",
    "else_chains": """package t
mode := "strict" if { input.env == "prod" } else := "lax" if { input.env == "dev" } else := "none"
allow if { mode == "lax" }
allow if { mode == "none"; input.flag }
""",
    "some_in_and_every": """package t
allow if { some r in input.roles; r == "admin" }
allow if { "auditor" in input.roles; every t in input.tags { t != "secret" } }
allow if { some i, r in input.roles; i == 1; r == "x" }
""",
    "field_in_input_array": """package t
allow if { input.tenant in input.user.tenants; input.tenant != "root" }
allow if { not input.other in input.user.tenants; input.user.admin == true }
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


def test_conflicting_values_are_an_opa_error():
    """The refused conflict is real: OPA reports an error for an input on which both definitions apply."""
    text = 'package t\nf(x) := 1 if { x == "a" }\nf(x) := 2 if { startswith(x, "a") }\nallow if { f(input.s) == 1 }\n'
    with pytest.raises(RuntimeError, match="conflict"):
        O.evaluate(OPA, [text], "v1", ("t",), "allow", [{"s": "a"}])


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
    ('allow if { regex.match("(?i)a", input.a) }', "regex syntax"),
    ('allow if { regex.match(input.p, input.a) }', "regex.match with a non-literal pattern"),
    ('allow if { input.a > input.b }', "order comparison of two input values"),
    ('allow if { input.a > "m" }', "order comparison with a non-numeric literal"),
    ('allow if { input.a + 1 > 2 }', "builtin plus"),
    ('f(x) := 1 if { x == "a" }\nf(x) := 2 if { startswith(x, "a") }\nallow if { f(input.s) == 1 }',
     "function with conflicting values"),
    ('r := input.a if { input.k }\nr := input.b if { input.j }\nallow if { r == 1 }', "rule with conflicting values"),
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

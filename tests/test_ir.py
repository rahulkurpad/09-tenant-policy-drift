import pytest

from tpdrift.generate import SIZES, generate
from tpdrift.ir import ParseError, canonical, parse, parse_atom, render


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("size", ["small", "medium"])
def test_render_parse_roundtrip(seed, size):
    p, _, _ = generate(seed, SIZES[size])
    q = parse(render(p))
    assert canonical(q) == canonical(p)
    assert [r.atoms for r in q.rules] == [r.atoms for r in p.rules]
    assert render(q) == render(p)


def test_examples_parse(examples):
    assert all(len(p.rules) >= 4 for p in examples.values())


@pytest.mark.parametrize("line", [
    'input.env == "qa"', "input.foo == \"dev\"", "input.action in {}", 'input.action > "read"',
    'input.principal.tenant == "t9"',
])
def test_parse_atom_rejects(line):
    with pytest.raises(ParseError):
        parse_atom(line)


def test_parse_requires_final_rule():
    with pytest.raises(ParseError):
        parse("package x\n\npermit if {\n    input.env == \"dev\"\n}\n")


def test_complement_forms_are_equal():
    a = parse_atom('input.env != "prod"')
    b = parse_atom('input.env in {"dev", "stage"}')
    assert a.mask() == b.mask()


def test_policy_without_deny_rules_is_valid_rego_shape():
    from tpdrift.ir import Policy
    p, _, _ = generate(4, SIZES["small"])
    q = Policy(tuple(r for r in p.rules if r.effect == "allow"))
    text = render(q)
    assert "default forbid := false" in text and "default permit := false" not in text
    assert canonical(parse(text)) == canonical(q)

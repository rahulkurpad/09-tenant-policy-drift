#!/usr/bin/env python3
"""Scaling of the five gates on generated tenant-isolation Rego, through the OPA-tree front end, with OPA checks.

Usage: tenant_scaling.py [--sizes 4,8,...] [--seeds 3] [--budget 30] [--out results/tenant_scaling.json]

A policy for k tenants has a same-tenant grant, one partner-read grant per sanctioned pair (k pairs) and one
sensitivity deny per tenant with its own numeric threshold (k denies), so it has about 2k + 2 rules and k tenant
literals. Its spec sanctions exactly those pairs. Three edits per policy: ``add_partner`` adds one pair that the
spec does not sanction (dangerous), ``threshold`` raises one tenant's threshold (permissive inside the tenant),
``refactor`` splits the same-tenant grant by action (equivalent). Each gate runs the decision and danger comparisons
in its own forked child under a 30 s CPU-time budget (``--budget``; the real pairs and the tenant corpus use 120 s); time and peak memory are recorded separately. A gate that
finishes no instance of one size (time budget, or the dense point limit) is not run at larger sizes. OPA checks the model's
decisions for both versions at points in and next to the first 400 drift cells plus 512 random points.
"""
from __future__ import annotations

import json
import multiprocessing as mp
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import tenant_corpus as TC  # noqa: E402
from tpdrift.real import formula as FM  # noqa: E402
from tpdrift.real import opa as O  # noqa: E402

SIZES = (4, 8, 16, 32, 64, 128)
BUDGET = 30
MAN = {"policy_package": "scale.authz", "spec_package": "scale.spec"}


def policy(k, rng):
    pairs = set()
    while len(pairs) < k:
        a, b = rng.randrange(k), rng.randrange(k)
        if a != b:
            pairs.add((a, b))
    pairs = sorted(pairs)
    th = [rng.randint(2, 5) for _ in range(k)]
    head = """package scale.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	input.subject.tenant == input.resource.tenant
	input.action in {"read", "write"}
}

grant if {
	partner
	input.action == "read"
}
"""
    part = "".join(f'\npartner if {{\n\tinput.subject.tenant == "t{a}"\n\tinput.resource.tenant == "t{b}"\n}}\n'
                   for a, b in pairs)
    deny = "".join(f'\ndeny if {{\n\tinput.resource.tenant == "t{i}"\n\tinput.resource.sensitivity >= {t}\n'
                   f'\tnot "cleared" in input.subject.roles\n}}\n' for i, t in enumerate(th))
    spec = "package scale.spec\n\nbreach if {\n\tnot input.subject.tenant == input.resource.tenant\n" \
           "\tnot sanctioned\n}\n" + "".join(
               f'\nsanctioned if {{\n\tinput.subject.tenant == "t{a}"\n\tinput.resource.tenant == "t{b}"\n'
               f'\tinput.action == "read"\n}}\n' for a, b in pairs)
    return head + part + deny, spec, pairs, th


def edits(text, k, pairs, th, rng):
    out = {}
    while True:
        a, b = rng.randrange(k), rng.randrange(k)
        if a != b and (a, b) not in pairs:
            break
    out["add_partner"] = text + f'\npartner if {{\n\tinput.subject.tenant == "t{a}"\n\tinput.resource.tenant == "t{b}"\n}}\n'
    i = rng.randrange(k)
    old = f'\tinput.resource.tenant == "t{i}"\n\tinput.resource.sensitivity >= {th[i]}\n'
    assert text.count(old) == 1
    out["threshold"] = text.replace(old, f'\tinput.resource.tenant == "t{i}"\n\tinput.resource.sensitivity >= {th[i] + 1}\n')
    old = '\tinput.subject.tenant == input.resource.tenant\n\tinput.action in {"read", "write"}\n}\n'
    out["refactor"] = text.replace(old, '\tinput.subject.tenant == input.resource.tenant\n\tinput.action == "read"\n}\n'
                                   '\ngrant if {\n\tinput.subject.tenant == input.resource.tenant\n'
                                   '\tinput.action == "write"\n}\n')
    return out


def _instance(arg):
    opa, k, s, skip = arg
    TC.MAX_ALL = 0
    rng = random.Random(1000 * k + s)
    text, spec, pairs, th = policy(k, rng)
    fo = TC.translate(opa, [text, spec], MAN)
    rows = []
    for edit, new in edits(text, k, pairs, th, rng).items():
        fn = TC.translate(opa, [new, spec], MAN)
        cmp = TC.comparisons(fo, fn)
        cmp.pop("latent")
        dom = FM.Domain([f for ab in cmp.values() for f in ab] + [fo["allowed"], fn["allowed"]])
        sp = {kk: (dom.simplify(a), dom.simplify(b)) for kk, (a, b) in cmp.items()}
        sp["latent"] = (FM.FALSE, FM.FALSE)
        gates, cells = TC.run_gates(dom, sp, skip)
        pts, how = TC.points(dom, cells, random.Random(7 * k + s))
        pts = pts[:4096]
        reqs = [dom.request(p) for p in pts]
        mism = 0
        for t, f in ((text, fo), (new, fn)):
            got = O.evaluate(opa, [t, spec], "v1", ("scale", "authz"), "allow", reqs)
            g = dom.simplify(f["allowed"])
            mism += sum(x != dom.eval_point(g, p) for x, p in zip(got, pts))
        rows.append({"tenants": k, "seed": s, "edit": edit, "rules": text.count(" if {") + 1,
                     "attributes": len(dom.paths), "domain_points": dom.n_points, "gates": gates,
                     "opa": {"requests": len(pts), "decisions": 2 * len(pts), "mismatches": mism, "points": how}})
        print(k, s, edit, {g: (v.get("seconds"), v.get("label"), v.get("timeout")) if v else None
                           for g, v in gates.items()}, "opa", mism, flush=True)
    return rows


def main():
    out = ROOT / "results" / "tenant_scaling.json"
    sizes = SIZES
    seeds = 3
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
    if "--sizes" in sys.argv:
        sizes = tuple(int(x) for x in sys.argv[sys.argv.index("--sizes") + 1].split(","))
    TC.BUDGET = BUDGET
    if "--budget" in sys.argv:
        TC.BUDGET = int(sys.argv[sys.argv.index("--budget") + 1])
    if "--seeds" in sys.argv:
        seeds = int(sys.argv[sys.argv.index("--seeds") + 1])
    opa = O.find_opa()
    if not opa:
        sys.exit("opa not found")
    rows, skip = [], {}
    with mp.get_context("fork").Pool(TC.WORKERS) as pool:
        for k in sizes:
            got = [r for rs in pool.imap(_instance, [(opa, k, s, dict(skip)) for s in range(seeds)], chunksize=1)
                   for r in rs]
            rows += got
            for g in TC.GATES:
                if g not in skip and all(r["gates"][g] is None or "timeout" in r["gates"][g] for r in got):
                    skip[g] = f"not run: no instance finished within the budget at {k} tenants"
    res = {"generator": "scripts/tenant_scaling.py", "budget_seconds": TC.BUDGET, "rows": rows,
           "opa_requests": sum(r["opa"]["requests"] for r in rows),
           "opa_mismatches": sum(r["opa"]["mismatches"] for r in rows)}
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print("opa", res["opa_requests"], res["opa_mismatches"])


if __name__ == "__main__":
    main()

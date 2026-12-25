#!/usr/bin/env python3
"""Coverage of the public Rego corpus by the OPA-tree front end, construct frequencies, and an OPA check.

Usage: real_coverage.py [--out results/real_coverage.json]   (corpora in .tools/real/, see fetch_real_policies.sh)

Every non-test ``*.rego`` file is parsed by OPA (``tpdrift.real.opa``); files in one directory form a bundle.
Construct frequencies are counted on OPA's parse trees. A file is *supported* when every rule in it translates
(``tpdrift.real.front.file_support``), and is put in the tier of the strongest assumption its bundle needed:

- ``exact``: no iteration and no fixed parameters; exact over every input (objects and arrays absent or present,
  any scalar values);
- ``bounded``: iterates over input arrays; exact for arrays of at most ``formula.BOUND`` elements;
- ``fixed_parameters``: supported only with ``input.parameters`` fixed to the template's first sample constraint
  in the same repository (``library/.../samples/*/constraint.yaml``), and possibly bounded too.

For each supported entry point (``violation``, ``deny``, ``allow``) the script asks OPA, on the original text, for
the decision at every domain point (or at 4096 seeded random points when the domain is larger) and counts points
where it differs from the model. Policies are read in place and not copied into this repository.
"""
from __future__ import annotations

import collections
import hashlib
import json
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tpdrift.real import formula as FM  # noqa: E402
from tpdrift.real import front as F  # noqa: E402
from tpdrift.real import opa as O  # noqa: E402

CORPORA = ("gatekeeper-library", "opa-envoy-plugin")
ITER = {"array iteration", "set-rule iteration"}
MAX_POINTS = 4096


def corpus_files(d: Path):
    return sorted(p for p in d.rglob("*.rego") if not p.name.endswith("_test.rego") and "/test" not in str(p))


def sample_parameters(opa, corpus: Path, bundle_dir: Path):
    """input.parameters of the first sample constraint for a gatekeeper-library template, or None."""
    try:
        rel = bundle_dir.relative_to(corpus / "src")
    except ValueError:
        return None, None
    cs = sorted((corpus / "library" / rel / "samples").glob("*/constraint.yaml"))
    if not cs:
        return None, None
    out = subprocess.run([opa, "eval", "--format", "json", "-i", str(cs[0]), "input.spec"], capture_output=True,
                         text=True, check=True)
    r = json.loads(out.stdout).get("result")
    spec = r[0]["expressions"][0]["value"] if r else {}
    p = spec.get("parameters", F.ABSENT) if isinstance(spec, dict) else F.ABSENT
    return {"parameters": p}, str(cs[0].relative_to(corpus))


# ---------------------------------------------------------------- construct frequencies on OPA trees
def construct_counts(ast) -> collections.Counter:
    c = collections.Counter()
    local = {r["head"]["name"] for r in ast.get("rules", [])}

    def term(t):
        ty = t.get("type")
        if ty == "ref":
            v = t["value"]
            if v[0]["type"] == "var" and v[0]["value"] == "data":
                c["data reference"] += 1
            if any(x["type"] == "var" for x in v[1:]):
                c["iteration or variable index"] += 1
            for x in v[1:]:
                term(x)
        elif ty == "call":
            name = ".".join(str(x["value"]) for x in t["value"][0]["value"])
            c["call " + (name if name not in local else "<user function>")] += 1
            for x in t["value"][1:]:
                term(x)
        elif ty and "comprehension" in ty:
            c["comprehension"] += 1
        elif ty in ("array", "set"):
            for x in t["value"]:
                term(x)
        elif ty == "object":
            for k, v in t["value"]:
                term(k)
                term(v)

    for r in ast.get("rules", []):
        h = r["head"]
        if h.get("args"):
            c["rule: function"] += 1
        elif r.get("default"):
            c["rule: default"] += 1
        elif "key" in h and "value" not in h:
            c["rule: partial set"] += 1
        elif "key" in h:
            c["rule: partial object"] += 1
        else:
            c["rule: complete"] += 1
        if r.get("else"):
            c["rule: else"] += 1
        for e in r.get("body", []):
            if e.get("negated"):
                c["not"] += 1
            if e.get("with"):
                c["with"] += 1
            ts = e["terms"]
            if isinstance(ts, list):
                name = ".".join(str(x["value"]) for x in ts[0]["value"]) if ts[0]["type"] == "ref" else "?"
                ops = {"assign": ":=", "eq": "=", "equal": "==", "neq": "!=", "internal.member_2": "in"}
                if name in ops:
                    name = ops[name]
                elif name in local or ("." not in name and name not in BUILTINS):
                    name = "<user function>"
                c["expr " + name] += 1
                for x in ts[1:]:
                    term(x)
            else:
                c["expr bare " + ts.get("type", "?")] += 1
                term(ts)
    return c


BUILTINS = {"startswith", "endswith", "contains", "count", "sprintf", "trim_suffix", "trim_prefix", "lower", "upper",
            "gt", "lt", "gte", "lte", "plus", "minus", "mul", "div", "is_string", "is_number", "is_array", "is_object",
            "split", "concat", "to_number", "replace", "substring", "sort", "and", "or", "abs", "max", "min", "sum",
            "trim", "re_match", "format_int", "indexof", "json.marshal", "array.concat", "union", "intersection",
            "identical"}


# ---------------------------------------------------------------- support
def translate_entries(asts, fixed):
    """Successful entries [(pkg, name, formula, uses, translated)] and failures [(pkg, name, construct)]."""
    ok, bad = [], []
    try:
        names = F.entries(F.Bundle(asts, fixed))
    except F.Unsupported as ex:
        return ok, [((), "*", ex.construct)]
    for pkg, name in names:
        b = F.Bundle(asts, fixed)
        try:
            f = F.allowed_formula(b, pkg, name)
            FM.Domain([f], fixed)
            ok.append((pkg, name, f, set(b.uses), set(b.translated)))
        except F.Unsupported as ex:
            bad.append((pkg, name, ex.construct))
        except FM.DomainError as ex:
            bad.append((pkg, name, "domain: " + str(ex)[:60]))
    return ok, bad


def file_status(asts, i, fixed, entries_ok):
    in_ctx = set().union(*[e[4] for e in entries_ok]) if entries_ok else set()
    uses = set().union(*[e[3] for e in entries_ok]) if entries_ok else set()
    try:
        b = F.Bundle(asts, fixed)
        res = F.file_support(b, asts[i], frozenset(in_ctx))
        uses |= b.uses
    except F.Unsupported as ex:
        return [ex.construct], uses
    return [c for _, c in res if c], uses


def opa_check(opa, texts, dia, pkg, name, f, fixed, rng):
    dom = FM.Domain([f], fixed)
    g = dom.simplify(f)
    n = dom.n_points
    if n <= MAX_POINTS:
        pts = list(dom.points())
    else:
        pts = [tuple(rng.randrange(s) for s in dom.sizes) for _ in range(MAX_POINTS)]
    reqs = [dom.request(p) for p in pts]
    got = O.evaluate(opa, texts, dia, pkg, name, reqs)
    model = [dom.eval_point(g, p) for p in pts]
    concrete = [FM.evaluate(f, r) for r in reqs]
    return {"domain_points": n, "attributes": len(dom.paths), "requests": len(pts), "exhaustive": n <= MAX_POINTS,
            "mismatch_model": sum(a != b for a, b in zip(got, model)),
            "mismatch_concrete": sum(a != b for a, b in zip(got, concrete)),
            "allowed": sum(got)}


def main():
    out = ROOT / "results" / "real_coverage.json"
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
    opa = O.find_opa()
    if not opa:
        sys.exit("opa not found (sh scripts/fetch_opa.sh)")
    rng = random.Random(9)
    corpora, files_out, bundles_out = [], [], []
    freq_files, freq_occ = collections.Counter(), collections.Counter()
    for cname in CORPORA:
        cdir = ROOT / ".tools" / "real" / cname
        commit = subprocess.run(["git", "-C", str(cdir), "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True).stdout.strip()
        corpora.append({"name": cname, "commit": commit})
        by = collections.defaultdict(list)
        for f in corpus_files(cdir):
            by[f.parent].append(f)
        for d in sorted(by):
            fs = by[d]
            texts = [f.read_text() for f in fs]
            parsed = [O.parse_text(opa, t) for t in texts]
            dia = "v0" if any(x == "v0" for x, _ in parsed) else "v1"
            asts = [a for _, a in parsed]
            for a in asts:
                cc = construct_counts(a)
                freq_occ.update(cc)
                freq_files.update(set(cc))
            fixed, sample = sample_parameters(opa, cdir, d)
            ok_b, bad_b = translate_entries(asts, None)
            ok_c, bad_c = translate_entries(asts, fixed) if fixed is not None else ([], [])
            for i, f in enumerate(fs):
                blk_b, uses_b = file_status(asts, i, None, ok_b)
                if not blk_b:
                    tier = "bounded" if uses_b & ITER else "exact"
                    blk_c = []
                elif fixed is not None:
                    blk_c, _ = file_status(asts, i, fixed, ok_c)
                    tier = "fixed_parameters" if not blk_c else "unsupported"
                else:
                    blk_c, tier = ["no sample constraint"], "unsupported"
                files_out.append({"corpus": cname, "file": str(f.relative_to(cdir)), "dialect": parsed[i][0],
                                  "sha256": hashlib.sha256(texts[i].encode()).hexdigest()[:16], "tier": tier,
                                  "blockers_symbolic_parameters": sorted(set(blk_b)),
                                  "blockers_fixed_parameters": sorted(set(blk_c))})
            ents = []
            for mode, oks, bads, fx in (("symbolic", ok_b, bad_b, None), ("fixed_parameters", ok_c, bad_c, fixed)):
                for pkg, name, f, uses, _ in oks:
                    chk = opa_check(opa, texts, dia, pkg, name, f, fx, rng)
                    ents.append({"mode": mode, "entry": ".".join(pkg + (name,)), "supported": True,
                                 "bounded": bool(uses & ITER), "constructs": sorted(uses), **chk})
                for pkg, name, c in bads:
                    ents.append({"mode": mode, "entry": ".".join(pkg + (name,)), "supported": False, "blocker": c})
            bundles_out.append({"corpus": cname, "bundle": str(d.relative_to(cdir)), "files": len(fs),
                                "sample_constraint": sample, "entries": ents})
            print(d.relative_to(cdir), [(e["mode"][0], e["supported"], e.get("mismatch_model")) for e in ents])
    tiers = collections.Counter(f["tier"] for f in files_out)
    uniq = collections.Counter()
    seen = {}
    for f in files_out:
        seen.setdefault(f["sha256"], f["tier"])
    uniq.update(seen.values())
    blockers = collections.Counter(c for f in files_out if f["tier"] == "unsupported"
                                   for c in (f["blockers_fixed_parameters"] or f["blockers_symbolic_parameters"]))
    ent_sup = [e for b in bundles_out for e in b["entries"] if e["supported"]]
    summary = {
        "files": len(files_out), "distinct_files": len(seen), "tiers": dict(tiers), "tiers_distinct": dict(uniq),
        "bundles": len(bundles_out),
        "bundles_supported_symbolic": sum(any(e["supported"] and e["mode"] == "symbolic" for e in b["entries"])
                                          for b in bundles_out),
        "bundles_supported_any": sum(any(e["supported"] for e in b["entries"]) for b in bundles_out),
        "entries_with_entry_rule": sum(1 for b in bundles_out for e in b["entries"] if e["mode"] == "symbolic"),
        "opa_requests": sum(e["requests"] for e in ent_sup),
        "opa_mismatch_model": sum(e["mismatch_model"] for e in ent_sup),
        "opa_mismatch_concrete": sum(e["mismatch_concrete"] for e in ent_sup),
        "remaining_blockers_by_file": dict(blockers.most_common()),
    }
    res = {"license_note": "Apache-2.0 public repositories; files are read in place and not redistributed.",
           "opa_version": subprocess.run([opa, "version"], capture_output=True, text=True).stdout.split("\n")[0],
           "bound": FM.BOUND, "corpora": corpora, "summary": summary,
           "construct_frequency": {k: {"files": freq_files[k], "occurrences": freq_occ[k]}
                                   for k in sorted(freq_files, key=lambda k: (-freq_files[k], k))},
           "files": files_out, "bundles": bundles_out}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()

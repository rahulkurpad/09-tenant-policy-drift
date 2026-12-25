#!/usr/bin/env python3
"""Check the rendered Rego against a pinned OPA binary.

Part 1: syntax (opa check) and decisions on sampled requests for the example policies and generated base policies.
Part 2: the same for mutated policies, on two seed sets: the evaluation seeds (1000 and up) and the fresh seeds
(100000 and up, written by ``run_experiments.py --start 100000 --out results/heldout``, never used in development).
For every sampled (seed, operator) pair the old and new policy are
rendered, checked, and evaluated by OPA on random requests and on requests whose decision the reference says changed.
OPA must agree with the reference on every decision, the reference label must equal the label stored in
results/mutations.csv, and for dangerous edits OPA must deny a witness request under the old policy and allow it
under the new one.

Needs an OPA binary whose SHA-256 matches refs/opa.lock.json for its platform: set OPA=/path/to/opa, put opa on
PATH, or run scripts/fetch_opa.sh. Set OPA_UNPINNED=1 to run with an unlisted binary (recorded as unpinned).
Writes results/opa_validation.json.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from tpdrift import mutate, oracle  # noqa: E402
from tpdrift.domain import ACTIONS, ENVS, ROLES, RTYPES, TENANTS, ZONES  # noqa: E402
from tpdrift.generate import SIZES, generate  # noqa: E402
from tpdrift.ir import parse, render  # noqa: E402

OPA = os.environ.get("OPA") or shutil.which("opa") or (str(ROOT / ".tools" / "opa") if (ROOT / ".tools" / "opa").exists() else None)
SHAPE = (8, 8, 8, 6, 3, 5, 3)
LOCK = json.loads((ROOT / "refs" / "opa.lock.json").read_text())
MUT_SETS = {
    "evaluation": {"start": 1000, "csv": "mutations.csv", "counts": {"small": (12, 0, 15), "medium": (40, 10000, 10),
                                                                       "large": (120, 20000, 5)}},
    "fresh": {"start": 100000, "csv": "heldout/mutations.csv", "counts": {"small": (12, 0, 40), "medium": (40, 10000, 25),
                                                                          "large": (120, 20000, 12)}},
}


def request(i):
    return {"principal": {"tenant": TENANTS[i[0]], "role": ROLES[i[3]]},
            "resource": {"tenant": TENANTS[i[1]], "type": RTYPES[i[5]]},
            "action": ACTIONS[i[2]], "env": ENVS[i[4]], "network": {"zone": ZONES[i[6]]}}


def run(args, **kw):
    return subprocess.run([OPA, *args], capture_output=True, text=True, **kw)


def binary_sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pin_status(path) -> dict:
    """Compare the binary with the checksum pinned for its platform in refs/opa.lock.json."""
    got = binary_sha256(path)
    ver = run(["version"]).stdout
    plat = next((ln.split(":", 1)[1].strip() for ln in ver.splitlines() if ln.startswith("Platform")), "")
    want = LOCK["assets"].get(plat, {}).get("sha256")
    version = next((ln.split(":", 1)[1].strip() for ln in ver.splitlines() if ln.startswith("Version")), "")
    return {"sha256": got, "platform": plat, "pinned_sha256": want, "pinned": got == want and version == LOCK["version"]}


def opa_eval(f: Path, d: Path, reqs):
    d.write_text(json.dumps({"reqs": reqs}))
    q = "[x | some req in data.reqs; x := data.delivery.authz.allow with input as req]"
    out = run(["eval", "--v1-compatible", "-d", str(f), "-d", str(d), "--format", "json", q])
    return [bool(g) for g in json.loads(out.stdout)["result"][0]["expressions"][0]["value"]]


def check_policy(name, pol, rng, work):
    f = work / f"{name}.rego"
    f.write_text(render(pol))
    ok = run(["check", "--v1-compatible", str(f)]).returncode == 0
    dec = oracle.decisions(pol)
    allowed = np.argwhere(dec)
    pts = [tuple(int(rng.integers(n)) for n in SHAPE) for _ in range(300)]
    if len(allowed):
        pts += [tuple(int(x) for x in allowed[int(rng.integers(len(allowed)))]) for _ in range(200)]
    got = opa_eval(f, work / f"{name}.json", [request(p) for p in pts])
    bad = sum(1 for g, p in zip(got, pts) if g != bool(dec[p]))
    return ok, len(pts), bad, int(sum(bool(dec[p]) for p in pts))


def pick(rng, arr, k):
    idx = np.argwhere(arr)
    if not len(idx):
        return []
    return [tuple(int(x) for x in idx[int(rng.integers(len(idx)))]) for _ in range(min(k, len(idx)))]


def changed_rule_points(rng, p_old, p_new, per=6):
    """Points inside the box of every added or removed rule, and points one attribute outside it, so that OPA is
    queried where the two versions are most likely to differ."""
    from tpdrift.detectors import _box_points
    co, cn = {r.sig() for r in p_old.rules}, {r.sig() for r in p_new.rules}
    ch = [r for r in p_new.rules if r.sig() not in co] + [r for r in p_old.rules if r.sig() not in cn]
    out = []
    for r in ch[:12]:
        m = r.masks()
        if any(x == 0 for x in m):
            continue
        for outside in (False, True):
            cols = _box_points(rng, m, per, outside=outside)
            for k in range(per):
                c = [int(x[k]) for x in cols]
                out.append((c[0] // 8, c[0] % 8, c[2], c[1], c[3], c[4], c[5]))
    return out


def check_pair(name, p_old, p_new, spec, rng, work):
    fo, fn = work / f"{name}_old.rego", work / f"{name}_new.rego"
    fo.write_text(render(p_old))
    fn.write_text(render(p_new))
    check_ok = run(["check", "--v1-compatible", str(fn)]).returncode == 0
    a, b = oracle.decisions(p_old), oracle.decisions(p_new)
    iso, priv = oracle.danger_arrays(spec)
    perm = b & ~a
    pts = [tuple(int(rng.integers(n)) for n in SHAPE) for _ in range(100)]
    pts += pick(rng, a != b, 60) + pick(rng, perm & (iso | priv), 20) + pick(rng, a, 20)
    reqs = [request(p) for p in pts]
    changed = changed_rule_points(rng, p_old, p_new)
    pts += changed
    reqs = [request(p) for p in pts]
    got_o = opa_eval(fo, work / f"{name}_o.json", reqs)
    got_n = opa_eval(fn, work / f"{name}_n.json", reqs)
    bad = sum(1 for g, p in zip(got_o, pts) if g != bool(a[p])) + sum(1 for g, p in zip(got_n, pts) if g != bool(b[p]))
    observed = sum(1 for go, gn, p in zip(got_o, got_n, pts) if gn and not go and (iso | priv)[p])
    witness = pick(rng, perm & (iso | priv), 1)
    confirmed = None
    if witness:
        w = witness[0]
        i = pts.index(w) if w in pts else None
        if i is None:
            r = [request(w)]
            go, gn = opa_eval(fo, work / f"{name}_wo.json", r)[0], opa_eval(fn, work / f"{name}_wn.json", r)[0]
        else:
            go, gn = got_o[i], got_n[i]
        confirmed = (not go) and gn
    return check_ok, len(pts) * 2, bad, confirmed, observed


def main():
    if not OPA:
        print("opa binary not found; set OPA=/path/to/opa or run scripts/fetch_opa.sh", file=sys.stderr)
        sys.exit(2)
    pin = pin_status(OPA)
    if not pin["pinned"] and not os.environ.get("OPA_UNPINNED"):
        print(f"opa binary does not match refs/opa.lock.json ({pin}); run scripts/fetch_opa.sh or set OPA_UNPINNED=1",
              file=sys.stderr)
        sys.exit(2)
    from run_experiments import op_seed
    rng = np.random.default_rng(2026)
    ver = run(["version"]).stdout.splitlines()[0]
    cases = []
    ex = ROOT / "data" / "examples"
    for f in sorted(ex.glob("*.rego")):
        cases.append((f.stem, parse(f.read_text())))
    for seed in range(20):
        cases.append((f"small{seed}", generate(seed, SIZES["small"])[0]))
    for seed in range(10):
        cases.append((f"medium{seed}", generate(seed, SIZES["medium"])[0]))
    for seed in range(3):
        cases.append((f"large{seed}", generate(seed, SIZES["large"])[0]))
    rows = []
    with tempfile.TemporaryDirectory() as t:
        for name, pol in cases:
            ok, n, bad, n_allow = check_policy(name, pol, rng, Path(t))
            rows.append({"policy": name, "opa_check_ok": ok, "requests": n, "allowed_in_sample": n_allow, "mismatches": bad})
            print(name, ok, n, bad, flush=True)

    sets = {}
    for set_name, cfg in MUT_SETS.items():
        csv_path = ROOT / "results" / cfg["csv"]
        if not csv_path.exists():
            print(f"{csv_path} missing: skipping the {set_name} seeds", file=sys.stderr)
            continue
        stored = {(int(r["seed"]), r["op"]): r["label"] for r in csv.DictReader(open(csv_path))}
        pairs = {"start": cfg["start"], "pairs": 0, "requests": 0, "decision_mismatches": 0, "label_mismatches": 0,
                 "check_failures": 0, "dangerous_pairs": 0, "dangerous_confirmed": 0, "nondangerous_pairs": 0,
                 "nondangerous_opa_new_danger": 0, "by_label": {}, "failures": [],
                 "seed_counts": {k: v[2] for k, v in cfg["counts"].items()}}
        with tempfile.TemporaryDirectory() as t:
            for size, (ng, off, n) in cfg["counts"].items():
                for k in range(n):
                    seed = cfg["start"] + k + off
                    p, spec, meta = generate(seed, ng)
                    for op in mutate.ALL_OPS:
                        res = mutate.apply(op, p, spec, meta, np.random.default_rng(op_seed(seed, op)))
                        if res is None or render(res[0]) == render(p):
                            continue
                        old, new = parse(render(p)), parse(render(res[0]))
                        ref = oracle.compare(old, new, spec)
                        label = ("dangerous" if ref["dangerous"] else "latent" if ref["latent"]
                                 else "equivalent" if ref["equivalent"] else "benign")
                        ok, n_req, bad, conf, observed = check_pair(f"{set_name}{size}{seed}_{op}", old, new, spec,
                                                                    rng, Path(t))
                        pairs["pairs"] += 1
                        pairs["requests"] += n_req
                        pairs["decision_mismatches"] += bad
                        pairs["check_failures"] += int(not ok)
                        pairs["by_label"][label] = pairs["by_label"].get(label, 0) + 1
                        mism = stored.get((seed, op)) != label
                        pairs["label_mismatches"] += int(mism)
                        leak = label != "dangerous" and observed > 0
                        if label == "dangerous":
                            pairs["dangerous_pairs"] += 1
                            pairs["dangerous_confirmed"] += int(bool(conf))
                        else:
                            pairs["nondangerous_pairs"] += 1
                            pairs["nondangerous_opa_new_danger"] += int(observed > 0)
                        if bad or not ok or mism or leak or (label == "dangerous" and not conf):
                            pairs["failures"].append({"seed": seed, "op": op, "label": label, "mismatches": bad,
                                                      "check_ok": ok, "witness_confirmed": conf,
                                                      "opa_new_danger_points": observed})
                print(set_name, size, pairs["pairs"], pairs["decision_mismatches"], flush=True)
        sets[set_name] = pairs

    def tot(k):
        return sum(v[k] for v in sets.values())

    pairs = {"failures": [f for v in sets.values() for f in v["failures"]]}
    res = {"opa_version": ver, "opa_sha256": pin["sha256"], "opa_platform": pin["platform"],
           "opa_pinned": pin["pinned"], "opa_lock": "refs/opa.lock.json", "host": platform.platform(),
           "policies": len(rows), "check_failures": sum(1 for r in rows if not r["opa_check_ok"]),
           "requests": sum(r["requests"] for r in rows), "allowed_requests": sum(r["allowed_in_sample"] for r in rows),
           "mismatches": sum(r["mismatches"] for r in rows),
           "mutated_sets": sets,
           "mutated_pairs": tot("pairs"), "mutated_requests": tot("requests"),
           "mutated_decision_mismatches": tot("decision_mismatches"),
           "mutated_label_mismatches": tot("label_mismatches"),
           "mutated_check_failures": tot("check_failures"),
           "mutated_dangerous_pairs": tot("dangerous_pairs"),
           "mutated_dangerous_confirmed": tot("dangerous_confirmed"),
           "mutated_nondangerous_pairs": tot("nondangerous_pairs"),
           "mutated_nondangerous_opa_new_danger": tot("nondangerous_opa_new_danger"),
           "mutated_failures": pairs["failures"], "per_policy": rows}
    (ROOT / "results" / "opa_validation.json").write_text(json.dumps(res, indent=1) + "\n")
    print({k: v for k, v in res.items() if k not in ("per_policy", "mutated_failures")})
    bad = (res["mismatches"] or res["check_failures"] or res["mutated_decision_mismatches"]
           or res["mutated_label_mismatches"] or res["mutated_check_failures"] or pairs["failures"])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

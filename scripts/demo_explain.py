#!/usr/bin/env python3
"""Print the explanation output for the example policy pairs and save it to results/explanation_examples.md."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tpdrift.drift import analyze, explain  # noqa: E402
from tpdrift.ir import Share, Spec, parse  # noqa: E402

EX = ROOT / "data" / "examples"


def main():
    j = json.loads((EX / "spec.json").read_text())
    spec = Spec(tuple(Share(s["src"], s["dst"], tuple(s["actions"]), tuple(s["rtypes"])) for s in j["shares"]))
    p = {k: parse((EX / f).read_text()) for k, f in (("v1", "delivery_v1.rego"), ("v2", "delivery_v2_refactor.rego"),
                                                     ("v3", "delivery_v3_drift.rego"))}
    out = ["# Explanation output on the example policies", ""]
    for a, b in (("v1", "v2"), ("v1", "v3")):
        out += [f"## {a} -> {b}", "", "```", explain(analyze(p[a], p[b], spec)), "```", ""]
    (ROOT / "results" / "explanation_examples.md").write_text("\n".join(out))
    print("\n".join(out))


if __name__ == "__main__":
    main()

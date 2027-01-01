"""OPA as parser and as reference evaluator for real policies.

``parse_text`` normalises a module with ``opa fmt --v0-v1`` (Rego v0 input) or ``opa fmt`` (Rego v1 input) and
returns ``opa parse --format json``; ``evaluate`` asks OPA for the decision on many inputs in one process, always on
the original, unformatted text, so a formatter fault would show up as a mismatch.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def find_opa():
    for c in (os.environ.get("OPA"), shutil.which("opa"), str(ROOT / ".tools" / "opa")):
        if c and Path(c).exists():
            return c
    return None


def _run(args, stdin=None):
    return subprocess.run(args, input=stdin, capture_output=True, text=True)


def dialect(opa: str, text: str) -> str:
    """'v1' if OPA 1.0 parses the module as written, else 'v0' if its v0-to-v1 formatter accepts it."""
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "m.rego"
        f.write_text(text)
        if _run([opa, "parse", str(f)]).returncode == 0:
            return "v1"
        if _run([opa, "fmt", "--v0-v1", str(f)]).returncode == 0:
            return "v0"
    raise ValueError("OPA rejects the module in both dialects")


def parse_text(opa: str, text: str) -> tuple:
    """Return (dialect, AST dict)."""
    d = dialect(opa, text)
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "m.rego"
        f.write_text(text)
        fmt = _run([opa, "fmt", "--v0-v1", str(f)] if d == "v0" else [opa, "fmt", str(f)])
        if fmt.returncode != 0:
            raise ValueError("opa fmt failed: " + fmt.stderr.strip())
        f.write_text(fmt.stdout)
        out = _run([opa, "parse", "--format", "json", "--json-include", "-comments", str(f)])
        if out.returncode != 0:
            raise ValueError("opa parse failed: " + out.stderr.strip())
    return d, json.loads(out.stdout)


def evaluate(opa: str, texts: list, dialect_: str, pkg: tuple, name: str, inputs: list, boolean=False) -> list:
    """OPA's 'allowed' decision for every input: set rules are allowed when empty, allow rules when true. With
    ``boolean`` the rule's own value is tested for ``true`` whatever its name (used for isolation-spec rules)."""
    ref = "data." + ".".join(pkg + (name,))
    if name == "allow" or boolean:
        expr = f"r := {ref} == true with input as x"
    else:
        expr = f"r := count({ref}) == 0 with input as x"
    query = "{i: r | x := input[i]; " + expr + "}"
    with tempfile.TemporaryDirectory() as tmp:
        files = []
        for i, t in enumerate(texts):
            f = Path(tmp) / f"m{i}.rego"
            f.write_text(t)
            files.append(f)
        inp = Path(tmp) / "input.json"
        inp.write_text(json.dumps(inputs))
        args = [opa, "eval", "--format", "json", "-i", str(inp)]
        if dialect_ == "v0":
            args.append("--v0-compatible")
        for f in files:
            args += ["-d", str(f)]
        args.append(query)
        out = _run(args)
        if out.returncode != 0:
            raise RuntimeError("opa eval failed: " + (out.stderr.strip() or out.stdout.strip())[:500])
    val = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
    return [bool(val.get(str(i), False)) for i in range(len(inputs))]

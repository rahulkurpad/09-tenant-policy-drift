#!/usr/bin/env python3
"""Census of how much of real, public Rego falls inside the modelled policy class.

Usage: real_policy_census.py DIR [DIR ...] [--out results/real_policy_census.json]

Each DIR is a local checkout of a public repository (``scripts/fetch_real_policies.sh`` clones the pinned commits
into ``.tools/real/``). The script reads every ``*.rego`` file that is not a test, splits it into rule bodies and
classifies each body line. A line is *in class* when it is an equality, inequality or membership test of an
``input`` path against string, number or boolean literals, or an equality between two ``input`` paths, which is the
shape of the atoms the model handles once attribute domains are enumerated. A file is *fully in class* when every
body line of every non-default rule is in class and the file uses no function definition, comprehension, ``data``
reference, ``with`` or ``else``. The check is a syntactic upper bound on what the front end could parse after
attribute names and domains are mapped by hand. It says nothing about drift detection on these policies, and the
policies are not copied into this repository.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

LIT = r'(?:"[^"]*"|-?\d+(?:\.\d+)?|true|false|null)'
PATH = r"input(?:\.[A-Za-z_][\w]*|\[\"[^\"]+\"\])+"
RE_EQ = re.compile(rf"^{PATH}\s*(?:==|!=)\s*{LIT}$")
RE_REL = re.compile(rf"^{PATH}\s*(?:==|!=)\s*{PATH}$")
RE_IN = re.compile(rf"^(?:not\s+)?{PATH}\s+in\s+\{{\s*{LIT}(?:\s*,\s*{LIT})*\s*\}}$")
RE_HEAD = re.compile(r"^(?:default\s+)?([A-Za-z_]\w*)(\([^)]*\))?(?:\[[^\]]*\])?\s*(?::=|=|if|contains)?")
FEATURES = {
    "function_definition": re.compile(r"^[A-Za-z_]\w*\([^)]*\)\s*(?::=|=|if|\{)", re.M),
    "comprehension": re.compile(r"[\[\{]\s*[^\]\}|]+\|[^\]\}]*[\]\}]"),
    "data_reference": re.compile(r"\bdata\.(?!lib\b)"),
    "with_keyword": re.compile(r"\bwith\b"),
    "else_branch": re.compile(r"^\s*else\b", re.M),
    "builtin_call": re.compile(r"\b(?:count|sprintf|regex\.\w+|startswith|endswith|contains|object\.\w+|"
                               r"re_match|split|concat|trim\w*|to_number|sum|max|min|walk|json\.\w+)\("),
    "iteration": re.compile(r"\[\s*_\s*\]|\bsome\b|\bevery\b|\[\s*[a-z]\w*\s*\]"),
    "import_lib": re.compile(r"^import\s+data\.lib", re.M),
}


def body_lines(text: str):
    """Yield (head, lines) for each brace-delimited rule body, with comments removed."""
    clean = "\n".join(re.sub(r"#.*$", "", ln) for ln in text.splitlines())
    depth, head, buf, out = 0, "", [], []
    for ch in clean:
        if ch == "{":
            if depth == 0:
                head = "".join(buf).strip().splitlines()[-1] if "".join(buf).strip() else ""
                buf = []
            else:
                buf.append(ch)
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                out.append((head, "".join(buf)))
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    for head, body in out:
        lines = []
        for ln in body.replace(";", "\n").splitlines():
            ln = ln.strip()
            if ln:
                lines.append(ln)
        yield head, lines


def in_class(line: str) -> bool:
    s = line.strip()
    return bool(RE_EQ.match(s) or RE_REL.match(s) or RE_IN.match(s) or s == "true")


def census_file(path: Path) -> dict:
    text = path.read_text(errors="replace")
    feats = {k: bool(rx.search(text)) for k, rx in FEATURES.items()}
    n_lines = n_in = n_bodies = n_bodies_in = 0
    bad = Counter()
    for head, lines in body_lines(text):
        n_bodies += 1
        ok = True
        for ln in lines:
            n_lines += 1
            if in_class(ln):
                n_in += 1
            else:
                ok = False
                bad["other"] += 1
        n_bodies_in += int(ok and bool(lines))
    structural = not any(feats[k] for k in ("function_definition", "comprehension", "data_reference", "with_keyword",
                                            "else_branch", "builtin_call", "iteration"))
    return {"file": None, "sha256": hashlib.sha256(text.encode()).hexdigest()[:16], "bytes": len(text),
            "rule_bodies": n_bodies, "bodies_in_class": n_bodies_in, "body_lines": n_lines, "lines_in_class": n_in,
            "fully_in_class": bool(n_bodies and n_bodies_in == n_bodies and structural), **feats}


def commit_of(d: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except Exception:
        return "unknown"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out = Path("results/real_policy_census.json")
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
        args = [a for a in args if a != str(out)]
    corpora = []
    for d in map(Path, args):
        files = sorted(p for p in d.rglob("*.rego") if not p.name.endswith("_test.rego") and "/test" not in str(p))
        rows = []
        for f in files:
            r = census_file(f)
            r["file"] = str(f.relative_to(d))
            rows.append(r)
        corpora.append({"name": d.name, "commit": commit_of(d), "files": len(rows),
                        "files_fully_in_class": sum(r["fully_in_class"] for r in rows),
                        "rule_bodies": sum(r["rule_bodies"] for r in rows),
                        "bodies_in_class": sum(r["bodies_in_class"] for r in rows),
                        "body_lines": sum(r["body_lines"] for r in rows),
                        "lines_in_class": sum(r["lines_in_class"] for r in rows),
                        "feature_files": {k: sum(r[k] for r in rows) for k in FEATURES}, "per_file": rows})
    res = {"license_note": "Apache-2.0 public repositories; files are read in place and not redistributed.",
           "corpora": corpora}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    for c in corpora:
        print(c["name"], c["commit"][:10], c["files"], "files,", c["files_fully_in_class"], "fully in class;",
              c["bodies_in_class"], "/", c["rule_bodies"], "bodies;", c["lines_in_class"], "/", c["body_lines"], "lines")


if __name__ == "__main__":
    main()

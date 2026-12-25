#!/usr/bin/env python3
"""Fail if study files contain internal code names, non-inclusive terms or other restricted wording."""
from __future__ import annotations

import re
import sys
from pathlib import Path

# Built from fragments so this file does not contain the terms themselves.
TERMS = [
    "berry" + "essa", "neb" + "ula", "sd" + "ma", "mid" + "way", "isen" + "gard",
    "mas" + "ter", "sla" + "ve", "white" + "list", "black" + "list", "white" + "day", "black" + "day",
    "lap" + "top", "a" + "ws", "ama" + "zon",
]
SUFFIXES = {".py", ".md", ".tex", ".bib", ".rego", ".json", ".sh", ".txt", ".csv", ".toml", ".in", ".lock", ".cfg"}
SKIP_DIRS = {".tools", ".venv", "__pycache__", ".pytest_cache", "build", ".git"}
SKIP_NAMES = {"LICENSE", "LICENSE-DATA", "LICENSE-TEXT"}
_RE = re.compile(r"\b(" + "|".join(TERMS) + r")", re.I)


def scan(root: Path) -> list:
    hits = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.name in SKIP_NAMES or SKIP_DIRS & set(p.relative_to(root).parts):
            continue
        if p.suffix not in SUFFIXES and p.name not in ("Makefile",):
            continue
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            m = _RE.search(line)
            if m:
                hits.append((str(p.relative_to(root)), n, m.group(0)))
    return hits


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    h = scan(root)
    for f, n, t in h:
        print(f"{f}:{n}: restricted term {t!r}")
    print(f"{len(h)} restricted-term hits")
    sys.exit(1 if h else 0)

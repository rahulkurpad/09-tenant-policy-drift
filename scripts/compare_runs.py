#!/usr/bin/env python3
"""Compare two mutations.csv files on the columns both share: dangerous label, volumes and gate flags.

Usage: compare_runs.py OLD_CSV NEW_CSV OUT_JSON
"""
from __future__ import annotations

import csv
import json
import sys


def main():
    old, new, out = sys.argv[1:4]
    a = {(r["seed"], r["op"]): r for r in csv.DictReader(open(old))}
    b = {(r["seed"], r["op"]): r for r in csv.DictReader(open(new))}
    common = sorted(set(a) & set(b))
    flags = sorted(k for k in next(iter(a.values())) if k.startswith("flag_") and k in next(iter(b.values())))
    res = {"rows_old": len(a), "rows_new": len(b), "rows_common": len(common),
           "dangerous_label_diff": sum(1 for k in common if (a[k]["label"] == "dangerous") != (b[k]["label"] == "dangerous")),
           "volume_diff": sum(1 for k in common for c in ("permissive", "restrictive", "iso_volume", "priv_volume")
                              if a[k][c] != b[k][c]),
           "flag_diff": {f: sum(1 for k in common if a[k][f] != b[k][f]) for f in flags},
           "relabelled_to_latent": sum(1 for k in common if b[k]["label"] == "latent"),
           "old_label_of_latent": {}}
    for k in common:
        if b[k]["label"] == "latent":
            res["old_label_of_latent"][a[k]["label"]] = res["old_label_of_latent"].get(a[k]["label"], 0) + 1
    open(out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(res)


if __name__ == "__main__":
    main()

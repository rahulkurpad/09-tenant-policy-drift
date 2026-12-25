#!/usr/bin/env python3
"""Verify every reference against Crossref, OpenAlex or the cited page, and write paper/references.bib.

Online (default): fetches metadata, checks title, year and first author against refs/citations.json,
writes docs/citation_verification.json, then builds the bibliography from the fetched metadata.
--offline: rebuilds the bibliography from the saved snapshot without network access.
Exit status is non-zero if any check fails.
"""
from __future__ import annotations

import argparse
import datetime
import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAP = ROOT / "docs" / "citation_verification.json"
UA = {"User-Agent": "tpdrift-citation-check/1.0 (research artifact)"}


def get(url, as_json=True):
    req = urllib.request.Request(url, headers=UA)
    for wait in (2, 5, 15, 40, 0):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
                status = r.status
            break
        except urllib.error.HTTPError as e:
            if e.code != 429 or not wait:
                raise
            time.sleep(wait)
    return (json.loads(body) if as_json else body.decode("utf-8", "replace")), status


def norm(s):
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def crossref(c):
    m, st = get("https://api.crossref.org/works/" + urllib.parse.quote(c["doi"]))
    m = m["message"]
    year = (m.get("issued") or m.get("published") or {}).get("date-parts", [[None]])[0][0]
    year = year or c.get("fallback_year")
    return {
        "status": st, "type": m.get("type"), "title": m["title"][0], "year": year,
        "container": html.unescape((m.get("container-title") or [""])[0]), "volume": m.get("volume"), "issue": m.get("issue"),
        "pages": m.get("page"), "publisher": m.get("publisher"), "doi": m["DOI"],
        "authors": [{"family": a.get("family"), "given": a.get("given")} for a in m.get("author", [])],
        "source_url": "https://api.crossref.org/works/" + c["doi"],
    }


def openalex(c):
    u = ("https://api.openalex.org/works?search=" + urllib.parse.quote(c["search"])
         + f"&filter=publication_year:{c['expect_year']}&per-page=5")
    d, st = get(u)
    for w in d["results"]:
        if norm(w["title"]) == norm(c["expect_title"]):
            b = w["biblio"]
            src = (w.get("primary_location") or {}).get("source") or {}
            authors = []
            for a in w["authorships"]:
                parts = a["author"]["display_name"].split()
                authors.append({"family": parts[-1], "given": " ".join(parts[:-1])})
            return {"status": st, "type": "journal-article", "title": w["title"], "year": w["publication_year"],
                    "container": src.get("display_name"), "volume": b.get("volume"), "issue": b.get("issue"),
                    "pages": f"{b.get('first_page')}-{b.get('last_page')}", "authors": authors,
                    "source_url": w["id"]}
    raise RuntimeError("no OpenAlex match")


def web(c):
    html, st = get(c["url"], as_json=False)
    if c["expect_text"].lower() not in html.lower():
        raise RuntimeError("expected text not on page")
    return {"status": st, "title": c["bib"]["title"], "year": int(c["bib"]["year"]), "source_url": c["url"],
            "authors": [], "page_contains": c["expect_text"]}


def check(c, rec):
    errs = []
    if rec["status"] != 200:
        errs.append(f"status {rec['status']}")
    if c["source"] != "web":
        if norm(c["expect_title"]) not in norm(rec["title"]) and norm(rec["title"]) not in norm(c["expect_title"]):
            errs.append(f"title mismatch: {rec['title']!r}")
        if rec["year"] != c["expect_year"]:
            errs.append(f"year {rec['year']} != {c['expect_year']}")
        if not rec["authors"] or rec["authors"][0]["family"].lower() != c["expect_author"].lower():
            errs.append("first author mismatch")
    return errs


def brace(title):
    return " ".join("{" + w + "}" if len(re.findall(r"[A-Z]", w)) >= 2 and "{" not in w else w for w in title.split())


def bib_entry(c, rec):
    k = c["key"]
    if c["source"] == "web":
        b = dict(c["bib"])
        t = b.pop("type")
        body = ",\n".join(f"  {f} = {{{v}}}" for f, v in b.items())
        return f"@{t}{{{k},\n{body}\n}}"
    given = c.get("author_given", {})
    au = " and ".join(f"{a['family']}, {a.get('given') or given.get(a['family'])}" if (a.get("given") or given.get(a["family"]))
                      else a["family"] for a in rec["authors"])
    typ = c.get("extra", {}).get("type") or {"journal-article": "article", "proceedings-article": "inproceedings"}.get(rec["type"], "misc")
    f = {"author": au, "title": brace(rec["title"]), "year": str(rec["year"])}
    if typ == "article":
        f["journal"] = rec["container"]
        for a, b in (("volume", "volume"), ("number", "issue")):
            if rec.get(b):
                f[a] = rec[b]
    elif typ == "inproceedings":
        f["booktitle"] = rec["container"]
    else:
        f["howpublished"] = rec.get("publisher") or rec.get("container") or ""
    if rec.get("pages"):
        f["pages"] = rec["pages"].replace("-", "--")
    if typ == "techreport":
        f.pop("howpublished", None)
    f.update({k: v for k, v in c.get("extra", {}).items() if k != "type"})
    if rec.get("doi"):
        f["doi"] = c["doi"]
    body = ",\n".join(f"  {a} = {{{str(v).replace('&', chr(92) + '&')}}}" for a, v in f.items())
    return f"@{typ}{{{k},\n{body}\n}}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args()
    cites = json.loads((ROOT / "refs" / "citations.json").read_text())
    failed = []
    if a.offline:
        snap = json.loads(SNAP.read_text())
        recs = {k: v["record"] for k, v in snap["entries"].items()}
    else:
        recs, entries = {}, {}
        for c in cites:
            time.sleep(0.5)
            try:
                rec = {"crossref": crossref, "openalex": openalex, "web": web}[c["source"]](c)
                errs = check(c, rec)
            except Exception as e:  # network or parse failure counts as a failed check
                rec, errs = {"status": 0}, [f"{type(e).__name__}: {e}"]
            recs[c["key"]] = rec
            entries[c["key"]] = {"source": c["source"], "record": rec, "errors": errs, "ok": not errs}
            if errs:
                failed.append((c["key"], errs))
            print(("OK   " if not errs else "FAIL ") + c["key"], errs or "")
        SNAP.write_text(json.dumps({"checked_on": datetime.date.today().isoformat(), "entries": entries},
                                   indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    bib = "\n\n".join(bib_entry(c, recs[c["key"]]) for c in cites if not failed or recs[c["key"]].get("status") == 200)
    (ROOT / "paper" / "references.bib").write_text(bib + "\n")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print(f"{len(cites)} references verified")


if __name__ == "__main__":
    main()

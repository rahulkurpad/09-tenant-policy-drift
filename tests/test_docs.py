from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_license_has_no_template_placeholders():
    text = (ROOT / "LICENSE").read_text()
    assert "[yyyy]" not in text and "[name of copyright owner]" not in text
    assert "Copyright 2026 Rahul Kurpad" in text


def test_license_scope_notes_are_well_formed():
    for name in ("LICENSE-DATA", "LICENSE-TEXT"):
        head = (ROOT / name).read_text()[:900]
        assert "\nAttribution 4.0 International license below" not in head
        assert head.count("applies to the") == 1
        assert "Scope of this license" in head


def test_author_block_and_disclosure():
    tex = (ROOT / "paper" / "paper.tex").read_text()
    assert "rahul.kurpad@gmail.com" in tex
    assert "Draft for IEEE" not in tex
    ack = tex[tex.index("\\section*{Acknowledgment}"):]
    assert "AI" in ack and "not an author" in ack


def test_submission_package_files_and_claims():
    sub = ROOT / "submission"
    for name in ("README.md", "venue.md", "cover_letter.md", "ai_disclosure.md", "data_availability.md",
                 "checklist.md"):
        assert (sub / name).is_file(), name
    venue = (sub / "venue.md").read_text()
    assert "IEEE Access" in venue and "Not recommended now" in venue and "Dependable and Secure" in venue
    ack = (ROOT / "paper" / "paper.tex").read_text()
    ack = ack[ack.index("\\section*{Acknowledgment}"):]
    assert "Kiro" in ack and "not an author" in ack and "sole author" in ack


def test_algorithm_returns_after_constant_decisions():
    tex = (ROOT / "paper" / "paper.tex").read_text()
    alg = tex[tex.index("\\begin{algorithm}"):tex.index("\\end{algorithm}")]
    assert "never refine further" in alg


def _real_counts():
    import json
    s = json.loads((ROOT / "results" / "real_pairs.json").read_text())["summary"]
    return s["usable"], s["completed_by_gate"]


def _expand(tex):
    import re
    macros = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{(.*)\}", (ROOT / "paper" / "generated" / "numbers_real.tex").read_text()))
    tex = re.sub(r"\\(\w+)(\{\})?", lambda m: macros.get(m.group(1), m.group(0)), tex)
    return re.sub(r"\s+", " ", tex.replace("~", " "))


def _overbroad(text, usable, graph_all=False):
    """Clauses that state gate agreement or completion on real pairs more broadly than the per-gate counts allow.
    ``graph_all``: the graph gate did finish every pair, so saying so is not overbroad."""
    import re
    bad = [] if graph_all else [
        r"\bgraph (gate|method|engine)s?\b(?![^.;]{0,30}\bnot\b)[^.;]{0,40}\b(finish\w*|complet\w*)\b[^.;]{0,15}\b(all|every)\b"]
    bad += [
        r"\b(all|four|the|exact)( four)?( exact)? gates (finish\w*|complet\w*) (on )?(all|every)\b",
        rf"\bgates agree\w*( with each other)?( and with OPA)? on (all |every )?{usable}\b",
        r"\bexact gates agree and OPA\b",
        r"\bagree\w* on (all|every) (usable|real)\b",
    ]
    hits = []
    for clause in re.split(r"[.;]\s", text):
        if any(re.search(b, clause, re.I) for b in bad):
            hits.append(clause.strip()[:160])
        elif re.search(r"\bgates agree", clause, re.I) and "OPA" in clause:
            hits.append(clause.strip()[:160])
        elif re.search(r"\bgates agree", clause, re.I) and re.search(r"\bpairs?\b", clause) \
                and not re.search(r"\b(finish|complet)", clause, re.I):
            hits.append(clause.strip()[:160])
    return hits


def test_real_pair_agreement_is_scoped_to_completed_gates():
    usable, done = _real_counts()
    gen = (ROOT / "paper" / "generated" / "numbers_real.tex").read_text()
    for k, v in done.items():
        assert f"\\newcommand{{\\pairsDone{k.replace('_', '').capitalize()}}}{{{v}}}" in gen, k
    assert done["dense"] < usable
    for old in ("the exact gates agree and OPA matches the model on all 64,754 requests checked",
                f"the exact gates agree with each other and with OPA on {usable} real and controlled version pairs",
                "On 67 pairs the graph gate finished all of them and the gates agree",
                "the four exact gates agree on the 67 usable pairs"):
        assert _overbroad(old, usable), old
    tex = _expand((ROOT / "paper" / "paper.tex").read_text())
    docs = {"paper.tex": tex, "manuscript/paper.tex": _expand((ROOT / "submission" / "manuscript" / "paper.tex").read_text())}
    for p in [ROOT / "README.md", ROOT / "LIMITATIONS.md", ROOT / "DATA_CARD.md", ROOT / "docs" / "DEVLOG.md",
              *sorted((ROOT / "submission").glob("*.md"))]:
        docs[str(p.relative_to(ROOT))] = " ".join(p.read_text().split())
    for name, text in docs.items():
        assert _overbroad(text, usable, done["graph"] == usable) == [], name
    abstract = tex[tex.index("\\begin{abstract}"):tex.index("\\end{abstract}")]
    concl = tex[tex.index("\\section{Conclusion}"):tex.index("\\section*{Acknowledgment}")]
    for name, text in (("abstract", abstract), ("conclusion", concl), ("README.md", docs["README.md"]),
                       ("cover_letter.md", docs["submission/cover_letter.md"])):
        assert f"graph gate {done['graph']}" in text and f"dense enumeration {done['dense']}" in text, name
        assert f"finish all {usable}" in text or f"finish every pair" in text, name


def test_real_pair_claims_in_built_pdfs():
    import pytest
    pypdf = pytest.importorskip("pypdf")
    usable, done = _real_counts()
    for pdf in (ROOT / "paper" / "paper.pdf", ROOT / "submission" / "manuscript" / "paper.pdf"):
        text = " ".join(" ".join(pg.extract_text() or "" for pg in pypdf.PdfReader(pdf).pages).split())
        text = text.replace("- ", "")
        assert _overbroad(text, usable, done["graph"] == usable) == [], pdf.name
        assert f"graph gate {done['graph']}" in text, pdf.name


TEMPLATE_SHA256 = "60c7efc9db8ac9e8bdb31c550ad4e03cb6f258a878ececc0bc690b6203e45a67"


def test_manuscript_uses_the_official_ieee_access_template():
    import hashlib
    import re
    import zipfile
    tex = (ROOT / "paper" / "paper.tex").read_text()
    assert tex.startswith("\\documentclass{ieeeaccess}")
    assert "IEEEtran}" not in tex.split("\n")[0]
    assert tex.index("\\end{keywords}") < tex.index("\\maketitle") < tex.index("\\section{Introduction}")
    assert "\\begin{IEEEbiographynophoto}{Rahul Kurpad}" in tex and "\\EOD" in tex
    kw = re.search(r"\\begin\{keywords\}(.*?)\\end\{keywords\}", tex, re.S).group(1).split(",")
    assert 3 <= len(kw) <= 10
    assert TEMPLATE_SHA256 in (ROOT / "scripts" / "build_access.sh").read_text()
    sub = ROOT / "submission"
    assert TEMPLATE_SHA256 in (sub / "manuscript" / "BUILD.txt").read_text()
    assert (sub / "manuscript" / "paper.tex").read_text() == tex
    assert (sub / "manuscript" / "paper.pdf").read_bytes() == (ROOT / "paper" / "paper.pdf").read_bytes()
    z = (sub / "source.zip").read_bytes()
    assert hashlib.sha256(z).hexdigest() in (sub / "source.zip.sha256").read_text()
    assert len(z) < 40 * 1024 * 1024 and (ROOT / "paper" / "paper.pdf").stat().st_size < 40 * 1024 * 1024
    with zipfile.ZipFile(sub / "source.zip") as zf:
        names = set(zf.namelist())
        assert {"paper.tex", "paper.bbl", "references.bib", "paper.pdf", "BUILD.txt"} <= names
        assert "ieeeaccess.cls" not in names
        assert zf.read("paper.pdf") == (ROOT / "paper" / "paper.pdf").read_bytes()

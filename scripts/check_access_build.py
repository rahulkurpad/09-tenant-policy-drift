"""Checks for the IEEE Access build. Modes:
  check_access_build.py DIR              log and PDF checks for a build directory (paper.pdf, final.log, bibtex.log)
  check_access_build.py --zip SRC ZIP    write a deterministic zip of the bundle directory SRC
  check_access_build.py --same-pdf A B   the two PDFs have the same text and page count (and bytes, reported)
Exits non-zero on undefined citations or references, overfull boxes wider than OVERFULL_PT, LaTeX or BibTeX errors,
missing fonts embedding, an abstract outside 150-250 words, keywords outside 3-10, a missing biography or AI
disclosure, or files of 40 MB or more."""
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

OVERFULL_PT = 1.0
MAX_BYTES = 40 * 1024 * 1024
ZIP_DATE = (2026, 12, 31, 0, 0, 0)


def fail(msg):
    print("FAIL:", msg, file=sys.stderr)
    sys.exit(1)


def abstract_words(tex):
    m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", tex, re.S)
    body = m.group(1)
    macros = {}
    for d in ("numbers", "numbers_heldout", "numbers_real", "numbers_tenant"):
        for k, v in re.findall(r"\\newcommand\{\\(\w+)\}\{([^{}]*)\}", (Path("paper/generated") / f"{d}.tex").read_text()):
            macros[k] = v
    body = re.sub(r"\\(\w+)\{\}", lambda mm: macros.get(mm.group(1), mm.group(0)), body)
    body = re.sub(r"\\(\w+)\b", lambda mm: macros.get(mm.group(1), ""), body)
    body = body.replace("\\%", "%").replace("~", " ").replace("{", "").replace("}", "")
    return len(body.split())


def overfulls(log, tex):
    """(kind, width) per overfull box; kind is 'output' (page header/footer), 'maketitle' (the title block line) or
    'text'."""
    lines = tex.splitlines()
    first = next(i for i, l in enumerate(lines, 1) if l.strip() == "\\maketitle")
    last = first
    while last < len(lines) and not lines[last].strip():
        last += 1  # blank lines after \maketitle end the same paragraph
    title_lines = range(first, last + 1)
    out = []
    for m in re.finditer(r"Overfull \\[hv]box \(([\d.]+)pt too (?:wide|high)\) (has occurred while \\output is active|"
                         r"in paragraph at lines (\d+)--(\d+)|.*)", log):
        w = float(m.group(1))
        if "output is active" in m.group(2):
            out.append(("output", w))
        elif m.group(3) and int(m.group(3)) == int(m.group(4)) and int(m.group(3)) in title_lines:
            out.append(("maketitle", w))
        else:
            out.append(("text", w))
    return out


def class_intrinsic(log_path, tex_path):
    """Overfull signatures that the unmodified official template sample itself produces with ieeeaccess.cls."""
    sigs = overfulls(log_path.read_text(errors="replace"), tex_path.read_text())
    return {s for s in sigs if s[0] in ("output", "maketitle")}


def check_dir(d):
    d = Path(d)
    log = (d / "final.log").read_text(errors="replace")
    bib = (d / "bibtex.log").read_text(errors="replace")
    pdf = d / "paper.pdf"
    if re.search(r"^! ", log, re.M):
        fail("LaTeX error in log")
    for pat in (r"Citation `[^']*' (?:on page \d+ )?undefined", r"Reference `[^']*' (?:on page \d+ )?undefined",
                r"There were undefined references", r"Label `[^']*' multiply defined", r"Rerun to get"):
        if re.search(pat, log):
            fail(f"log matches {pat}")
    if re.search(r"^Warning--|\(There (was|were) \d+ error", bib, re.M):
        fail("BibTeX warnings or errors:\n" + bib[-800:])
    intrinsic = class_intrinsic(d / "template.log", d / "template.tex")
    over, allowed = [], 0
    for sig in overfulls(log, Path("paper/paper.tex").read_text()):
        if sig[1] <= OVERFULL_PT:
            continue
        if sig in intrinsic:
            allowed += 1
        else:
            over.append(sig)
    if over:
        fail(f"material overfull boxes (> {OVERFULL_PT} pt) not produced by the template sample: {over}")
    print(f"log ok: no undefined citations or references; {allowed} overfull box(es) match the template sample's own "
          f"class header/footer and title-block signatures {sorted(intrinsic)}; none other above {OVERFULL_PT} pt")
    fonts = subprocess.run(["pdffonts", str(pdf)], capture_output=True, text=True, check=True).stdout.splitlines()[2:]
    rows = [l for l in fonts if l.strip()]
    for l in rows:
        m = re.search(r"\s(yes|no)\s+(yes|no)\s+(yes|no)\s+\d+\s+\d+\s*$", l)
        if not m or m.group(1) != "yes":
            fail("font not embedded: " + l)
    type3 = [l.split()[0] for l in rows if "Type 3" in l]
    if type3:
        fail(f"Type 3 fonts present: {type3}")
    pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True).stdout).group(1))
    size = pdf.stat().st_size
    if size >= MAX_BYTES:
        fail("PDF is 40 MB or more")
    tex = Path("paper/paper.tex").read_text()
    n = abstract_words(tex)
    if not 150 <= n <= 250:
        fail(f"abstract has {n} words")
    kw = re.search(r"\\begin\{keywords\}(.*?)\\end\{keywords\}", tex, re.S).group(1).strip().split(",")
    if not 3 <= len(kw) <= 10:
        fail(f"{len(kw)} keywords")
    if "\\begin{IEEEbiographynophoto}" not in tex:
        fail("no biography")
    ack = tex[tex.index("\\section*{Acknowledgment}"):]
    if "Generative AI" not in ack or "\\cite{kiro2026}" not in ack:
        fail("AI disclosure with citation missing")
    text = subprocess.run(["pdftotext", str(pdf), "-"], capture_output=True, text=True).stdout
    low = " ".join(text.lower().split())
    if ("acknowledgment" not in low or "generative ai" not in low or "is an independent researcher working on" not in low
            or "orcid: 0009-0007-1478-9881" not in low):
        fail("acknowledgment or biography text missing in PDF")
    print(f"pdf ok: {pages} pages, {size} bytes, {len(rows)} fonts, abstract {n} words, {len(kw)} keywords, biography and AI disclosure present")
    (d / "check_summary.txt").write_text(f"pages={pages}\nbytes={size}\nabstract_words={n}\nkeywords={len(kw)}\noverfull_small={len(over)}\n")


def make_zip(src, out):
    src = Path(src)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                zi = zipfile.ZipInfo(str(p.relative_to(src)), date_time=ZIP_DATE)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                z.writestr(zi, p.read_bytes())
    size = Path(out).stat().st_size
    if size >= MAX_BYTES:
        fail("source zip is 40 MB or more")
    print(f"zip ok: {out} {size} bytes")


def same_pdf(a, b):
    ta = subprocess.run(["pdftotext", a, "-"], capture_output=True, text=True).stdout
    tb = subprocess.run(["pdftotext", b, "-"], capture_output=True, text=True).stdout
    if ta != tb:
        fail("rebuilt PDF text differs from paper/paper.pdf")
    ha, hb = (hashlib.sha256(Path(x).read_bytes()).hexdigest() for x in (a, b))
    print("source zip rebuild: text identical;", "bytes identical" if ha == hb else "bytes differ")
    if ha != hb:
        fail("rebuilt PDF bytes differ")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "--zip":
        make_zip(a[1], a[2])
    elif a and a[0] == "--same-pdf":
        same_pdf(a[1], a[2])
    elif len(a) == 1:
        check_dir(a[0])
    else:
        sys.exit(__doc__)

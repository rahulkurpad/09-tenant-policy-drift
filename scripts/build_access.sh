#!/bin/sh
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
TEMPLATE=ACCESS_latex_template_20260513-1-1.zip
TEMPLATE_URL=https://ieeeaccess.ieee.org/wp-content/uploads/2026/05/$TEMPLATE
TEMPLATE_SHA=60c7efc9db8ac9e8bdb31c550ad4e03cb6f258a878ececc0bc690b6203e45a67
CACHE=paper/.ieeeaccess
export SOURCE_DATE_EPOCH=1798000000 FORCE_SOURCE_DATE=1 TZ=UTC

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

mkdir -p "$CACHE"
if [ ! -f "$CACHE/$TEMPLATE" ] || [ "$(sha "$CACHE/$TEMPLATE")" != "$TEMPLATE_SHA" ]; then
  curl -fsSL "$TEMPLATE_URL" -o "$CACHE/$TEMPLATE" || true
fi
[ -f "$CACHE/$TEMPLATE" ] && [ "$(sha "$CACHE/$TEMPLATE")" = "$TEMPLATE_SHA" ] || {
  echo "IEEE Access template missing or wrong SHA-256; need $TEMPLATE ($TEMPLATE_SHA) in $CACHE" >&2; exit 1; }

if ! command -v pdflatex >/dev/null 2>&1; then
  [ -z "$NO_CONTAINER" ] && command -v finch >/dev/null 2>&1 || { echo "pdflatex not found" >&2; exit 1; }
  exec finch run --rm -v "$ROOT":/work -w /work "${TEX_IMAGE:-research-texlive:2026}" sh scripts/build_access.sh
fi

compile() {
  (cd "$1"
   pdflatex -interaction=nonstopmode -halt-on-error paper > pass1.log 2>&1
   bibtex paper > bibtex.log 2>&1
   n=2
   while [ $n -le 5 ]; do
     pdflatex -interaction=nonstopmode -halt-on-error paper > pass$n.log 2>&1
     grep -q "Rerun to get\|Label(s) may have changed" pass$n.log || break
     n=$((n+1))
   done
   cp pass$n.log final.log)
}
stage() {
  rm -rf "$1"; mkdir -p "$1"
  unzip -q "$CACHE/$TEMPLATE" -d "$1/tpl"
  cp "$1"/tpl/*/* "$1"/
  rm -rf "$1/tpl" "$1/access.tex" "$1/access.pdf"
  cp paper/paper.tex paper/references.bib "$1"/
  cp -R paper/generated paper/figures "$1"/
}

B=build/access
stage $B
compile $B
T=build/access_template
rm -rf $T; mkdir -p $T; unzip -q "$CACHE/$TEMPLATE" -d $T/tpl; cp $T/tpl/*/* $T/
grep -v '^\\usepackage{algorithmic}$' $T/tpl/*/access.tex > $T/template.tex
(cd $T && pdflatex -interaction=nonstopmode template > /dev/null 2>&1 && pdflatex -interaction=nonstopmode template > /dev/null 2>&1) || {
  echo "template sample did not compile" >&2; exit 1; }
cp $T/template.log $T/template.tex $B/
python3 scripts/check_access_build.py $B
cp $B/paper.pdf paper/paper.pdf
(cd paper && { if command -v sha256sum >/dev/null 2>&1; then sha256sum paper.pdf; else shasum -a 256 paper.pdf; fi; } | tee paper.pdf.sha256)

OUT=submission/manuscript
rm -rf "$OUT"; mkdir -p "$OUT"
cp paper/paper.tex paper/references.bib "$B/paper.bbl" paper/paper.pdf "$OUT"/
cp -R paper/generated paper/figures "$OUT"/
cat > "$OUT/BUILD.txt" <<EOF
Main file: paper.tex. Build with the IEEE Access LaTeX template ACCESS_latex_template_20260513 (SHA-256 $TEMPLATE_SHA),
downloaded from $TEMPLATE_URL, with every file of its ACCESS_latex_template_20260513/ folder except access.tex and
access.pdf copied into this directory: pdflatex paper; bibtex paper; pdflatex paper; pdflatex paper. paper.bbl is
included for builds without BibTeX. paper.pdf is the PDF built from this source with TeX Live 2025 pdfTeX 1.40.26.
EOF
(cd "$OUT" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | while read f; do echo "$(sha "$f")  $f"; done > SHA256SUMS)
python3 scripts/check_access_build.py --zip "$OUT" submission/source.zip
(cd submission && echo "$(sha source.zip)  source.zip" > source.zip.sha256)

V=build/access_verify
rm -rf $V; mkdir -p $V/z; unzip -q submission/source.zip -d $V/z
unzip -q "$CACHE/$TEMPLATE" -d $V/tpl; cp $V/tpl/*/* $V/z/; rm -f $V/z/access.tex $V/z/access.pdf
rm -f $V/z/paper.pdf $V/z/paper.bbl
compile $V/z
python3 scripts/check_access_build.py --same-pdf $V/z/paper.pdf paper/paper.pdf
echo "IEEE Access build OK: paper/paper.pdf, submission/source.zip"

#!/bin/sh
# Assemble submission/manuscript/ from paper/ (source, generated tables and numbers, figures, bibliography, PDF) and
# write SHA256SUMS for the bundle. Run after scripts/build_paper.sh. Usage: sh scripts/build_submission.sh
set -e
cd "$(dirname "$0")/.."
OUT=submission/manuscript
rm -rf "$OUT"
mkdir -p "$OUT/generated/tables" "$OUT/figures"
cp paper/paper.tex paper/references.bib "$OUT/"
cp paper/generated/numbers.tex paper/generated/numbers_heldout.tex paper/generated/numbers_real.tex "$OUT/generated/"
cp paper/generated/tables/*.tex "$OUT/generated/tables/"
cp paper/figures/*.pdf "$OUT/figures/"
[ -f paper/paper.pdf ] && cp paper/paper.pdf "$OUT/"
(cd "$OUT" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS)
echo "submission bundle: $OUT ($(wc -l < "$OUT/SHA256SUMS") files)"

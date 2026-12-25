#!/bin/sh
# Build paper/paper.pdf with tectonic and a fixed SOURCE_DATE_EPOCH. Skips with a notice if tectonic is missing;
# REQUIRE_PDF=1 turns that into an error.
set -e
cd "$(dirname "$0")/../paper"
TECTONIC=${TECTONIC:-tectonic}
if ! command -v "$TECTONIC" >/dev/null 2>&1; then
  echo "paper: tectonic not found; paper/paper.pdf was not rebuilt." >&2
  [ -n "$REQUIRE_PDF" ] && exit 1
  exit 0
fi
"$TECTONIC" --version
SOURCE_DATE_EPOCH=1798000000 "$TECTONIC" paper.tex
shasum -a 256 paper.pdf | tee paper.pdf.sha256

#!/bin/sh
set -e
cd "$(dirname "$0")/.."
if ! command -v pdflatex >/dev/null 2>&1 && ! command -v finch >/dev/null 2>&1; then
  echo "paper: neither pdflatex nor finch found; paper/paper.pdf was not rebuilt." >&2
  [ -n "$REQUIRE_PDF" ] && exit 1
  exit 0
fi
exec sh scripts/build_access.sh

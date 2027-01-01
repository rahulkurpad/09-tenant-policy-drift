#!/bin/sh
set -e
cd "$(dirname "$0")/.."
(cd submission/manuscript && shasum -a 256 -c SHA256SUMS > /dev/null)
(cd submission && shasum -a 256 -c source.zip.sha256 > /dev/null)
cmp -s paper/paper.pdf submission/manuscript/paper.pdf
(cd paper && shasum -a 256 -c paper.pdf.sha256 > /dev/null)
echo "submission bundle: submission/manuscript ($(wc -l < submission/manuscript/SHA256SUMS) files) and submission/source.zip verified"

#!/bin/sh
# Download the pinned OPA release for this platform to .tools/opa and verify its SHA-256 against refs/opa.lock.json.
# Usage: sh scripts/fetch_opa.sh   (then OPA=.tools/opa sh reproduce.sh)
set -e
cd "$(dirname "$0")/.."
PY=${PY:-python3}
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) PLAT=darwin/arm64 ;;
  Darwin-x86_64) PLAT=darwin/amd64 ;;
  Linux-x86_64) PLAT=linux/amd64 ;;
  Linux-aarch64|Linux-arm64) PLAT=linux/arm64 ;;
  *) echo "no pinned OPA asset for this platform" >&2; exit 1 ;;
esac
FILE=$($PY -c "import json,sys;print(json.load(open('refs/opa.lock.json'))['assets'][sys.argv[1]]['file'])" "$PLAT")
SUM=$($PY -c "import json,sys;print(json.load(open('refs/opa.lock.json'))['assets'][sys.argv[1]]['sha256'])" "$PLAT")
BASE=$($PY -c "import json;print(json.load(open('refs/opa.lock.json'))['download_base'])")
mkdir -p .tools
curl -fsSL -o .tools/opa "$BASE$FILE"
chmod +x .tools/opa
GOT=$(shasum -a 256 .tools/opa | cut -d' ' -f1)
if [ "$GOT" != "$SUM" ]; then echo "checksum mismatch: $GOT != $SUM" >&2; rm -f .tools/opa; exit 1; fi
echo "opa $PLAT verified: $GOT"

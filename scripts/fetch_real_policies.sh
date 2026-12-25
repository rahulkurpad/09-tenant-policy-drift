#!/bin/sh
# Clone the pinned public Rego corpora used by scripts/real_policy_census.py into .tools/real/ (Apache-2.0 sources,
# not redistributed in this repository). Usage: sh scripts/fetch_real_policies.sh
set -e
cd "$(dirname "$0")/.."
mkdir -p .tools/real
fetch() {
  [ -d ".tools/real/$1/.git" ] || git clone -q "$2" ".tools/real/$1"
  git -C ".tools/real/$1" checkout -q "$3"
}
fetch gatekeeper-library https://github.com/open-policy-agent/gatekeeper-library.git ed70ef090927582c0814f568587f55d1ab2a1a53
fetch opa-envoy-plugin https://github.com/open-policy-agent/opa-envoy-plugin.git ec36386b957726aa25fa66e16e1a6e63704c7213

#!/bin/sh
# One-command reproduction of study 09. Run from this directory: sh reproduce.sh
# Steps: environment, tests, experiments on the evaluation seeds, optional OPA validation (OPA=/path/to/opa, opa on
# PATH, or .tools/opa from scripts/fetch_opa.sh), report (tables, figures, numbers), restricted-term scan, citation
# check (offline snapshot by default; ONLINE=1 re-fetches), and the submission package.
set -e
cd "$(dirname "$0")"
PY=${PY:-python3}
[ -d .venv ] || $PY -m venv .venv
.venv/bin/pip install --quiet -r requirements.lock
.venv/bin/python -m pytest -q
.venv/bin/python scripts/run_experiments.py
.venv/bin/python scripts/run_experiments.py --start 100000 --counts 80,60,30 --no-scaling --out results/heldout
if [ -d .tools/real/gatekeeper-library ] && [ -d .tools/real/opa-envoy-plugin ]; then
  .venv/bin/python scripts/real_policy_census.py .tools/real/gatekeeper-library .tools/real/opa-envoy-plugin
else
  echo "real corpora not fetched: kept results/real_policy_census.json (sh scripts/fetch_real_policies.sh)" >&2
fi
if [ -n "$OPA" ] || command -v opa >/dev/null 2>&1 || [ -x .tools/opa ]; then
  .venv/bin/python scripts/validate_with_opa.py
  if [ -d .tools/real/gatekeeper-library ]; then
    .venv/bin/python scripts/real_coverage.py
    .venv/bin/python scripts/real_pairs.py
  fi
  .venv/bin/python scripts/build_tenant_corpus.py --check
  .venv/bin/python scripts/tenant_corpus.py
  .venv/bin/python scripts/tenant_scaling.py
else
  echo "opa not found: kept the existing results/opa_validation.json (set OPA or run sh scripts/fetch_opa.sh)" >&2
fi
.venv/bin/python scripts/make_report.py
.venv/bin/python scripts/heldout_report.py
.venv/bin/python scripts/real_report.py
.venv/bin/python scripts/tenant_report.py
.venv/bin/python scripts/demo_explain.py > /dev/null
.venv/bin/python scripts/scan_terms.py
if [ -n "$ONLINE" ]; then .venv/bin/python scripts/verify_citations.py; else .venv/bin/python scripts/verify_citations.py --offline; fi
sh scripts/build_paper.sh
sh scripts/build_submission.sh

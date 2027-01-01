# Data and code availability

The evaluation data are synthetic and are produced by the released code, except the author-created tenant corpus in `data/tenant_corpus/`, which is written by hand and stored. Public Apache-2.0 Rego is read in place for the real-policy results. No personal, customer or proprietary data were used.

| Item | Location in this repository | License |
| --- | --- | --- |
| Code (library, scripts, tests) | `src/`, `scripts/`, `tests/` | Apache-2.0 (`LICENSE`) |
| Raw per-edit results, evaluation seeds | `results/mutations.csv`, `results/base_policies.csv`, `results/run_info.json` | CC BY 4.0 (`LICENSE-DATA`) |
| Raw per-edit results, fresh seeds | `results/heldout/` | CC BY 4.0 |
| Scaling measurements | `results/scaling.csv` | CC BY 4.0 |
| OPA differential validation | `results/opa_validation.json` (pinned OPA 1.0.0, checksum in `refs/opa.lock.json`) | CC BY 4.0 |
| Census of public Rego | `results/real_policy_census.json` (per-file counts only; sources are fetched by `scripts/fetch_real_policies.sh` at pinned commits and are Apache-2.0 in their own repositories, not redistributed here) | CC BY 4.0 |
| Real-policy coverage and version pairs | `results/real_coverage.json`, `results/real_pairs.json` (counts, hashes, commits; no policy text), and the previous run's `*_previous.json` | CC BY 4.0 |
| Author-created tenant corpus | `data/tenant_corpus/` (policies, isolation specs, manifests), results in `results/tenant_corpus.json` | CC BY 4.0 |
| Tenant scaling benchmark | `results/tenant_scaling.json` (policies regenerated from seeds by `scripts/tenant_scaling.py`) | CC BY 4.0 |
| Manuscript text and figures | `paper/`, `submission/manuscript/` | CC BY 4.0 (`LICENSE-TEXT`) |

Reproduction: `sh reproduce.sh` (see `README.md`). Labels, flags and volumes reproduce exactly for a given code and
library version; timings depend on the machine. The repository has no public URL yet. Add a DOI-bearing archive (for
example a Zenodo release) before submission if the venue asks for a persistent identifier, and put its URL here and in the
manuscript.

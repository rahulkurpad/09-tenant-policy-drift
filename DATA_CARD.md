# Data card: synthetic multi-tenant policies and controlled edits

## Summary

Synthetic Rego-style authorization policies for a multi-tenant delivery service, and pairs of (old, new) policies
produced by controlled edit operators. Each row of `results/mutations.csv` is one pair with the label computed by an
exhaustive dense reference, the flag and runtime of eleven change gates, and explanation scores. No real system, user
or personal data is involved; public admission-control Rego is read in place for the real-policy files below and not redistributed. Policies are regenerated from seeds; they are not stored.

License: CC BY 4.0 (`LICENSE-DATA`). Code is Apache-2.0 and manuscript text CC BY 4.0, separately.

## Files

| File | Content |
| --- | --- |
| `results/base_policies.csv` | One row per evaluation base policy: structure flags and absolute exposure in the isolation and privilege sets (all zero) |
| `results/mutations.csv` | One row per edit: evaluation seeds 1000.. (80 small, 80 medium, 40 large base policies), every applicable operator once |
| `results/heldout/` | Replication on fresh seeds (100000..; 80 small, 60 medium, 30 large base policies): `mutations.csv`, `base_policies.csv`, `run_info.json`, `summary_detectors.csv` |
| `results/real_coverage.json` | Coverage of the same public files by the OPA-tree front end: construct frequencies, per-file tier and blockers, per-entry OPA agreement counts; no policy text |
| `results/real_pairs.json` | Real-policy version pairs (authentic commits and labelled controlled edits): commits or edit hash, gate results, OPA request and mismatch counts; no policy text |
| `results/real_policy_census.json` | Per-file syntactic census of two public Apache-2.0 Rego repositories at pinned commits (file path, hash prefix, counts, feature flags); the policies themselves are not included |
| `results/scaling.csv` | Median of repeated timings per gate (including SMT), policy size 10 to 400 grants, two edit types, 20 policies per size |
| `results/run_info.json` | Source hash, seed range, counts, operators that did not apply, library versions |
| `results/summary_detectors.csv`, `paired_vs_graph.csv`, `per_operator.csv`, `strata_structure.csv`, `latent_by_operator.csv`, `detection_by_volume.csv`, `explanation_by_operator.csv`, `runtime_by_size.csv`, `scaling_summary.csv`, `scaling_loglog_fits.csv`, `intended_vs_label.csv` | Summaries derived from the two raw files |
| `results/numbers.json` | Every number used in the paper |
| `results/opa_validation.json` | Syntax check and decision agreement with the pinned OPA binary, on base policies and on mutated pairs from the evaluation and the fresh seeds |
| `results/run_compare.json` | Comparison of run 3 and run 4 on the shared columns |
| `results/explanation_examples.md` | Explanation output for the example policies |
| `data/examples/*.rego`, `spec.json` | Three hand-written policy versions and the isolation spec |
| `data/tenant_corpus/` | Author-created multi-tenant Rego corpus: 8 scenarios, each with `base.rego`, `spec.rego` (isolation spec as rule `breach`), `manifest.json` (English spec, variant edits, change kind, intended label, provenance) and `variants/*.rego`. Built from `scripts/build_tenant_corpus.py`; `--check` verifies the files. Written for this study, not taken from any system, not production evidence |
| `results/tenant_corpus.json` | Per variant: computed and intended label, drift, danger and latent volumes, per-gate result with CPU time and peak memory, OPA request and mismatch counts |
| `results/tenant_scaling.json` | Generated tenant policies (4 to 128 tenants, 3 seeds, 3 edits): per-gate result, CPU time, peak memory, OPA checks |
| `results/real_coverage_previous.json`, `results/real_pairs_previous.json` | Coverage tiers and graph-gate outcomes of the previous front end, kept to measure the change |

## Generation

`scripts/run_experiments.py` draws each base policy from `generate(seed, n_grants)` (12, 40 or 120 grants), applies
each operator in `mutate.ALL_OPS` with a stream seeded by (seed, operator), renders both versions, labels the pair
with `oracle.compare`, and runs all gates (sampling gates use streams seeded by the pair). Reruns with the same code and
library versions reproduce labels, flags and volumes exactly; timings vary.

## Columns of `mutations.csv`

| Column | Meaning |
| --- | --- |
| `seed`, `size`, `n_rules`, `backstop`, `priv_deny`, `n_shares` | Base policy and its structure flags |
| `op`, `op_detail`, `intended` | Operator, applied sub-operators for compound edits, design class (`rewrite`, `redundant`, `benign`, `dangerous`, `compound`) |
| `label` | Reference label: `equivalent`, `benign`, `latent` (a new allow into the danger sets that a deny still masks) or `dangerous` |
| `exposure_volume`, `latent` | Danger-set requests newly matched by an allow rule ignoring deny rules, and the latent flag |
| `permissive`, `restrictive` | Requests newly allowed, newly denied (of 138,240) |
| `iso_volume`, `priv_volume`, `isolation_leak` | Newly allowed requests outside the isolation spec, in the privilege set, and a leak flag |
| `engine_matches_reference`, `roundtrip_ok` | Validity checks (1 = pass) |
| `diff_lines`, `cells`, `ms_explain` | Changed text lines, drift cells, explanation time |
| `flag_<gate>`, `ms_<gate>` | Gate decision (1 = alert) and time in ms, for text, text_nc, canonical, lint, sample_1k, sample_10k, boundary_1k (targeted sampler), graph, bdd, smt (Z3), exhaustive |
| `expl_hit_top`, `expl_hit_any`, `expl_n_culprits`, `expl_precision` | Whether the explanation names the edited rule; empty unless the edit is dangerous |
| `expl_base_hit`, `expl_base_n`, `expl_base_precision` | The same for a plain rule diff (new allow rules and removed deny rules) |

## Tenant corpus

Principals carry tenants, roles, identifiers and attributes (clearance, MFA age, service-account names); resources carry
tenants, owners, previous owners, transfer states, sensitivity and retention locks; actions are per scenario. Changes
cover role changes, delegation, admin and break-glass exceptions, ownership transfer, deny rules, sharing, numeric
thresholds and latent escalation. Intended labels are the author's; computed labels come from the BDD over the joint
domain and are checked against OPA. Four computed labels differ from the intended ones and are kept as written.

## Known biases

Operator mix and policy structure are my design. Many edits intended as dangerous are harmless or latent
because the policies contain redundant protections. The label is the reference's, not the operator's.

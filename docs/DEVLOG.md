# Development log

1. Wrote the model, parser, engine and dense reference. Unit tests and a 12-policy trial run used seeds below
   1000. Evaluation seeds start at 1000 (offsets 10000, 20000 for medium and large). They were fixed before the
   first full run, but every full run below used them, so they are evaluation seeds, not untouched held-out data.
2. Trial run showed that edits meant to be dangerous were mostly harmless because the generator had no policy that
   relies on a deny rule. I added broad low-role grants that rely on the privilege deny and allow rules that rely on
   the tenant backstop, and added two operators (`widen_allow`, `drop_restriction`). Done before any full run.
3. Full run 1. The explanation scorer compared rule text, so one edit that reordered atoms was scored as a miss.
   I changed the scorer in `scripts/run_experiments.py` to compare rules by their atoms and did full run 2. Every
   label and gate flag was identical between runs 1 and 2.
4. Running the OPA check showed that a policy with no deny rule rendered `not forbid` with no `forbid` defined,
   which OPA rejects. I changed the renderer to add `default forbid := false` (or `permit`) when a side has no
   rules, added a test, and did full run 3. Labels and gate flags were identical to run 2. The run-1 and run-2 files
   were not kept, so those two comparisons cannot be re-checked from the repository.
5. Citation check: the Crossref DOI I first used for one reference pointed to a different article, and one
   reference was dropped because it named a vendor product. Each remaining reference was fetched and compared on
   title, year and first author (`docs/citation_verification.json`).
6. Review revision, full run 4 (source hash in `results/run_info.json`). No change to the generator, the operators
   or the diff algorithm. Changes: the reference and the engine also compute masked permissive exposure, and edits
   that are not dangerous but add an allow into the danger sets that a deny still blocks are labelled `latent`
   (earlier runs counted them as equivalent or benign); the intended class `preserving` was split into `rewrite` and
   `redundant`; two gates were added (targeted sampler, BDD); explanations are compared with a plain rule diff;
   base-policy exposure is written to `results/base_policies.csv`; statistics moved to per-operator averages with
   base-policy cluster bootstrap intervals and discordant counts instead of McNemar p-values. The run-3 outputs
   were kept in a scratch copy and compared with run 4 (item 7).
7. Comparison of run 3 and run 4 on the eight gates both runs share: see `results/run_compare.json`.
8. OPA validation was extended to mutated pairs from the evaluation seeds, using the release binary pinned in
   `refs/opa.lock.json`.
9. Revision for journal submission (run 5). Reviewed the diff algorithm for fall-through: the code returns as soon as both
   regions have constant decisions, but the pseudocode in the paper read as if a region with equal constant decisions
   was refined further. Rewrote the pseudocode, added an assertion in `engine.py` (at the last attribute every rule is a
   wildcard, so a decision must be constant) and `tests/test_random_policies.py`, which checks that emitted cells
   partition the drift set exactly on unstructured random policies (random value sets, wildcards, duplicates, deny-only
   and allow-only policies). No algorithm fault was found. Added a Z3 gate (`smt.py`) with its own integer encoding, tested against
   the dense reference on the same random policies. Added cluster bootstrap intervals for runtime medians, speed-ups and
   scaling slopes, 20 policies per scaling size, a fresh-seed replication (seeds 100000.., frozen code, run once), OPA checks
   on fresh-seed mutated pairs with points around the changed rules, and a syntactic census of two public Rego
   repositories (`scripts/real_policy_census.py`). The earlier prior-review file referred to in the task was not
   available, so each checklist item was checked against the study directly.
10. External review asked for coverage of real Rego. Counted constructs on OPA's own parse trees of the 92 public files and
   added a second front end (`src/tpdrift/real/`) that interprets those trees instead of re-parsing text, in order of file
   frequency: equality, functions (inlined), `:=`, iteration (arrays bounded to 2), `not`, partial set rules, `sprintf`
   as output, `object.get`, `startswith`/`endswith` with literal affixes, and template parameters fixed from a sample
   constraint. Two OPA behaviours were found by differential testing and then encoded: call arguments inside `not` are
   evaluated outside the negation (an earlier version had 22 mismatches on one controlled edit), and `not o.f` holds when
   `o` is absent. Coverage went from 0 to 38 of 92 files with 0 mismatches on 57,824 OPA requests. Version pairs: every
   Rego-changing commit of each supported bundle against its first parent (19 pairs, all translated) and 48 labelled
   controlled edits; Z3 and the BDD finished all 67, the graph gate 53 and dense enumeration 21, the gates agree on every
   pair each of them finished; separately, OPA matched the model on 64,754 requests. The synthetic experiment, its seeds and its
   results were not rerun or changed.
11. Review found that the abstract, conclusion and cover letter stated cross-gate agreement on the real pairs without
   the per-gate completion counts, which suggested that every gate, the graph gate included, had run on all 67. Rewrote them, the real-pair paragraph, the table caption and
   the README so agreement is limited to the pairs each gate finished, with the completion counts, and kept OPA
   agreement as a separate statement. Added a claim check in `tests/test_docs.py` that reads the counts from
   `results/real_pairs.json`. No experiment was rerun.

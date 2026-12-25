# Limitations

- The graph method, the BDD gate, the Z3 gate and the dense reference compute the same definition of dangerous drift, and all
  gates share the parser, the AST, the finite domain in `domain.py` and the danger-set definitions. Their agreement
  is agreement among separately implemented engines for one definition. It is not independent recall, and it would
  not reveal a fault in the shared parts or show that the definition suits a real platform.
- "Exact" means exact over the modelled subset: conjunctions of membership tests over seven finite attributes,
  deny-overrides combination, default deny. Comprehensions, functions, unbounded values and arbitrary negation are
  out of scope.
- Policies and edits are synthetic. Per-operator (macro) averages remove the dependence on how many edits each
  operator produced, not on which operators exist. No production policies or real policy histories were used.
- The OPA check samples requests on base policies and on mutated pairs (evaluation and fresh seeds), including points in and
  just outside the box of each changed rule. It does not prove that arbitrary Rego maps to the model, it is not exhaustive,
  and it does not check the danger sets.
- The pattern lint, the uniform and targeted samplers, the BDD and the Z3 encoding are my implementations. I did not run a
  production SMT policy analyser and make no claim relative to one. At this domain size Z3 answers in milliseconds, so
  no speed advantage over SMT is claimed.
- Evaluation seeds (1000 and up) were used by five full runs; they are not untouched held-out data. The fresh seeds (100000 and
  up) were run once after everything was frozen, with the same generator, so they test seed variability and not the choice of generator.
- No real tenant-isolation policy was evaluated. The real policies (Gatekeeper library and one OPA-Envoy example) govern
  Kubernetes admission and carry no isolation spec, so on them only permissive/restrictive drift is computed, not the
  danger classes. 54 of 92 files still use refused constructs; most remaining blockers are numeric comparisons,
  comprehensions, keys computed at run time, functions with several value branches and regular expressions.
- Real-policy support is exact over the per-pair finite domain with two stated exceptions: bundles that iterate are exact
  only for arrays of at most 2 elements, and 11 files (43 of 67 pairs) are supported only with `input.parameters` fixed to
  the template's first sample constraint. Untested intermediate objects are modelled as present; tests check that this
  loses no behaviour for the formula language, and OPA agreed on every point checked.
- The real-policy front end, domain and the four gates over it are my code; agreement among the gates shares the
  translation, and the OPA comparisons sample large domains (inside and next to drift cells plus 512 random points) rather
  than enumerate them. The graph gate did not finish 14 of 67 pairs (13 over a 120 s budget building the rule DNF, 1 over
  the 20,000-term limit), dense enumeration finished 21, and Z3 and the BDD finished all 67. Agreement among the gates is
  measured only on the pairs each of them finished.
- History pairs are 19 commits from 7 bundles of one repository; the controlled edits are mine and labelled as such.
- Intervals are base-policy cluster bootstrap intervals (recall, false alerts, runtime medians, scaling slopes); they do not
  cover variation in the generator or operator set.
- Runtime comes from one machine and one Python process. The algorithm is exponential in the number of attributes
  in the worst case; only six attributes and policies up to about 400 rules were measured.
- Explanation hits are close to true by construction (culprits are rules new or removed in the graph), and a plain
  rule diff scores similarly. Reviewer comprehension was not tested.

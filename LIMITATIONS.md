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
  Kubernetes admission and carry no isolation spec, so on them only permissive/restrictive drift is computed. The
  isolation classes are exercised on Rego only through `data/tenant_corpus/`, which I wrote: 8 scenarios, 58 variants
  and their intended labels are mine, and 4 computed labels differ from what I intended (documented in the paper). It is
  not evidence about production policies or how teams edit them. No licensed public policy with an isolation spec was
  found, so none is included.
- 46 of 92 public files still use refused constructs. The largest blocker is one helper copied into 16 bundles that
  tests a prefix cut from another input value (a relation between two input strings); then comprehensions, keys
  computed at run time, arithmetic and functions whose definitions can conflict.
- Real-policy support is exact over the per-pair finite domain with stated exceptions: iteration, `every` and membership
  in input arrays are exact only for arrays of at most 2 elements; many files are supported only with
  `input.parameters` fixed to the template's first sample constraint; regular expressions are limited to the RE2 subset
  in `src/tpdrift/real/relang.py`; order comparisons are only against numeric literals. Untested intermediate objects are
  modelled as present. Tests check the domain against random JSON values and OPA agreed on every point checked, but the
  checks are sampled for large domains.
- The real-policy front end, domain and gates are my code; agreement among the gates shares the translation. On the 107
  pairs Z3, the BDD and the memoised graph gate finished all, the plain refinement tree 93 and dense enumeration 52,
  under a 120 s CPU budget per gate. Budgets are CPU time because the host was shared and heavily loaded; wall times are
  recorded beside them. The tenant scaling benchmark uses a 30 s CPU budget, and there the graph gates finish nothing
  beyond 16 tenants; the likely cause, DNF growth, comes from a one-off profile, not the recorded run.
- I did not run a production policy analyser (for example an SMT-based cloud policy checker) because none that accepts
  this Rego subset is publicly runnable here; no comparison with one is claimed.
- History pairs are 29 commits from 10 bundles of one repository; the controlled edits are mine and labelled as such.
- Intervals are base-policy cluster bootstrap intervals (recall, false alerts, runtime medians, scaling slopes); they do not
  cover variation in the generator or operator set.
- Runtime comes from one machine and one Python process. The algorithm is exponential in the number of attributes
  in the worst case; only six attributes and policies up to about 400 rules were measured.
- Explanation hits are close to true by construction (culprits are rules new or removed in the graph), and a plain
  rule diff scores similarly. Reviewer comprehension was not tested.

Dear Editor,

I submit "Graph-Based Semantic Drift Detection for Tenant Isolation in Multi-Tenant Policy-as-Code" for consideration
as a regular paper.

Teams keep authorization rules for multi-tenant platforms in policy files and merge changes through code review, where
the artifact is a text diff. The paper asks which change gates tell a harmless rewrite from an edit that opens a
cross-tenant path. It defines dangerous drift against a declared tenant-isolation spec, gives an exact differencing
algorithm over a graph of rules for deny-overrides policies on finite attribute domains, and traces each dangerous cell to
the rule that grants it. It also separates a latent class, a new grant that only a deny rule still masks, which no
decision-based gate can flag.

The evidence is a benchmark of synthetic Rego-style policies with controlled edits, labelled by a separately implemented
dense reference, and eleven gates: text and AST diffs, a pattern lint, three samplers, the graph method, a BDD, a Z3
encoding and the reference. I state the limits in the paper and repeat them here:

- The graph method, the BDD and the Z3 encoding compute the same predicate as the reference. Their agreement checks four
  implementations of one definition. It is not independent recall, and the paper does not claim a speed or exactness
  advantage over SMT.
- All policies are synthetic. I report a replication on fresh seeds, a differential check against the Open Policy Agent
  evaluator on mutated policy pairs, and a front end over OPA's parse tree that supports 38 of 92 public Gatekeeper and
  OPA-Envoy files. On 19 authentic commit pairs and 48 labelled edits of those policies, Z3 and the BDD finish all 67
  pairs, the graph gate 53 and dense enumeration 21, and the gates agree on every pair that each of them finished.
  Separately, OPA matches the model on every request checked. Those policies are admission control, not tenant isolation, so the
  detection results still rest on synthetic policies.

Code, raw per-edit results, a reproduction script and the manuscript source are in the accompanying artifact under
Apache-2.0 (code) and CC BY 4.0 (data and text). Generative AI assistance is disclosed in the Acknowledgment.

This work is original, is not under review elsewhere and has not been published. I am the sole author, received no
funding and have no conflicts of interest to declare.

Sincerely,
Rahul Kurpad
Independent researcher
rahul.kurpad@gmail.com
ORCID 0009-0007-1478-9881

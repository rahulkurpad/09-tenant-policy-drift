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
- The detection benchmark is synthetic. I report a replication on fresh seeds, a differential check against the Open
  Policy Agent evaluator on mutated policy pairs, and a front end over OPA's parse tree that now models numeric
  comparisons, regular expressions and several-valued rules and supports 46 of 92 public Gatekeeper and OPA-Envoy files
  (38 before). On 29 authentic commit pairs and 78 labelled edits of those policies, Z3 and the BDD finish all 107
  pairs, the graph gate 107 after memoising repeated subproblems, and dense enumeration 52, and the gates agree on every
  pair that each of them finished. Separately, OPA matches the model on every request checked. Those policies are
  admission control, not tenant isolation.
- For the isolation classes on real Rego I wrote a corpus of 8 multi-tenant scenarios with isolation specifications and
  58 labelled edits. It is author-created and is not production evidence. On generated tenant policies the graph gate
  stops scaling beyond 16 tenants while the BDD does not; the paper reports this.

Code, raw per-edit results, a reproduction script and the manuscript source are in the accompanying artifact under
Apache-2.0 (code) and CC BY 4.0 (data and text). Generative AI assistance is disclosed in the Acknowledgment.

This work is original, is not under review elsewhere and has not been published. I am the sole author, received no
funding and have no conflicts of interest to declare.

Sincerely,
Rahul Kurpad
Independent researcher
rahul.kurpad@gmail.com
ORCID 0009-0007-1478-9881

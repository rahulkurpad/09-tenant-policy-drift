# Venue choice

## Recommendation

| Role | Venue | Why |
| --- | --- | --- |
| Primary | IEEE Access | Gold open-access IEEE journal that reviews for technical soundness and reproducibility, accepts applied and benchmark-style papers, and has no requirement for production data. Its site states fast peer review and article processing charges (https://ieeeaccess.ieee.org/, read 2026-12-24). |
| Fallback | IEEE Open Journal of the Computer Society, or an IEEE-sponsored workshop or conference track on cloud or security engineering | Lower bar on novelty, same artifact-friendly format. Choose after the primary decision. |
| Stretch, only with real data | IEEE Transactions on Network and Service Management | Policy-based and configuration management is in scope, but the paper needs a real policy history first. |
| Not recommended now | IEEE Transactions on Dependable and Secure Computing | Reviewers will expect evaluation on real policies or a new security result. The paper has synthetic policies only and an exact method that a BDD and an SMT encoding match. |

## Reasoning

- The contribution is a pruned, rule-traced exact diff, a latent class, and a measured gate comparison. Exactness itself
  is not new, and the paper says so. That fits a soundness-reviewed venue better than a novelty-reviewed one.
- The real-policy subsection covers public admission-control Rego (38 of 92 files, 67 OPA-checked version pairs), not
  tenant-isolation policies. A top-tier security journal would still treat the missing tenant corpus as the main gap.
- The paper has no hardware, human-subject or proprietary data, so no venue restriction applies.

## Not verified here

Check these on the venue's author pages before submitting. I could read only the IEEE Access landing page.

- Current article processing charge, waivers and any membership discount.
- Whether the initial submission may use the IEEEtran journal class as built here, or must use the venue template.
- Page and keyword limits, and the exact wording of the generative-AI disclosure rule.
- Fallback venue scope pages and current acceptance criteria.

## Before submitting

1. Run `sh reproduce.sh` once more from a clean checkout and compare `results/numbers.json`.
2. Confirm the AI-assistance paragraph in `ai_disclosure.md` is accurate for your use, and edit it if not.
3. Create the submission record with the files in `manuscript/` and the statements in this directory.

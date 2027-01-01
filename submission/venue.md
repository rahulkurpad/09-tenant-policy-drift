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
- The real-policy subsection covers public admission-control Rego (46 of 92 files, 107 OPA-checked version pairs), not
  tenant-isolation policies. The tenant corpus is author-created. A top-tier security journal would still treat the
  missing production tenant corpus as the main gap.
- The paper has no hardware, human-subject or proprietary data, so no venue restriction applies.

## IEEE Access rules checked on 2026-12-31

Read on 2026-12-31 from https://ieeeaccess.ieee.org/authors/submission-guidelines/ and
https://ieeeaccess.ieee.org/about/article-processing-charges/ (both HTTP 200). The LaTeX template linked from the
guidelines page is still
https://ieeeaccess.ieee.org/wp-content/uploads/2026/05/ACCESS_latex_template_20260513-1-1.zip (template of
2026-05-13), downloaded again with SHA-256 `60c7efc9db8ac9e8bdb31c550ad4e03cb6f258a878ececc0bc690b6203e45a67`, the
same file as on 2026-12-30.

| Rule | State of this manuscript |
| --- | --- |
| Double-column, single-spaced, using the required IEEE Access template; Word or LaTeX source plus PDF whose content matches exactly | Met. `paper/paper.tex` uses `ieeeaccess.cls` from the official template; `scripts/build_access.sh` builds it with pdfLaTeX and BibTeX (TeX Live 2025, Finch image `research-texlive:2026`), writes the LaTeX source to `manuscript/` and `source.zip`, and rebuilds the PDF from the zip to check it is byte-identical to `manuscript/paper.pdf` |
| Files under 40 MB | Met: `paper.pdf` 516,099 bytes, `source.zip` 613,980 bytes (checked by the build) |
| AI-generated text disclosed in the Acknowledgment, with a citation to the AI system in the sections that use it | Disclosure in the Acknowledgment cites Kiro (`kiro2026`) and names the sections drafted with assistance; no per-section citations (author decision, see `ai_disclosure.md`) |
| Submitting author has a public, populated ORCID | ORCID 0009-0007-1478-9881 is in the author block; the public record showed the name but no works on 2026-12-30. Populating it is the author's step |
| Short biographies for all authors below the references | Met (no photo), `IEEEbiographynophoto` from the template |
| Abstract 150 to 250 words, one paragraph, no references or displayed math | 243 words counted by the build on the source with the numeric macros expanded; one paragraph, no citations |
| 3 to 10 keywords, alphabetical in the template, selected in the portal | Seven keywords, now in alphabetical order as the template asks; portal selection is done at submission |
| Under 20 pages recommended; longer papers get an editorial length check | 14 pages in the IEEE Access format |
| APC USD 2,245 per article plus local taxes, no page limits (page read 2026-12-31; this file recorded USD 2,160 from the 2026-12-30 reading) | Not paid; fee, waiver or discount is the author's decision |
| IEEE Grammar Checker must be run in the IEEE Publishing Portal | Portal step, not done |
| Manuscript type selected at submission | Research Article |

Template use notes. The official template is not redistributed; `manuscript/BUILD.txt` names it with its URL and
SHA-256. IEEE assigns the DOI, dates, volume and year on acceptance, so the manuscript prints no `\history` line, an
empty `\doi` and no sample "VOLUME 11, 2023" footer (small macro patch in the preamble, as in study 07). The
`algorithm`, `algpseudocode` and `algorithmic` packages are not in this TeX Live, so Algorithm 1 is set with `float`
and `tabbing` with the same steps and wording, and the template sample is compiled without its unused
`\\usepackage{algorithmic}` line. The class itself reports overfull boxes on every page
(505 pt, from its header and footer construction) and one at the title block (9.3 pt); the template's own sample
`access.tex` produces the same ones, so the build check subtracts exactly those signatures, measured from the sample in
the same run, and fails on any other overfull box above 1 pt.

## Before submitting

1. Run `sh reproduce.sh` once more from a clean checkout and compare `results/numbers.json`.
2. Confirm the AI-assistance paragraph in `ai_disclosure.md` is accurate for your use, and edit it if not.
3. Make the ORCID record public and populated, decide on the APC, and run the IEEE Grammar Checker in the portal.
4. Create the submission record with `manuscript/paper.pdf`, `source.zip` and the statements in this directory.

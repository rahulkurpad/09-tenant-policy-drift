# Submission package for study 09

| File | Content |
| --- | --- |
| `venue.md` | Primary and fallback IEEE venues, the reasoning, and what to verify before submitting |
| `cover_letter.md` | Cover letter with the claims and limits stated plainly |
| `ai_disclosure.md` | Generative-AI disclosure text and scope notes |
| `data_availability.md` | Where each data and code item lives, with licenses |
| `checklist.md` | Pre-submission checklist |
| `manuscript/` | `paper.tex`, `references.bib`, generated tables and numbers, figures, `paper.pdf`, `SHA256SUMS` |

Rebuild the bundle after changing the paper: `sh scripts/build_paper.sh && sh scripts/build_submission.sh`.
`manuscript/` compiles on its own with `tectonic paper.tex` (or any LaTeX with IEEEtran, cite, algorithm, algpseudocode,
tikz and booktabs).

# Submission package for study 09

| File | Content |
| --- | --- |
| `venue.md` | Primary and fallback IEEE venues, the reasoning, and what to verify before submitting |
| `cover_letter.md` | Cover letter with the claims and limits stated plainly |
| `ai_disclosure.md` | Generative-AI disclosure text and scope notes |
| `data_availability.md` | Where each data and code item lives, with licenses |
| `checklist.md` | Final submission readiness checklist (20 rows, status and evidence per row) |
| `manuscript/` | IEEE Access LaTeX source: `paper.tex`, `paper.bbl`, `references.bib`, generated tables and numbers, figures, `BUILD.txt`, the matching `paper.pdf`, `SHA256SUMS` |
| `source.zip`, `source.zip.sha256` | `manuscript/` as one deterministic zip for the portal's source upload, and its checksum |

Rebuild after changing the paper: `sh scripts/build_access.sh` (then `sh scripts/build_submission.sh` to verify the
checksums). The official IEEE Access template is not redistributed; `manuscript/BUILD.txt` names it, its URL and its
SHA-256, and says how to compile the source with it (pdflatex and BibTeX).

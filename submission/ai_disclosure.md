# Generative AI disclosure

Text for the Acknowledgment section (already in `manuscript/paper.tex`):

> Rahul Kurpad is the sole author and is responsible for all content. Generative AI assistance, an AI coding
> assistant (Kiro [ref. kiro2026]), was used to write and revise parts of the source code, tests, analysis scripts, plotting scripts and
> manuscript text, including the related-work and results prose of this revision. The author specified the work,
> reviewed and edited the output, and checked the reported numbers against the generated files. The assistant is not an
> author.

Scope notes for the submission form:

- AI system: Kiro (AI coding assistant). The underlying model was chosen by the tool and is not fixed here.
- Used for: code, tests, scripts, figures' plotting code, and drafting or revising manuscript text.
- Not used for: authorship, any data. Every number in the paper is produced by the released code from the released raw
  outputs.
- The statement "checked the reported numbers against the generated files" describes how the generated tables work
  (`paper/generated/` is written by `scripts/make_report.py`). Remove it if you did not do that check yourself.
- Venue rules differ on whether AI use must be disclosed in the Acknowledgment, the cover letter or both. This file is
  written to be pasted into any of them.
- IEEE Access asks for a citation to the AI system in the sections that use AI-generated text. The manuscript cites the
  system once, in the Acknowledgment, which names the parts drafted with assistance; per-section citations were not
  added. Decide whether that satisfies the editor before submitting.

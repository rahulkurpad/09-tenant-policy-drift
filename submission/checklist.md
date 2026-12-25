# Pre-submission checklist

Status is as of the last run of `sh reproduce.sh`. Items marked "you" need the author.

| Item | Status |
| --- | --- |
| Tests pass (`pytest -q`) | run by `reproduce.sh` |
| Experiments rerun, tables and numbers regenerated from raw CSVs | run by `reproduce.sh` |
| Fresh-seed replication run and tabulated | `results/heldout/`, Table in the manuscript |
| OPA differential check on evaluation and fresh seeds, pinned binary | `results/opa_validation.json` |
| Citations checked against Crossref, OpenAlex or the cited page | `docs/citation_verification.json` |
| Restricted-term scan clean | `scripts/scan_terms.py` |
| PDF built (Tectonic) and checksum written | `paper/paper.pdf.sha256` (see note below) |
| Manuscript bundle with checksums | `manuscript/SHA256SUMS` |
| Cover letter | `cover_letter.md` |
| AI-use statement | `ai_disclosure.md` (you: confirm it matches your use) |
| Data and code availability | `data_availability.md` (you: add a persistent archive URL if the venue asks) |
| Venue, template and fee rules | `venue.md` (you: verify the items listed as not verified) |
| Author details, ORCID, funding, conflicts | in `paper.tex` and `cover_letter.md` (you: confirm) |
| Real-pair completion claims | gate agreement is stated only for pairs each gate finished (Z3 and BDD 67 of 67, graph 53, dense 21); `tests/test_docs.py::test_real_pair_agreement_is_scoped_to_completed_gates` fails on a broader claim |
| Real-policy evidence | public admission-control Rego only (`results/real_coverage.json`, `results/real_pairs.json`); no tenant-isolation corpus. The paper says so. |

PDF note: the PDF was built with Tectonic 0.17.0 and `SOURCE_DATE_EPOCH`. The earlier PDF used 0.15.0, so the bytes
differ from earlier commits. Rebuilding with the same Tectonic version gives the same bytes.

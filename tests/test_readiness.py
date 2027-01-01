"""The readiness checklist has the owner's 20 rows in order with valid statuses, and the two rows that need live
human or release evidence are not marked PASS without it."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ITEMS = [
    "The research contribution is clearly differentiated from existing publications.",
    "All scientific claims are supported by experimental evidence.",
    "All automated tests pass, or deliberate exclusions are justified.",
    "Required full experiments have completed.",
    "Regenerated results have been compared against manuscript claims.",
    "Numerical discrepancies have been investigated and documented.",
    "Baseline comparisons are representative and fair.",
    "Statistical methods are appropriate.",
    "Limitations and unsuccessful outcomes are transparently reported.",
    "Datasets and external dependencies have verified provenance.",
    "The reproduction procedure works in the documented environment.",
    "External and hardware-dependent experiments are appropriately qualified.",
    "All citations are accurate and verified.",
    "AI-use disclosures are accurate and policy-compliant.",
    "The paper has no unsupported affiliations or endorsements.",
    "The repository is complete and references the correct manuscript.",
    "The final GitHub release is versioned and identifiable.",
    "The PDF is free from formatting and compilation problems.",
    "The target publication's submission requirements are satisfied.",
    "The human author has reviewed and approved all research claims and can defend the methodology.",
]
STATUSES = {"PASS", "FAIL", "BLOCKED-HUMAN", "BLOCKED-EXTERNAL", "NOT-APPLICABLE"}


def rows():
    out = []
    for line in (ROOT / "submission" / "checklist.md").read_text().splitlines():
        m = re.match(r"\| (\d+) \| (.+?) \| ([A-Z-]+) \| (.+) \|$", line)
        if m:
            out.append((int(m.group(1)), m.group(2), m.group(3), m.group(4)))
    return out


def test_rows_match_the_owner_list():
    r = rows()
    assert [x[0] for x in r] == list(range(1, 21))
    assert [x[1] for x in r] == ITEMS
    assert all(x[2] in STATUSES and len(x[3]) > 40 for x in r)


def test_release_and_human_rows_need_live_evidence():
    r = {x[0]: x for x in rows()}
    assert r[17][2] != "PASS" or re.search(r"releases/tag/v\d", r[17][3])
    assert r[20][2] != "PASS" or "approved on" in r[20][3]


def test_verdict_matches_rows():
    text = (ROOT / "submission" / "checklist.md").read_text()
    blocking = [x for x in rows() if x[2] in ("FAIL", "BLOCKED-HUMAN", "BLOCKED-EXTERNAL")]
    assert ("not submission-ready" in text) == bool(blocking)

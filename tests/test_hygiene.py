import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import scan_terms  # noqa: E402


def test_no_restricted_terms_in_study_files():
    assert scan_terms.scan(ROOT) == []

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pytest  # noqa: E402

from tpdrift.ir import Share, Spec, parse  # noqa: E402

EX = ROOT / "data" / "examples"


def load_spec(path=EX / "spec.json") -> Spec:
    j = json.loads(Path(path).read_text())
    return Spec(tuple(Share(s["src"], s["dst"], tuple(s["actions"]), tuple(s["rtypes"])) for s in j["shares"]))


@pytest.fixture(scope="session")
def spec():
    return load_spec()


@pytest.fixture(scope="session")
def examples():
    return {k: parse((EX / f).read_text()) for k, f in
            (("v1", "delivery_v1.rego"), ("v2", "delivery_v2_refactor.rego"), ("v3", "delivery_v3_drift.rego"))}

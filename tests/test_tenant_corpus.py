"""The author-created tenant corpus: files match their manifest, every policy translates, and stored labels
reproduce. Translation needs an OPA binary (parser); those tests are skipped without one."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tpdrift.real import formula as FM  # noqa: E402
from tpdrift.real import gates as G  # noqa: E402
from tpdrift.real import opa as O  # noqa: E402

CORPUS = ROOT / "data" / "tenant_corpus"
OPA = O.find_opa()


def test_corpus_files_are_built_from_the_manifest():
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_tenant_corpus.py"), "--check"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_manifests_are_complete_and_labelled_as_author_created():
    idx = json.loads((CORPUS / "index.json").read_text())
    n = 0
    for sc in idx["scenarios"]:
        man = json.loads((CORPUS / sc["scenario"] / "manifest.json").read_text())
        assert "author-created" in man["provenance"] and man["isolation_spec"]
        assert len(man["variants"]) == sc["variants"]
        for v in man["variants"]:
            assert v["intended_label"] in idx["labels"] and v["change_kind"] in idx["change_kinds"]
            assert (CORPUS / sc["scenario"] / "variants" / f"{v['id']}.rego").is_file()
            n += 1
    res = json.loads((ROOT / "results" / "tenant_corpus.json").read_text())
    assert res["summary"]["variants"] == n and "not independent production evidence" in res["provenance"]


@pytest.mark.skipif(not OPA, reason="opa binary not found")
def test_stored_labels_reproduce():
    import tenant_corpus as TC
    res = json.loads((ROOT / "results" / "tenant_corpus.json").read_text())
    stored = {(r["scenario"], r["variant"]): r for r in res["variants"]}
    for sc in ("billing", "secrets"):
        d = CORPUS / sc
        man = json.loads((d / "manifest.json").read_text())
        spec = (d / "spec.rego").read_text()
        fb = TC.translate(OPA, [(d / "base.rego").read_text(), spec], man)
        for v in man["variants"]:
            fn = TC.translate(OPA, [(d / "variants" / f"{v['id']}.rego").read_text(), spec], man)
            pairs = TC.comparisons(fb, fn)
            dom = FM.Domain([f for ab in pairs.values() for f in ab])
            vec = []
            for k in ("decision", "danger", "latent"):
                a, b = (dom.simplify(x) for x in pairs[k])
                r = G.bdd_compare(dom, a, b)
                vec.append((r["permissive_volume"], r["restrictive_volume"]))
            label = TC.label_of((vec[0][0], vec[0][1], vec[1][0], vec[2][0]))
            assert label == stored[(sc, v["id"])]["label"], v["id"]

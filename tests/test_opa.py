import json
import os
import shutil
import subprocess

import numpy as np
import pytest

from tpdrift import oracle
from tpdrift.domain import ACTIONS, ENVS, ROLES, RTYPES, TENANTS, ZONES
from tpdrift.generate import SIZES, generate
from tpdrift.ir import render

OPA = os.environ.get("OPA") or shutil.which("opa")
pytestmark = pytest.mark.skipif(not OPA, reason="opa binary not found (set OPA=/path/to/opa)")


def test_rendered_policies_agree_with_opa(tmp_path):
    rng = np.random.default_rng(0)
    for seed in range(3):
        p, _, _ = generate(seed, SIZES["small"])
        f = tmp_path / f"p{seed}.rego"
        f.write_text(render(p))
        subprocess.run([OPA, "check", "--v1-compatible", str(f)], check=True, capture_output=True)
        dec = oracle.decisions(p)
        for _ in range(40):
            i = [int(rng.integers(n)) for n in (8, 8, 8, 6, 3, 5, 3)]
            req = {"principal": {"tenant": TENANTS[i[0]], "role": ROLES[i[3]]}, "resource": {"tenant": TENANTS[i[1]], "type": RTYPES[i[5]]},
                   "action": ACTIONS[i[2]], "env": ENVS[i[4]], "network": {"zone": ZONES[i[6]]}}
            out = subprocess.run([OPA, "eval", "--v1-compatible", "-d", str(f), "-I", "data.delivery.authz.allow", "--format", "json"],
                                 input=json.dumps(req), capture_output=True, text=True, check=True)
            got = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
            assert got == bool(dec[tuple(i)])

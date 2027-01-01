"""The gate runner: results come back, a CPU-time budget ends a run, errors are reported by name."""
import sys

import pytest

from tpdrift.real import measure as M

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")


def _spin():
    x = 0
    while True:
        x += 1


def _alloc(n):
    return len(bytearray(n))


def _fail():
    raise KeyError("k")


def test_result_time_and_memory():
    m = M.run(_alloc, (50 * 2 ** 20,), 30)
    assert m["status"] == "ok" and m["result"] == 50 * 2 ** 20
    assert m["seconds"] >= 0 and m["wall_seconds"] >= 0
    assert m["rss_growth_mb"] >= 40


def test_cpu_budget_ends_a_run():
    m = M.run(_spin, (), 1)
    assert m["status"] == "timeout" and m["seconds"] == 1 and m["result"] is None


def test_errors_are_named():
    m = M.run(_fail, (), 10)
    assert m["status"] == "error" and m["error"].startswith("KeyError")

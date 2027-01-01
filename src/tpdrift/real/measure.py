"""Run one gate in a forked child under a CPU-time budget and report its time and peak memory separately.

The budget is processor time, enforced by ``RLIMIT_CPU`` in the child (the kernel ends it with ``SIGXCPU``), so a
loaded or shared host slows a run down without turning it into a timeout; wall time is reported beside it. The child
sends its result back through a pipe. Memory is the child's peak resident set (``ru_maxrss`` from ``wait4``),
reported with the resident set the child started with, which it shares with the parent; ``rss_growth_mb`` is the
difference, the memory the gate itself added. POSIX only.
"""
from __future__ import annotations

import math
import os
import pickle
import resource
import signal
import sys
import time

_UNIT = 1 if sys.platform == "darwin" else 1024     # ru_maxrss is bytes on macOS, KiB on Linux


def _mb(x):
    return round(x * _UNIT / 2 ** 20, 2)


def _cpu():
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime


def run(fn, args=(), budget=120.0):
    """{'status': 'ok'|'timeout'|'error', 'result', 'error', 'seconds' (CPU), 'wall_seconds', 'peak_rss_mb',
    'start_rss_mb', 'rss_growth_mb'}. On a timeout ``seconds`` is the budget."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:                                   # child
        os.close(r)
        lim = math.ceil(budget + _cpu())
        resource.setrlimit(resource.RLIMIT_CPU, (lim, lim + 5))
        start = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        c0, t0 = _cpu(), time.perf_counter()
        try:
            out = ("ok", fn(*args), None)
        except BaseException as ex:               # noqa: BLE001 - reported to the parent by name
            out = ("error", None, f"{type(ex).__name__}: {str(ex)[:200]}")
        cpu, wall = _cpu() - c0, time.perf_counter() - t0
        if cpu > budget:
            out = ("timeout", None, None)
        payload = pickle.dumps((out, cpu, wall, start))
        with os.fdopen(w, "wb") as f:
            f.write(payload)
        os._exit(0)
    os.close(w)
    chunks = []
    with os.fdopen(r, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            chunks.append(b)
    _, status, ru = os.wait4(pid, 0)
    peak = _mb(ru.ru_maxrss)
    killed = os.WIFSIGNALED(status) and os.WTERMSIG(status) in (signal.SIGXCPU, signal.SIGKILL)
    if killed or not chunks:
        return {"status": "timeout" if killed else "error", "result": None,
                "error": None if killed else f"child ended without a result (status {status})",
                "seconds": budget if killed else None, "wall_seconds": None, "peak_rss_mb": peak,
                "start_rss_mb": None, "rss_growth_mb": None}
    (status_, result, err), cpu, wall, start = pickle.loads(b"".join(chunks))
    if status_ == "timeout":
        cpu = budget
    return {"status": status_, "result": result, "error": err, "seconds": round(cpu, 4), "wall_seconds": round(wall, 4),
            "peak_rss_mb": peak, "start_rss_mb": _mb(start), "rss_growth_mb": round(peak - _mb(start), 2)}

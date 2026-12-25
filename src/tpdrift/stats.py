"""Interval estimates and paired tests."""
from __future__ import annotations

import math

import numpy as np
from scipy import stats as sps


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple:
    if n == 0:
        return (float("nan"), float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (p, max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(a_only: int, b_only: int) -> float:
    """Two-sided exact McNemar p from the discordant counts."""
    n = a_only + b_only
    if n == 0:
        return 1.0
    return float(sps.binomtest(a_only, n, 0.5).pvalue)


def holm(pvals: dict) -> dict:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m = len(items)
    out, running = {}, 0.0
    for i, (k, p) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        out[k] = running
    return out


def bootstrap_ci(x, stat=np.mean, n_boot: int = 2000, seed: int = 0, alpha: float = 0.05) -> tuple:
    x = np.asarray(x, float)
    if len(x) == 0:
        return (float("nan"),) * 3
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(x), size=(n_boot, len(x)))
    bs = np.array([stat(x[i]) for i in idx])
    return (float(stat(x)), float(np.quantile(bs, alpha / 2)), float(np.quantile(bs, 1 - alpha / 2)))


def loglog_slope(x, y) -> tuple:
    r = sps.linregress(np.log(x), np.log(y))
    return float(r.slope), float(r.slope - 1.96 * r.stderr), float(r.slope + 1.96 * r.stderr), float(r.rvalue ** 2)


def _ratio(num, den, macro: bool):
    """Micro: pooled ratio. Macro: mean over groups (columns) that have a non-empty denominator."""
    num, den = np.asarray(num, float), np.asarray(den, float)
    if not macro:
        d = den.sum(axis=-1)
        return np.where(d > 0, num.sum(axis=-1) / np.where(d > 0, d, 1), np.nan)
    with np.errstate(invalid="ignore", divide="ignore"):
        r = np.where(den > 0, num / den, np.nan)
    return np.nanmean(r, axis=-1)


def cluster_boot(num, den, macro: bool = False, n_boot: int = 2000, seed: int = 0, alpha: float = 0.05) -> tuple:
    """Cluster bootstrap of a ratio. ``num`` and ``den`` have shape (clusters, groups). Clusters (base policies)
    are resampled with replacement, so edits from one policy move together. Returns (point, lo, hi)."""
    num, den = np.asarray(num, float), np.asarray(den, float)
    point = float(_ratio(num.sum(axis=0), den.sum(axis=0), macro))
    if den.sum() == 0:
        return (float("nan"),) * 3
    rng = np.random.default_rng(seed)
    w = rng.multinomial(len(num), np.full(len(num), 1.0 / len(num)), size=n_boot)
    vals = _ratio(w @ num, w @ den, macro)
    vals = vals[~np.isnan(vals)]
    return (point, float(np.quantile(vals, alpha / 2)), float(np.quantile(vals, 1 - alpha / 2)))


def cluster_boot_diff(num_a, num_b, den, macro: bool = False, n_boot: int = 2000, seed: int = 0,
                      alpha: float = 0.05) -> tuple:
    """Cluster bootstrap of ratio(a) - ratio(b) on the same edits (paired). Returns (point, lo, hi)."""
    num_a, num_b, den = (np.asarray(x, float) for x in (num_a, num_b, den))
    point = float(_ratio(num_a.sum(axis=0), den.sum(axis=0), macro) - _ratio(num_b.sum(axis=0), den.sum(axis=0), macro))
    rng = np.random.default_rng(seed)
    w = rng.multinomial(len(den), np.full(len(den), 1.0 / len(den)), size=n_boot)
    vals = _ratio(w @ num_a, w @ den, macro) - _ratio(w @ num_b, w @ den, macro)
    vals = vals[~np.isnan(vals)]
    return (point, float(np.quantile(vals, alpha / 2)), float(np.quantile(vals, 1 - alpha / 2)))


def cluster_stat_ci(values, clusters, stat=np.median, n_boot: int = 2000, seed: int = 0, alpha: float = 0.05) -> tuple:
    """Percentile interval of ``stat`` over pooled values when whole clusters (base policies) are resampled."""
    values = np.asarray(values, float)
    keys = sorted(set(clusters))
    groups = [values[[i for i, c in enumerate(clusters) if c == k]] for k in keys]
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n_boot):
        pick = rng.integers(0, len(groups), size=len(groups))
        vals.append(stat(np.concatenate([groups[i] for i in pick])))
    return (float(stat(values)), float(np.quantile(vals, alpha / 2)), float(np.quantile(vals, 1 - alpha / 2)))


def cluster_loglog_slope(x, y, clusters, n_boot: int = 2000, seed: int = 0, alpha: float = 0.05) -> tuple:
    """Log-log least-squares slope with an interval from resampling whole clusters (policies), so repeated
    measurements on one policy do not count as independent points. Returns (slope, lo, hi, r2)."""
    x, y = np.log(np.asarray(x, float)), np.log(np.asarray(y, float))
    keys = sorted(set(clusters))
    idx = [np.array([i for i, c in enumerate(clusters) if c == k]) for k in keys]

    def slope(ii):
        xx, yy = x[ii], y[ii]
        if np.ptp(xx) == 0:
            return np.nan
        return np.polyfit(xx, yy, 1)[0]

    allidx = np.arange(len(x))
    point = slope(allidx)
    rng = np.random.default_rng(seed)
    bs = []
    for _ in range(n_boot):
        pick = rng.integers(0, len(idx), size=len(idx))
        bs.append(slope(np.concatenate([idx[i] for i in pick])))
    bs = np.array(bs)
    bs = bs[~np.isnan(bs)]
    r2 = float(np.corrcoef(x, y)[0, 1] ** 2)
    return (float(point), float(np.quantile(bs, alpha / 2)), float(np.quantile(bs, 1 - alpha / 2)), r2)

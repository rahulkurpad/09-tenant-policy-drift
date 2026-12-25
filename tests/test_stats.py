import math

import numpy as np

from tpdrift import stats


def test_wilson_known_value():
    p, lo, hi = stats.wilson(8, 10)
    assert p == 0.8 and math.isclose(lo, 0.4902, abs_tol=1e-3) and math.isclose(hi, 0.9433, abs_tol=1e-3)
    assert stats.wilson(0, 10)[1] == 0.0 and math.isclose(stats.wilson(10, 10)[2], 1.0)


def test_mcnemar_exact():
    assert stats.mcnemar_exact(0, 0) == 1.0
    assert math.isclose(stats.mcnemar_exact(10, 0), 2 * 0.5 ** 10)
    assert math.isclose(stats.mcnemar_exact(3, 3), 1.0)


def test_holm_monotone_and_bounded():
    adj = stats.holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert math.isclose(adj["a"], 0.03) and math.isclose(adj["c"], 0.06) and math.isclose(adj["b"], 0.06)
    assert all(0 <= v <= 1 for v in adj.values())


def test_bootstrap_ci_contains_mean_and_is_seeded():
    x = np.arange(100.0)
    m, lo, hi = stats.bootstrap_ci(x)
    assert lo < m < hi and stats.bootstrap_ci(x) == (m, lo, hi)


def test_loglog_slope_recovers_power_law():
    x = np.array([10, 20, 40, 80, 160.0])
    s, lo, hi, r2 = stats.loglog_slope(x, 3 * x ** 1.5)
    assert math.isclose(s, 1.5, abs_tol=1e-9) and r2 > 0.999999


def test_cluster_bootstrap_point_macro_and_micro():
    num = np.array([[1, 0], [1, 1], [0, 1], [1, 0]], float)
    den = np.array([[1, 1], [1, 1], [1, 1], [1, 1]], float)
    p, lo, hi = stats.cluster_boot(num, den, macro=False, n_boot=500)
    assert p == 5 / 8 and lo <= p <= hi
    assert stats.cluster_boot(num, den, macro=True, n_boot=500) == stats.cluster_boot(num, den, macro=True, n_boot=500)
    den2 = np.array([[3, 1], [3, 1], [3, 1], [3, 1]], float)
    num2 = np.array([[3, 0], [3, 0], [3, 0], [3, 0]], float)
    assert stats.cluster_boot(num2, den2, macro=False, n_boot=200)[0] == 12 / 16
    assert stats.cluster_boot(num2, den2, macro=True, n_boot=200)[0] == 0.5


def test_cluster_interval_is_wider_when_clusters_are_correlated():
    rng = np.random.default_rng(0)
    c = rng.integers(0, 2, size=40).astype(float)
    num = np.stack([c * 5, ], axis=1)
    den = np.full_like(num, 5.0)
    _, lo, hi = stats.cluster_boot(num, den, n_boot=1000)
    _, wlo, whi = stats.wilson(int(num.sum()), int(den.sum()))
    assert hi - lo > whi - wlo


def test_cluster_boot_diff_zero_for_identical_gates():
    num = np.array([[1, 0], [1, 1], [0, 1]], float)
    den = np.ones_like(num)
    assert stats.cluster_boot_diff(num, num, den, macro=True, n_boot=200) == (0.0, 0.0, 0.0)


def test_cluster_median_interval_widens_with_policy_level_variation():
    rng = np.random.default_rng(1)
    cl = np.repeat(np.arange(10), 20)
    vals = np.repeat(rng.normal(0, 1, 10), 20) + rng.normal(0, 0.01, 200)
    p, lo, hi = stats.cluster_stat_ci(vals, list(cl), n_boot=500)
    p2, lo2, hi2 = stats.bootstrap_ci(vals, np.median, n_boot=500)
    assert hi - lo > hi2 - lo2


def test_cluster_slope_recovers_exponent_and_flags_pseudoreplication():
    rng = np.random.default_rng(2)
    xs, ys, cl = [], [], []
    for c in range(12):
        off = rng.normal(0, 0.3)
        for n in (10, 20, 40, 80):
            xs.append(n); ys.append(np.exp(off) * n ** 1.5); cl.append(c)
    s, lo, hi, r2 = stats.cluster_loglog_slope(xs, ys, cl, n_boot=300)
    assert abs(s - 1.5) < 1e-6 and lo <= s <= hi and r2 > 0.5

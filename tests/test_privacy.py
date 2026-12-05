import math

import numpy as np
import pytest

from lunashard import dp
from lunashard.compression import ErrorFeedback, shared_rand_k


def test_clip():
    x = np.array([3.0, 4.0])
    y, f = dp.clip_l2(x, 1.0)
    assert math.isclose(np.linalg.norm(y), 1.0) and math.isclose(f, 0.2)
    z, f = dp.clip_l2(x, 10.0)
    assert np.array_equal(z, x) and f == 1.0


def test_skellam_variance_and_closure():
    rng = np.random.default_rng(0)
    s = dp.skellam_noise(400_000, 50.0, rng)
    assert abs(s.var() / 50.0 - 1) < 0.02 and abs(s.mean()) < 0.1
    # sum of 10 devices' Sk(mu/10) has variance mu
    tot = sum(dp.skellam_noise(200_000, 5.0, rng) for _ in range(10))
    assert abs(tot.var() / 50.0 - 1) < 0.03


def test_skellam_rdp_approaches_gaussian():
    for a in (2, 8, 32):
        z = 1.3
        d2 = 1000.0
        mu = (z * d2) ** 2
        g = dp.gaussian_rdp(a, z)
        s = dp.skellam_rdp(a, d2, min(d2 * d2, math.sqrt(1024) * d2), mu)
        assert g <= s <= g * 1.01


def test_subsampled_gaussian_limits():
    assert dp.subsampled_gaussian_rdp(4, 0.0, 1.0) == 0.0
    assert math.isclose(dp.subsampled_gaussian_rdp(4, 1.0, 1.0), dp.gaussian_rdp(4, 1.0))
    # amplification: small q costs much less than q = 1
    assert dp.subsampled_gaussian_rdp(8, 0.01, 1.0) < 0.01 * dp.gaussian_rdp(8, 1.0)


def test_conversion_matches_known_value():
    # Gaussian z=1, one release, delta=1e-5: eps should be ~4.4-4.6 (optimal alpha around 5-6)
    eps, a = dp.rdp_to_dp([dp.gaussian_rdp(x, 1.0) for x in dp.ORDERS], 1e-5)
    assert 4.0 < eps < 5.0


def test_filter_budget_inverse():
    for a in (3, 8, 32):
        B = dp.filter_budget_for(8.0, 1e-6, a)
        assert math.isclose(dp.eps_from_rdp(B, a, 1e-6), 8.0)


def test_renyi_filter_stops():
    f = dp.RenyiFilter(order_index=2, budget=1.0)
    cost = [0.3] * len(dp.ORDERS)
    assert f.charge(cost) and f.charge(cost) and f.charge(cost)
    assert not f.charge(cost)
    assert math.isclose(f.spent[2], 0.9)


def test_error_feedback_conserves_mass():
    rng = np.random.default_rng(1)
    ef = ErrorFeedback(100)
    sent_total = np.zeros(100)
    delta_total = np.zeros(100)
    for r in range(20):
        d = rng.normal(size=100) * 0.1
        idx = shared_rand_k(100, 25, bytes([r]) * 32)
        s = ef.compress(d, idx, clip=10.0)
        sent_total[idx] += s
        delta_total += d
    assert np.allclose(sent_total + ef.e, delta_total)


def test_error_feedback_clip_goes_to_residual():
    ef = ErrorFeedback(4)
    idx = np.arange(4)
    s = ef.compress(np.array([3.0, 4.0, 0, 0]), idx, clip=1.0)
    assert math.isclose(np.linalg.norm(s), 1.0)
    assert np.allclose(s + ef.e, [3.0, 4.0, 0, 0])


def test_shared_randk_is_public_and_shared():
    a = shared_rand_k(1000, 100, b"r" * 32, 3)
    b = shared_rand_k(1000, 100, b"r" * 32, 3)
    c = shared_rand_k(1000, 100, b"r" * 32, 4)
    assert np.array_equal(a, b) and not np.array_equal(a, c) and len(np.unique(a)) == 100


def test_best_filter_order():
    cost = [dp.gaussian_rdp(a, 2.0) for a in dp.ORDERS]
    idx, k = dp.best_filter_order(8.0, 1e-6, cost)
    assert k >= 8
    B = dp.filter_budget_for(8.0, 1e-6, dp.ORDERS[idx])
    assert k * cost[idx] <= B < (k + 1) * cost[idx]

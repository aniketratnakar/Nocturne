import math

import numpy as np
import pytest

from lunashard import partition as pt
from lunashard import robust, scheduler as sch
from lunashard.simulate import ServerConfig, SimConfig, run


# ---------------------------------------------------------------- partition
def test_param_counts_are_plausible():
    assert 1.1e9 < pt.DECODER_1B.base_params() < 1.4e9
    assert 3.0e9 < pt.DECODER_3B.base_params() < 3.4e9


def test_shards_cover_layers_and_bottom_is_expensive():
    shards = pt.make_shards(pt.DECODER_1B, rank=16, n_shards=4)
    assert shards[0].first_layer == 0 and shards[-1].last_layer == pt.DECODER_1B.layers
    cfg = pt.TrainSetup()
    mem = [pt.shard_memory(pt.DECODER_1B, s, cfg)["total"] for s in shards]
    fl = [pt.shard_flops_per_step(pt.DECODER_1B, s, cfg) for s in shards]
    assert mem == sorted(mem, reverse=True) and fl == sorted(fl, reverse=True)


def test_assignment_balances_coverage():
    shards = pt.make_shards(pt.DECODER_1B, 16, 4)
    rng = np.random.default_rng(0)
    devs = [pt.DeviceProfile(i, int(rng.choice([3, 4, 6, 8]) * pt.GiB), float(rng.uniform(0.3e12, 2e12)), 3600.0)
            for i in range(400)]
    a = pt.assign(devs, shards, pt.DECODER_1B, pt.TrainSetup())
    cov = a.coverage(4)
    assert min(cov) > 0 and max(cov) - min(cov) <= 0.35 * max(cov)


# ---------------------------------------------------------------- scheduler
def test_eligibility():
    ok = sch.DeviceState(True, 90, 30, True, 30, True, 4 * 1024**3)
    assert sch.eligible(ok)[0]
    bad = sch.DeviceState(False, 50, 40, False, 1, False, 1)
    assert len(sch.eligible(bad)[1]) == 7


def test_thermal_cap_and_duty():
    P = sch.thermal_power_cap(T0=30, T_amb=25, T_max=40, R_th=5.0, C_th=60.0, t=3600)
    assert math.isclose(P, 3.0, rel_tol=1e-3)  # steady state (T_max - T_amb)/R
    assert sch.thermal_power_cap(30, 25, 40, 5.0, 60.0, 60) > P  # short bursts may run hotter
    assert sch.duty_cycle(3.0, 1.0, 5.0) == 0.5


def test_cohort_size():
    n = sch.cohort_size(100, p_drop=0.2, fail_prob=1e-6)
    assert sch.binom_sf(100, n, 0.8) >= 1 - 1e-6 > sch.binom_sf(100, n - 1, 0.8)


def test_choose_degree_logarithmic():
    k1, t1 = sch.choose_degree(1000, 0.05, 0.1, 1e-6, 1e-6)
    k2, t2 = sch.choose_degree(100_000, 0.05, 0.1, 1e-6, 1e-6)
    assert k1 < 1000 // 4 and k2 < 2 * k1 + 40
    assert 1000 * sch.binom_sf(t1, k1, 0.05) <= 1e-6


# ---------------------------------------------------------------- robust
def test_geometric_median_resists_outliers():
    rng = np.random.default_rng(0)
    pts = rng.normal(0, 0.1, (9, 20))
    pts[0] = 1e6
    pts[1] = -1e6
    gm = robust.geometric_median(pts)
    assert np.linalg.norm(gm) < 0.3
    assert robust.minsker_constant(0.25) == pytest.approx(0.75 / math.sqrt(0.5))


def test_norm_ceiling_rejects_bad_bucket():
    good = [np.ones(16) * 0.1 for _ in range(4)]
    bad = np.ones(16) * 1000
    mean, rej = robust.robust_mean(good + [bad], [10] * 5, [robust.norm_ceiling(10, 1.0, 0.1, 16)] * 5)
    assert rej == [4] and np.allclose(mean, 0.01)


# ---------------------------------------------------------------- end to end
def test_small_simulation_learns_and_rejects_attacks():
    sim = SimConfig(devices=160, rounds=6, p_avail=0.5, byzantine=1, tampered=1, eps_target=30.0, seed=3)
    scfg = ServerConfig(bucket_size=20, min_bucket=8, noise_multiplier=0.8, degree=None)
    out = run(sim, scfg, verbose=False)
    assert out["history"][-1]["acc"] > out["history"][0]["acc"] + 0.05
    assert out["attest_fail_total"] >= 1
    assert out["max_spent_frac"] <= 1.0

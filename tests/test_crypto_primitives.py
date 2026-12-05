import math

import numpy as np
import pytest

from lunashard import shamir
from lunashard.fixedpoint import RingCodec, choose_scale, conditional_round, rounding_l2_bound, stochastic_round
from lunashard.prg import prg_ring, prg_signs
from lunashard.rotation import RandomizedHadamard, fwht, linf_bound_after_rotation


def test_shamir_roundtrip_and_threshold():
    s = shamir.bytes_to_int(bytes(range(32)))
    sh = shamir.split(s, range(1, 11), 4)
    assert shamir.reconstruct({x: sh[x] for x in (2, 5, 7, 9)}) == s
    assert shamir.reconstruct({x: sh[x] for x in (1, 3, 4, 6, 8, 10)}) == s
    # t-1 shares interpolate to an unrelated value
    assert shamir.reconstruct({x: sh[x] for x in (1, 2, 3)}) != s


def test_shamir_rejects_bad_points():
    with pytest.raises(ValueError):
        shamir.split(1, [1, 1, 2], 2)
    with pytest.raises(ValueError):
        shamir.split(1, [0, 1, 2], 2)


def test_prg_deterministic_and_domain_separated():
    a = prg_ring(b"k" * 32, 1000, 32)
    assert np.array_equal(a, prg_ring(b"k" * 32, 1000, 32))
    assert not np.array_equal(a, prg_ring(b"k" * 32, 1000, 32, domain=b"other"))
    assert a.max() < 2**32
    # uniformity sanity: mean of U[0, 2^32) is 2^31
    assert abs(a.astype(float).mean() / 2**31 - 1) < 0.05
    s = prg_signs(b"x" * 32, 4096)
    assert set(np.unique(s)) == {-1.0, 1.0} and abs(s.mean()) < 0.1


def test_ring_codec_wraps_and_lifts():
    c = RingCodec(16)
    v = np.array([-5, 0, 7, 32767, -32768])
    e = c.embed(v)
    assert np.array_equal(c.lift_signed(e), v)
    assert np.array_equal(c.lift_signed(c.add(e, c.neg(e))), np.zeros(5))
    with pytest.raises(ValueError):
        RingCodec(63)


def test_fwht_is_orthogonal():
    x = np.random.default_rng(0).normal(size=64)
    assert np.allclose(fwht(fwht(x)), 64 * x)


def test_rotation_preserves_norm_and_inverts():
    rng = np.random.default_rng(1)
    x = rng.normal(size=1000)
    r = RandomizedHadamard(1000, b"s" * 32)
    y = r.forward(x)
    assert y.shape == (1024,)
    assert math.isclose(np.linalg.norm(y), np.linalg.norm(x), rel_tol=1e-9)
    assert np.allclose(r.inverse(y), x)


def test_rotation_flattens_spikes():
    x = np.zeros(4096)
    x[17] = 1.0  # worst case for fixed point: all mass in one coordinate
    y = RandomizedHadamard(4096, b"t" * 32).forward(x)
    assert np.abs(y).max() <= linf_bound_after_rotation(1.0, 4096, 1e-6)
    assert np.abs(y).max() < 0.05


def test_stochastic_rounding_unbiased():
    rng = np.random.default_rng(2)
    x = np.full(200_000, 0.3)
    assert abs(stochastic_round(x, rng).mean() - 0.3) < 0.01


def test_conditional_rounding_respects_bound():
    rng = np.random.default_rng(3)
    for _ in range(50):
        x = rng.normal(size=256)
        x *= 100.0 / np.linalg.norm(x)
        b = rounding_l2_bound(100.0, 256, math.exp(-0.5))
        r = conditional_round(x, b, rng)
        assert np.linalg.norm(r) <= b + 1e-9


def test_choose_scale_never_overflows():
    rng = np.random.default_rng(4)
    n, t, C, D, z, bits = 50, 30, 1.0, 1024, 1.0, 32
    plan = choose_scale(bits, n, t, C, D, z)
    assert plan.headroom_bits > 0
    codec = RingCodec(bits)
    total = np.zeros(D, dtype=np.uint64)
    true = np.zeros(D)
    for _ in range(n):
        x = np.zeros(D)
        x[0] = C  # adversarially spiky before rotation
        y = RandomizedHadamard(D, b"r" * 32).forward(x) * plan.scale
        yi = conditional_round(y, plan.delta2, rng)
        noise = rng.normal(0, math.sqrt((z * plan.delta2) ** 2 / t), D).round().astype(np.int64)
        total = codec.add(total, codec.embed(yi + noise))
        true += yi + noise
    assert np.array_equal(codec.lift_signed(total), true.astype(np.int64))

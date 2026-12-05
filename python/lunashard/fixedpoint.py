"""Fixed-point encoding of real vectors into the ring Z_{2^b}  (whitepaper §6.2).

Pipeline on the device (inside the guest VM)::

    x (float, ||x||_2 <= C)
      -> rotate      y = U x                    (rotation.py)
      -> scale       s * y
      -> round       conditional stochastic rounding to Z^D, ||.||_2 <= Delta_2
      -> noise       + Skellam(mu / t) per coordinate      (dp.py)
      -> embed       mod 2^b                    (this module)
      -> mask        + PRG masks                (secagg.py)

The server recovers sum_u (s * U x_u + noise_u) mod 2^b. Decoding is exact iff
the true integer sum lies in [-2^{b-1}, 2^{b-1}); :func:`choose_scale` picks the
largest scale s for which this holds with overwhelming probability.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from .rotation import linf_bound_after_rotation


@dataclass(frozen=True)
class RingCodec:
    """Arithmetic in Z_{2^b}, 2 <= b <= 62, with elements stored as uint64."""

    ring_bits: int

    def __post_init__(self):
        if not 2 <= self.ring_bits <= 62:
            raise ValueError("ring_bits must be in [2, 62]")

    @property
    def modulus(self) -> int:
        return 1 << self.ring_bits

    def embed(self, v: np.ndarray) -> np.ndarray:
        """int64 vector -> Z_{2^b} as uint64."""
        v = np.asarray(v, dtype=np.int64)
        return np.mod(v, np.int64(self.modulus)).astype(np.uint64)

    def add(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        out = a + b  # uint64 wraps mod 2^64, and 2^b | 2^64
        return self._reduce(out)

    def sub(self, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        return self._reduce(a - b)

    def neg(self, a: np.ndarray) -> np.ndarray:
        return self._reduce(np.uint64(0) - a)

    def _reduce(self, a: np.ndarray) -> np.ndarray:
        return a & np.uint64(self.modulus - 1)

    def lift_signed(self, a: np.ndarray) -> np.ndarray:
        """Z_{2^b} -> representative in [-2^{b-1}, 2^{b-1}) as int64."""
        a = self._reduce(np.asarray(a, dtype=np.uint64)).astype(np.int64)
        half = 1 << (self.ring_bits - 1)
        return np.where(a >= half, a - self.modulus, a)


def stochastic_round(x: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Unbiased randomized rounding: E[round(x)] = x, |round(x) - x| < 1."""
    fl = np.floor(x)
    return (fl + (rng.random(x.shape) < (x - fl))).astype(np.int64)


def rounding_l2_bound(c_int: float, dim: int, beta: float) -> float:
    """Norm bound for a stochastically rounded vector  (whitepaper eq. 6.4).

    For ||x||_2 <= c, with probability >= 1 - beta the rounded vector satisfies

        ||x~||^2 <= c^2 + d/4 + sqrt(2 ln(1/beta)) * (c + sqrt(d)/2)

    (Hoeffding on <x, x~ - x> and on ||x~ - x||^2; matches Kairouz et al. 2021,
    Agarwal et al. 2021 Prop. 4.2). The deterministic bound c + sqrt(d) always
    holds, so we take the minimum.
    """
    prob = math.sqrt(c_int**2 + dim / 4.0 + math.sqrt(2.0 * math.log(1.0 / beta)) * (c_int + math.sqrt(dim) / 2.0))
    return min(c_int + math.sqrt(dim), prob)


def conditional_round(
    x: np.ndarray, bound: float, rng: np.random.Generator, max_tries: int = 1000
) -> np.ndarray:
    """Stochastically round until ||x~||_2 <= bound (keeps the DP sensitivity exact)."""
    for _ in range(max_tries):
        r = stochastic_round(x, rng)
        if float(np.dot(r.astype(np.float64), r.astype(np.float64))) <= bound * bound:
            return r
    raise RuntimeError("conditional rounding failed; bound too tight")


@dataclass(frozen=True)
class ScalePlan:
    scale: float          # s: real -> integer scale
    delta2: float         # integer-domain L2 sensitivity (after rounding)
    delta1: float         # integer-domain L1 sensitivity
    linf_real: float      # per-coordinate bound of a rotated clipped update
    headroom_bits: float  # log2(2^{b-1} / worst-case |sum|)


def choose_scale(
    ring_bits: int,
    n_max: int,
    t_min: int,
    clip: float,
    dim_padded: int,
    noise_multiplier: float,
    beta: float = 1e-9,
    tail_sigmas: float = 12.0,
    beta_round: float = math.exp(-0.5),
) -> ScalePlan:
    """Largest scale s so that the aggregate never wraps around the ring.

    Worst case over a cohort of at most ``n_max`` contributors, each adding
    noise of variance mu / t_min, where ``t_min`` is the number of contributors
    the noise is calibrated for (in Lunashard: minimum survivors minus the
    colluders that might add none). More contributors only add noise:

        n s B_inf + n + k * z * (s C + sqrt(D)) * sqrt(n / t)  <  2^{b-1}

    where B_inf is the rotated per-coordinate bound and k = ``tail_sigmas``
    (sub-Gaussian tail; 12 sigma -> per-coordinate overflow prob < 1e-31).
    """
    b_inf = linf_bound_after_rotation(clip, dim_padded, beta)
    half = float(1 << (ring_bits - 1))
    ratio = math.sqrt(n_max / t_min)
    num = half - n_max - tail_sigmas * noise_multiplier * math.sqrt(dim_padded) * ratio
    den = n_max * b_inf + tail_sigmas * noise_multiplier * clip * ratio
    if num <= 0:
        raise ValueError("ring too small for this cohort/noise; increase ring_bits")
    s = num / den
    d2 = rounding_l2_bound(s * clip, dim_padded, beta_round)
    d1 = min(d2 * d2, math.sqrt(dim_padded) * d2)
    worst = n_max * (s * b_inf + 1) + tail_sigmas * noise_multiplier * d2 * ratio
    return ScalePlan(scale=s, delta2=d2, delta1=d1, linf_real=b_inf, headroom_bits=math.log2(half / worst))

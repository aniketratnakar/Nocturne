"""Differential privacy: clipping, distributed Skellam noise, RDP accounting  (§7).

Neighbouring relation: *user-level, add/remove one device* (a device's whole
contribution to a round is one bounded vector). All guarantees are stated for
the release the server actually sees: one secure-aggregated *bucket sum* per
round (see robust.py for why buckets exist).

Orders: we use the integer grid ORDERS because the Skellam RDP bound
(Agarwal-Kairouz-Liu, NeurIPS 2021, Thm 3.5 / Cor 3.6) and the exact
subsampled-Gaussian bound (Mironov-Talwar-Zhang 2019) are stated for integer
alpha.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Sequence

import numpy as np

ORDERS: tuple[int, ...] = (2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 48, 64)


# --------------------------------------------------------------------- clipping
def clip_l2(x: np.ndarray, clip: float) -> tuple[np.ndarray, float]:
    """Project onto the L2 ball of radius ``clip``; return (vector, factor)."""
    n = float(np.linalg.norm(x))
    if n <= clip or n == 0.0:
        return x.copy(), 1.0
    f = clip / n
    return x * f, f


# ------------------------------------------------------------------------ noise
def skellam_noise(shape, variance: float, rng: np.random.Generator) -> np.ndarray:
    """Symmetric Skellam Sk(0, mu) with variance mu: Poisson(mu/2) - Poisson(mu/2).

    Closed under summation: if each of t devices adds Sk(mu/t), the secure sum
    carries exactly Sk(mu) -- the distributed-DP property we need, without any
    trusted party ever seeing the noise-free sum.
    """
    lam = variance / 2.0
    return rng.poisson(lam, shape).astype(np.int64) - rng.poisson(lam, shape).astype(np.int64)


# ------------------------------------------------------------------ RDP curves
def skellam_rdp(alpha: int, delta2: float, delta1: float, mu: float) -> float:
    """Multi-dimensional Skellam mechanism, variance mu per coordinate.

    eps(alpha) <= alpha D2^2/(2 mu) + min( ((2 alpha - 1) D2^2 + 6 D1)/(4 mu^2), 3 D1/(2 mu) )

    The first term is exactly the Gaussian RDP; the correction is O(1/mu).
    """
    a = float(alpha)
    lead = a * delta2**2 / (2.0 * mu)
    corr = min(((2 * a - 1) * delta2**2 + 6 * delta1) / (4.0 * mu**2), 3.0 * delta1 / (2.0 * mu))
    return lead + corr


def gaussian_rdp(alpha: float, z: float) -> float:
    """Gaussian mechanism with noise multiplier z = sigma / Delta_2."""
    return alpha / (2.0 * z * z)


def subsampled_gaussian_rdp(alpha: int, q: float, z: float) -> float:
    """Poisson-subsampled Gaussian, integer alpha (Mironov et al. 2019):

        eps(alpha) = 1/(alpha-1) * log sum_{k=0}^{alpha} C(alpha,k) (1-q)^{alpha-k} q^k exp((k^2-k)/(2 z^2))

    Only valid if participation is genuinely Poisson-sampled *independently of
    the data and of the device's availability pattern*. Device availability in
    the wild is not, so Lunashard's default accounting does NOT use this
    (see whitepaper §7.4); it is provided for what-if planning.
    """
    if q == 0:
        return 0.0
    if q == 1:
        return gaussian_rdp(alpha, z)
    terms = []
    for k in range(alpha + 1):
        log_b = math.lgamma(alpha + 1) - math.lgamma(k + 1) - math.lgamma(alpha - k + 1)
        t = log_b + (alpha - k) * math.log1p(-q) + (k * math.log(q) if k else 0.0) + (k * k - k) / (2 * z * z)
        terms.append(t)
    m = max(terms)
    return (m + math.log(sum(math.exp(t - m) for t in terms))) / (alpha - 1)


# ------------------------------------------------------------- RDP -> (eps, d)
def eps_from_rdp(rdp: float, alpha: float, delta: float) -> float:
    """Conversion of Canonne-Kamath-Steinke 2020 (tighter than Mironov's):

    eps = rdp + log((alpha-1)/alpha) - (log delta + log alpha) / (alpha - 1)
    """
    return rdp + math.log1p(-1.0 / alpha) - (math.log(delta) + math.log(alpha)) / (alpha - 1)


def rdp_to_dp(rdp: Sequence[float], delta: float, orders: Sequence[int] = ORDERS) -> tuple[float, int]:
    best = min((eps_from_rdp(r, a, delta), a) for r, a in zip(rdp, orders))
    return best


# ------------------------------------------------------------------ accounting
@dataclass
class RDPAccountant:
    """Sums per-order RDP over adaptively composed releases."""

    orders: tuple[int, ...] = ORDERS
    rdp: np.ndarray = field(default=None)  # type: ignore[assignment]

    def __post_init__(self):
        if self.rdp is None:
            self.rdp = np.zeros(len(self.orders))

    def add(self, cost: Sequence[float]) -> None:
        self.rdp = self.rdp + np.asarray(cost, dtype=np.float64)

    def epsilon(self, delta: float) -> tuple[float, int]:
        return rdp_to_dp(self.rdp.tolist(), delta, self.orders)


def skellam_cost_vector(delta2: float, delta1: float, mu: float, orders: Sequence[int] = ORDERS) -> list[float]:
    return [skellam_rdp(a, delta2, delta1, mu) for a in orders]


@dataclass
class RenyiFilter:
    """Individual privacy filter (Feldman & Zrnic, NeurIPS 2021).

    For a *fixed, pre-registered* order alpha* and budget B: a device accepts a
    round only if  rho_{alpha*}(so far) + cost_{alpha*} <= B. Then the entire
    adaptively chosen, adaptively stopped sequence of releases involving that
    device is (alpha*, B)-RDP, hence (eps_from_rdp(B, alpha*, delta), delta)-DP.
    This is what the TrustZone ledger TA enforces (tee/ledger/ledger.c).
    """

    order_index: int
    budget: float
    orders: tuple[int, ...] = ORDERS
    spent: np.ndarray = field(default=None)  # type: ignore[assignment]

    def __post_init__(self):
        if self.spent is None:
            self.spent = np.zeros(len(self.orders))

    def would_accept(self, cost: Sequence[float]) -> bool:
        return self.spent[self.order_index] + cost[self.order_index] <= self.budget + 1e-12

    def charge(self, cost: Sequence[float]) -> bool:
        if not self.would_accept(cost):
            return False
        self.spent = self.spent + np.asarray(cost)
        return True

    @property
    def alpha(self) -> int:
        return self.orders[self.order_index]

    def guarantee(self, delta: float) -> float:
        return eps_from_rdp(self.budget, self.alpha, delta)


def filter_budget_for(eps_target: float, delta: float, alpha: int) -> float:
    """Invert eps_from_rdp: the RDP budget B at order alpha that yields eps_target."""
    return eps_target - math.log1p(-1.0 / alpha) + (math.log(delta) + math.log(alpha)) / (alpha - 1)


def best_filter_order(eps_target: float, delta: float, per_round_cost: Sequence[float],
                      orders: Sequence[int] = ORDERS) -> tuple[int, int]:
    """Choose alpha* maximising the number of affordable participations.

    Returns (order_index, max_participations).
    """
    best = (0, -1)
    for i, a in enumerate(orders):
        B = filter_budget_for(eps_target, delta, a)
        k = int(math.floor(B / per_round_cost[i])) if B > 0 else 0
        if k > best[1]:
            best = (i, k)
    return best

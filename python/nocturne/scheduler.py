"""Downtime detection, thermal/energy envelopes, cohort sizing  (whitepaper §12).

A device trains only when it is *not being used and not costing the owner
anything*: charging, screen off, idle, on an unmetered network, cool. Within
such a window it must finish before the user returns, stay below a skin
temperature limit, and the server must over-provision the cohort so that
secure aggregation still has enough survivors.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

import numpy as np


@dataclass(frozen=True)
class DeviceState:
    charging: bool
    battery_pct: float
    temp_c: float
    screen_off: bool
    idle_min: float
    unmetered: bool
    free_mem_bytes: int


@dataclass(frozen=True)
class EligibilityPolicy:
    min_battery_pct: float = 80.0
    max_temp_c: float = 35.0
    min_idle_min: float = 10.0
    min_free_mem_bytes: int = 3 * 1024**3


def eligible(s: DeviceState, p: EligibilityPolicy = EligibilityPolicy()) -> tuple[bool, list[str]]:
    why = []
    if not s.charging:
        why.append("not charging")
    if s.battery_pct < p.min_battery_pct:
        why.append("battery low")
    if s.temp_c > p.max_temp_c:
        why.append("too warm")
    if not s.screen_off:
        why.append("screen on")
    if s.idle_min < p.min_idle_min:
        why.append("recently used")
    if not s.unmetered:
        why.append("metered network")
    if s.free_mem_bytes < p.min_free_mem_bytes:
        why.append("insufficient memory")
    return (not why), why


# ---------------------------------------------------------------- time window
def window_quantile(history_s: Sequence[float], abort_prob: float) -> float:
    """w_p = sup{w : P(W >= w) >= 1 - p}: the window survived with prob >= 1 - p.

    Uses the empirical (1-p)-survival point of past idle-charging sessions,
    already conditioned on the session having lasted ``min_idle_min``.
    """
    if not len(history_s):
        return 0.0
    return float(np.quantile(np.asarray(history_s), abort_prob))


def local_steps(window_s: float, step_s: float, comm_s: float, duty: float = 1.0) -> int:
    """tau = floor((w_p - t_comm) * duty / t_step)."""
    return max(0, int(math.floor((window_s - comm_s) * duty / step_s)))


# ------------------------------------------------------------------- thermals
def thermal_power_cap(T0: float, T_amb: float, T_max: float, R_th: float, C_th: float, t: float) -> float:
    """Max constant power P so a first-order RC thermal model stays <= T_max at t.

    T(t) = T_amb + (T0 - T_amb) e^{-t/RC} + P R (1 - e^{-t/RC})
      =>  P <= (T_max - T_amb - (T0 - T_amb) e^{-t/RC}) / (R (1 - e^{-t/RC}))

    T(t) is monotone in t for constant P, so the cap at the window end
    holds for the whole window.
    """
    k = math.exp(-t / (R_th * C_th))
    return max(0.0, (T_max - T_amb - (T0 - T_amb) * k) / (R_th * (1 - k)))


def duty_cycle(p_cap: float, p_idle: float, p_train: float) -> float:
    """Fraction of time the accelerator may run: P_idle + d (P_train - P_idle) <= P_cap."""
    if p_train <= p_idle:
        return 1.0
    return float(min(1.0, max(0.0, (p_cap - p_idle) / (p_train - p_idle))))


def energy_joules(steps: int, j_per_step: float, bytes_tx: int, j_per_byte: float) -> float:
    return steps * j_per_step + bytes_tx * j_per_byte


# --------------------------------------------------------------- cohort sizing
def binom_sf(k: int, n: int, p: float) -> float:
    """P(Bin(n, p) >= k), computed in log space."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    lp, lq = (math.log(p) if p > 0 else -math.inf), (math.log1p(-p) if p < 1 else -math.inf)
    terms = []
    for i in range(k, n + 1):
        t = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        t += (i * lp if i else 0.0) + ((n - i) * lq if n - i else 0.0)
        terms.append(t)
    m = max(terms)
    if m == -math.inf:
        return 0.0
    return min(1.0, math.exp(m) * sum(math.exp(t - m) for t in terms))


def cohort_size(target_survivors: int, p_drop: float, fail_prob: float, n_max: int = 1_000_000) -> int:
    """Smallest n with P(Bin(n, 1 - p_drop) >= target) >= 1 - fail_prob."""
    lo = target_survivors
    hi = max(lo, int(target_survivors / max(1e-9, 1 - p_drop)) + 1)
    while binom_sf(target_survivors, hi, 1 - p_drop) < 1 - fail_prob:
        hi *= 2
        if hi > n_max:
            raise ValueError("unreachable")
    while lo < hi:
        mid = (lo + hi) // 2
        if binom_sf(target_survivors, mid, 1 - p_drop) >= 1 - fail_prob:
            hi = mid
        else:
            lo = mid + 1
    return lo


def consistency_feasible(n: int, p_drop: float, gamma: float, fail_prob: float) -> bool:
    """Liveness of the consistency check: P(|U3| >= floor((n + gamma n)/2) + 1) >= 1 - fail."""
    need = int((n + gamma * n) // 2) + 1
    return binom_sf(need, n, 1 - p_drop) >= 1 - fail_prob


def choose_degree(n: int, gamma: float, p_drop: float, eps_priv: float, eps_live: float,
                  k_min: int = 4) -> tuple[int, int]:
    """SecAgg+ neighbourhood size k and Shamir threshold t  (whitepaper §6.5).

    For a uniformly random neighbourhood of size k, corrupt neighbours
    ~ Bin(k, gamma) and surviving neighbours ~ Bin(k, 1 - p_drop) (honest
    dropouts; worst case corrupt ones also drop). Require, with a union bound
    over all n clients,

        privacy:  n * P(Bin(k, gamma) >= t)       <= eps_priv
        liveness: n * P(Bin(k, 1 - p_drop) < t)  <= eps_live

    and return the smallest even k (with its smallest valid t).
    """
    for k in range(max(k_min, 2), n):
        if k % 2:
            continue
        for t in range(1, k + 1):
            if n * binom_sf(t, k, gamma) > eps_priv:
                continue
            if n * (1 - binom_sf(t, k, 1 - p_drop)) <= eps_live:
                return k, t
            break  # larger t only hurts liveness
    return n - 1, (n + int(gamma * n)) // 2 + 1

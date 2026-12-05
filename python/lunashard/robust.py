"""Byzantine robustness that coexists with secure aggregation  (§8).

Secure aggregation hides individual updates, so per-client defences (Krum,
trimmed mean over clients) are impossible. Lunashard instead:

1. Splits a shard's cohort into B buckets (public random assignment) and runs
   one SecAgg instance per bucket; the server sees only B bucket sums.
2. *Norm-ceiling test*: an honest bucket sum of m clipped updates plus
   Skellam noise obeys  ||S_b||_2 <= m C + k sigma sqrt(D)  w.h.p. Any bucket that
   violates it provably contains a misbehaving member and is discarded.
3. Aggregates surviving bucket means with the geometric median (or
   coordinate-wise median). If at most a fraction alpha < 1/2 of buckets is bad,
   Minsker (2015, Lemma 2.1) gives

       ||GM - mu|| <= C_alpha * r,  C_alpha = (1 - alpha) / sqrt(1 - 2 alpha),

   where r bounds the deviation of good bucket means from the true mean.

Trade-off: the server learns B sums instead of 1, so DP noise must be added per
bucket. The averaged update then carries noise std sqrt(B) * sigma / m instead
of sigma / m -- robustness costs a factor sqrt(B) in noise (§8.3).
"""

from __future__ import annotations

import math

import numpy as np

from .prg import prg_generator


def assign_buckets(client_ids: list[int], n_buckets: int, round_seed: bytes, shard_id: int = 0) -> list[list[int]]:
    g = prg_generator(round_seed, b"buckets|" + shard_id.to_bytes(4, "little"))
    perm = list(g.permutation(len(client_ids)))
    ids = [client_ids[i] for i in perm]
    return [sorted(ids[b::n_buckets]) for b in range(n_buckets)]


def norm_ceiling(m: int, clip: float, noise_std: float, dim: int, tail: float = 6.0) -> float:
    """Upper bound on ||bucket sum|| for an all-honest bucket.

    ||sum x_u + z|| <= m C + ||z||, and ||z||^2 = sum of D sub-exponential terms
    with mean D sigma^2; for D >> 1, ||z|| <= sigma (sqrt(D) + tail) w.h.p.
    (Laurent-Massart chi-square tail, Gaussian approximation of Skellam).
    """
    return m * clip + noise_std * (math.sqrt(dim) + tail)


def geometric_median(points: np.ndarray, iters: int = 200, tol: float = 1e-10) -> np.ndarray:
    """Weiszfeld's algorithm (with the Vardi-Zhang guard against landing on a point)."""
    y = np.median(points, axis=0)
    for _ in range(iters):
        d = np.linalg.norm(points - y, axis=1)
        if np.any(d < 1e-15):
            d = np.maximum(d, 1e-15)
        w = 1.0 / d
        y_new = (points * w[:, None]).sum(0) / w.sum()
        if np.linalg.norm(y_new - y) <= tol * max(1.0, np.linalg.norm(y)):
            return y_new
        y = y_new
    return y


def minsker_constant(alpha: float) -> float:
    if not 0 <= alpha < 0.5:
        raise ValueError("alpha must be in [0, 1/2)")
    return (1 - alpha) / math.sqrt(1 - 2 * alpha)


def robust_mean(bucket_sums: list[np.ndarray], bucket_sizes: list[int], ceilings: list[float],
                method: str = "geomed") -> tuple[np.ndarray, list[int]]:
    """Filter by norm ceiling, then combine bucket means. Returns (mean, rejected_bucket_indices)."""
    keep, rejected = [], []
    for i, (s, m, c) in enumerate(zip(bucket_sums, bucket_sizes, ceilings)):
        if m > 0 and float(np.linalg.norm(s)) <= c:
            keep.append(s / m)
        else:
            rejected.append(i)
    if not keep:
        raise RuntimeError("all buckets rejected")
    pts = np.stack(keep)
    if method == "mean" or len(keep) == 1:
        return pts.mean(0), rejected
    if method == "coordmed":
        return np.median(pts, axis=0), rejected
    return geometric_median(pts), rejected

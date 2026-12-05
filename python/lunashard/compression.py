"""Communication compression compatible with secure aggregation  (§5).

Top-k sparsification is the usual choice, but every device picks a different
support, and the masks of secure aggregation make each message dense anyway.
Lunashard therefore uses *shared* random-k sparsification: the k coordinates
for round r are drawn from a public seed, so all devices of a cohort send the
same k-dimensional sub-vector and SecAgg runs on R^k instead of R^d.

Rand-k alone is a contraction with E||C(v) - v||^2 = (1 - k/d) ||v||^2. With
*error feedback* (EF-SGD) the dropped mass is kept on device and re-injected
next round, which preserves the convergence rate up to a (d/k)-dependent
higher-order term (Stich et al. 2018; Karimireddy et al. 2019).

Clipping for DP is applied to the *transmitted* sub-vector, and whatever the
clip removes is also returned to the residual, so the sensitivity of each
release is exactly C regardless of the residual's size.
"""

from __future__ import annotations

import numpy as np

from .dp import clip_l2
from .prg import prg_generator


def shared_rand_k(dim: int, k: int, round_seed: bytes, shard_id: int = 0) -> np.ndarray:
    """Public, sorted index set of size k for this (round, shard)."""
    if k >= dim:
        return np.arange(dim)
    g = prg_generator(round_seed, b"randk|" + shard_id.to_bytes(4, "little"))
    return np.sort(g.choice(dim, size=k, replace=False))


class ErrorFeedback:
    """Device-side residual e_t (kept in the guest's encrypted storage)."""

    def __init__(self, dim: int):
        self.e = np.zeros(dim)

    def compress(self, delta: np.ndarray, idx: np.ndarray, clip: float) -> np.ndarray:
        v = delta + self.e
        sent, _ = clip_l2(v[idx], clip)
        self.e = v
        self.e[idx] -= sent
        return sent

    @property
    def residual_norm(self) -> float:
        return float(np.linalg.norm(self.e))


def uplink_bits(k: int, ring_bits: int, rotated: bool = True) -> int:
    """Bits per device per round for the masked payload (SecAgg+ overhead excluded)."""
    from .rotation import padded_dim

    D = padded_dim(k) if rotated else k
    return D * ring_bits

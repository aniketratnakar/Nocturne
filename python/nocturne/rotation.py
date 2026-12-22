"""Randomized Walsh-Hadamard rotation ("flattening").

Secure aggregation works in a finite ring, so every coordinate of the sum must
stay inside (-2^{b-1}, 2^{b-1}). A clipped vector with ||x||_2 <= C can still
put all its mass in one coordinate (|x_i| = C). Rotating by

    U = (1/sqrt(D)) H_D diag(s),   s_i ~ Rademacher (public seed)

preserves the L2 norm (U is orthogonal) but makes every coordinate
sub-Gaussian with variance ||x||^2 / D:

    P(|(Ux)_i| > t) <= 2 exp(-D t^2 / (2 ||x||^2)).

A union bound over D coordinates gives, with probability >= 1 - beta,

    ||Ux||_inf <= ||x||_2 * sqrt(2 ln(2D / beta) / D),

which lets the fixed-point scale grow by a factor ~sqrt(D / (2 ln(2D/beta)))
(several bits of precision for D in the millions). See whitepaper §6.3.
"""

from __future__ import annotations

import math

import numpy as np

from .prg import prg_signs


def fwht(a: np.ndarray) -> np.ndarray:
    """Unnormalised fast Walsh-Hadamard transform (length must be a power of 2).

    O(D log D) butterflies; H_D @ H_D = D * I.
    """
    a = np.asarray(a, dtype=np.float64)
    n = a.shape[0]
    if n & (n - 1):
        raise ValueError("length must be a power of two")
    h = 1
    out = a.copy()
    while h < n:
        out = out.reshape(n // (2 * h), 2, h)
        x = out[:, 0, :].copy()
        y = out[:, 1, :]
        out = np.stack([x + y, x - y], axis=1)
        h *= 2
    return out.reshape(n)


def padded_dim(dim: int) -> int:
    return 1 if dim <= 1 else 1 << (dim - 1).bit_length()


class RandomizedHadamard:
    """Orthogonal rotation U = H diag(s) / sqrt(D) with signs from a public seed."""

    def __init__(self, dim: int, seed: bytes):
        self.dim = dim
        self.D = padded_dim(dim)
        self.signs = prg_signs(seed, self.D, domain=b"rotation")
        self._scale = 1.0 / math.sqrt(self.D)

    def forward(self, x: np.ndarray) -> np.ndarray:
        z = np.zeros(self.D)
        z[: self.dim] = x
        return fwht(z * self.signs) * self._scale

    def inverse(self, y: np.ndarray) -> np.ndarray:
        return (fwht(np.asarray(y, dtype=np.float64)) * self._scale * self.signs)[: self.dim]


def linf_bound_after_rotation(l2: float, D: int, beta: float) -> float:
    """High-probability bound on max |(Ux)_i| for ||x||_2 <= l2."""
    return l2 * math.sqrt(2.0 * math.log(2.0 * D / beta) / D)

"""Cryptographic pseudo-random generators.

All masks and all *public* per-round randomness (rotation signs, rand-k
coordinates, bucket assignment) are expanded from 32-byte seeds with ChaCha20.
Domain separation guarantees that the same seed never produces correlated
streams for two different purposes.
"""

from __future__ import annotations

import hashlib

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

_ZERO_NONCE = bytes(16)


def _key(seed: bytes, domain: bytes) -> bytes:
    return hashlib.sha256(b"lunashard/prg/v1|" + domain + b"|" + seed).digest()


def prg_bytes(seed: bytes, n: int, domain: bytes = b"") -> bytes:
    """Return ``n`` pseudo-random bytes expanded from ``seed``."""
    enc = Cipher(algorithms.ChaCha20(_key(seed, domain), _ZERO_NONCE), mode=None).encryptor()
    return enc.update(bytes(n))


def prg_ring(seed: bytes, n: int, ring_bits: int, domain: bytes = b"mask") -> np.ndarray:
    """Uniform vector in Z_{2^ring_bits}^n as ``uint64``.

    Because 2^ring_bits divides 2^64, masking the low bits of a uniform 64-bit
    word gives an exactly uniform ring element (no modulo bias).
    """
    if not 1 <= ring_bits <= 64:
        raise ValueError("ring_bits must be in [1, 64]")
    v = np.frombuffer(prg_bytes(seed, 8 * n, domain), dtype="<u8").copy()
    if ring_bits < 64:
        v &= np.uint64((1 << ring_bits) - 1)
    return v


def prg_signs(seed: bytes, n: int, domain: bytes = b"signs") -> np.ndarray:
    """Vector of i.i.d. Rademacher (+1/-1) signs as float64."""
    raw = np.frombuffer(prg_bytes(seed, (n + 7) // 8, domain), dtype=np.uint8)
    bits = np.unpackbits(raw)[:n]
    return 1.0 - 2.0 * bits.astype(np.float64)


def prg_generator(seed: bytes, domain: bytes) -> np.random.Generator:
    """A NumPy generator seeded from ``seed`` (for public, non-secret choices)."""
    k = _key(seed, domain)
    return np.random.Generator(np.random.PCG64(int.from_bytes(k, "little")))

"""Shamir t-out-of-n secret sharing over the prime field GF(p), p = 2^521 - 1.

p is a Mersenne prime larger than 2^256, so a 32-byte secret (an X25519
private key or a self-mask seed) is a single field element and no chunking is
needed.

Security: any t-1 shares are jointly uniform and independent of the secret
(information-theoretic); any t shares reconstruct it by Lagrange interpolation
at x = 0:

    s = sum_i y_i * prod_{j != i} x_j / (x_j - x_i)   (mod p)
"""

from __future__ import annotations

import secrets
from typing import Iterable

P = (1 << 521) - 1


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def int_to_bytes(x: int, length: int = 32) -> bytes:
    return x.to_bytes(length, "big")


def split(secret: int, xs: Iterable[int], threshold: int) -> dict[int, int]:
    """Share ``secret`` among the evaluation points ``xs`` (non-zero, distinct)."""
    xs = list(xs)
    if not 0 <= secret < P:
        raise ValueError("secret out of field range")
    if threshold < 1 or threshold > len(xs):
        raise ValueError("need 1 <= threshold <= number of shares")
    if len(set(xs)) != len(xs) or any(x % P == 0 for x in xs):
        raise ValueError("evaluation points must be distinct and non-zero")
    coeffs = [secret] + [secrets.randbelow(P) for _ in range(threshold - 1)]
    shares = {}
    for x in xs:
        acc = 0
        for c in reversed(coeffs):  # Horner
            acc = (acc * x + c) % P
        shares[x] = acc
    return shares


def reconstruct(shares: dict[int, int]) -> int:
    """Lagrange interpolation at 0. Caller must supply >= threshold shares."""
    items = list(shares.items())
    secret = 0
    for i, (xi, yi) in enumerate(items):
        num, den = 1, 1
        for j, (xj, _) in enumerate(items):
            if i != j:
                num = (num * xj) % P
                den = (den * (xj - xi)) % P
        secret = (secret + yi * num * pow(den, -1, P)) % P
    return secret

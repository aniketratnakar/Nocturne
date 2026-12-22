"""Public per-round plan, broadcast (signed) by the assimilator to every device."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np


@dataclass
class ShardPlan:
    shard_id: int
    dim: int                 # full shard dimension d_j
    idx: np.ndarray          # shared rand-k coordinates (sorted)
    D: int                   # padded rotated dimension
    clip: float              # C
    scale: float             # s
    delta2: float            # integer-domain L2 sensitivity
    delta1: float            # integer-domain L1 sensitivity
    mu_bucket: float         # Skellam variance in each bucket sum (integer units)
    t_min: int               # minimum survivors per bucket (= consistency threshold)
    noise_div: int           # t_min - n_C: honest survivors guaranteed to add noise
    ring_bits: int
    buckets: list[list[int]] = field(default_factory=list)
    local_steps: int = 10
    lr: float = 0.1
    batch: int = 32

    @property
    def k(self) -> int:
        return len(self.idx)

    @property
    def noise_std_real(self) -> float:
        return float(np.sqrt(self.mu_bucket)) / self.scale


@dataclass
class RoundPlan:
    round_seq: int
    round_id: bytes
    model_hash: bytes
    cfg_blob: bytes
    cfg_sig: bytes
    shards: dict[int, ShardPlan]
    device_shard: dict[int, int]
    secagg_threshold: dict[tuple[int, int], int]
    secagg_degree: dict[tuple[int, int], int | None]
    max_corrupt: int

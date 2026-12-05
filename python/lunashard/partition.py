"""Breaking a large model into device-sized training jobs  (whitepaper §4).

Lunashard never ships a full model's optimizer state to a phone. The global
model W is split into

    W = W_base (frozen, quantised, shipped once, dm-verity protected)
      + Delta  (trainable low-rank adapters, the only thing federated)

and Delta is partitioned into S *shards* by contiguous layer ranges
[a_j, b_j). A device assigned shard j trains only the adapters of layers
a_j..b_j-1. Two facts drive the assignment:

* Backpropagation into layer a must traverse every layer above it, so both
  activation memory and backward FLOPs grow with (L - a): *top shards are
  cheap, bottom shards are expensive*.
* Each shard is an independent block of coordinates; a round updates every
  shard that reached a quorum, i.e. the global step is a randomised
  block-coordinate step (§4.4).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

GiB = 1024**3

LORA_TARGETS = ("q", "k", "v", "o", "gate", "up", "down")


@dataclass(frozen=True)
class TransformerSpec:
    name: str
    layers: int
    hidden: int
    heads: int
    kv_heads: int
    ffn: int
    vocab: int
    tied_embeddings: bool = True

    @property
    def head_dim(self) -> int:
        return self.hidden // self.heads

    @property
    def kv_dim(self) -> int:
        return self.kv_heads * self.head_dim

    def layer_params(self) -> int:
        h, f, kv = self.hidden, self.ffn, self.kv_dim
        return 2 * h * h + 2 * h * kv + 3 * h * f + 2 * h  # q,o + k,v + SwiGLU + 2 RMSNorms

    def base_params(self) -> int:
        emb = self.vocab * self.hidden * (1 if self.tied_embeddings else 2)
        return self.layers * self.layer_params() + emb + self.hidden

    def lora_layer_params(self, rank: int, targets=LORA_TARGETS) -> int:
        h, f, kv = self.hidden, self.ffn, self.kv_dim
        shapes = {"q": (h, h), "k": (h, kv), "v": (h, kv), "o": (h, h), "gate": (h, f), "up": (h, f), "down": (f, h)}
        return sum(rank * (i + o) for t, (i, o) in shapes.items() if t in targets)


# Llama-3.2-like shapes, used for planning examples in the docs.
DECODER_1B = TransformerSpec("decoder-1B", layers=16, hidden=2048, heads=32, kv_heads=8, ffn=8192, vocab=128256)
DECODER_3B = TransformerSpec("decoder-3B", layers=28, hidden=3072, heads=24, kv_heads=8, ffn=8192, vocab=128256)


@dataclass(frozen=True)
class TrainSetup:
    seq_len: int = 512
    micro_batch: int = 1
    base_bits: float = 4.25          # 4-bit weights + fp16 scale per 64-group
    act_bytes: int = 2               # bf16 activations
    state_bytes_per_param: int = 16  # fp32 weight + fp32 grad + Adam m, v
    runtime_overhead: int = int(0.35 * GiB)
    logits_chunk: int = 128          # chunked cross-entropy: tokens per chunk


@dataclass(frozen=True)
class Shard:
    index: int
    first_layer: int
    last_layer: int  # exclusive
    trainable: int


def make_shards(spec: TransformerSpec, rank: int, n_shards: int, targets=LORA_TARGETS) -> list[Shard]:
    per = spec.lora_layer_params(rank, targets)
    bounds = [round(i * spec.layers / n_shards) for i in range(n_shards + 1)]
    return [Shard(j, bounds[j], bounds[j + 1], per * (bounds[j + 1] - bounds[j])) for j in range(n_shards)]


def shard_memory(spec: TransformerSpec, shard: Shard, cfg: TrainSetup) -> dict[str, int]:
    """Peak bytes on device for training ``shard`` (eq. 4.3 of the whitepaper).

    M = P_base * bits/8                                      frozen base
      + P_shard * 16                                         adapter state
      + (L - a) * s*b*h*act                                  checkpointed layer inputs
      + s*b*(34 h + 5 n_heads s) * act / 2  (one layer recomputed; Korthikanti et al. 2022)
      + chunk * V * 4                                        fp32 logits chunk
      + runtime
    """
    s, b, h = cfg.seq_len, cfg.micro_batch, spec.hidden
    depth = spec.layers - shard.first_layer
    parts = {
        "base_weights": int(spec.base_params() * cfg.base_bits / 8),
        "adapter_state": shard.trainable * cfg.state_bytes_per_param,
        "checkpoints": depth * s * b * h * cfg.act_bytes,
        "layer_recompute": int(s * b * (34 * h + 5 * spec.heads * s) * cfg.act_bytes / 2),
        "logits": cfg.logits_chunk * spec.vocab * 4,
        "runtime": cfg.runtime_overhead,
    }
    parts["total"] = sum(parts.values())
    return parts


def shard_flops_per_step(spec: TransformerSpec, shard: Shard, cfg: TrainSetup) -> float:
    """FLOPs for one optimiser step on one micro-batch.

    forward: 2 P tokens; backward through layers >= a: activation-grad 2 P_above
    + recompute of checkpointed forward 2 P_above (adapter weight-grads are
    O(r/h) of that and ignored). Attention score FLOPs added explicitly.
    """
    tok = cfg.seq_len * cfg.micro_batch
    P = spec.base_params()
    depth = spec.layers - shard.first_layer
    P_above = depth * spec.layer_params() + spec.vocab * spec.hidden
    attn = 4 * cfg.seq_len * cfg.seq_len * spec.hidden * cfg.micro_batch  # QK^T and AV, per layer
    return 2 * P * tok + spec.layers * attn + 4 * P_above * tok + 2 * depth * attn


@dataclass
class DeviceProfile:
    device_id: int
    mem_bytes: int        # memory the guest VM may use
    eff_flops: float      # sustained FLOP/s inside the VM (after thermal duty cycle)
    window_s: float       # predicted usable idle window (quantile, §12)


@dataclass
class Assignment:
    by_shard: dict[int, list[int]] = field(default_factory=dict)
    steps: dict[int, int] = field(default_factory=dict)  # device -> local steps

    def coverage(self, n_shards: int) -> list[int]:
        return [len(self.by_shard.get(j, [])) for j in range(n_shards)]


def assign(devices: list[DeviceProfile], shards: list[Shard], spec: TransformerSpec, cfg: TrainSetup,
           min_steps: int = 8, comm_s: float = 60.0) -> Assignment:
    """Greedy water-filling: weakest devices first, each takes the feasible shard
    with the lowest coverage (ties -> the more expensive shard).

    It is the natural greedy for  max_x min_j sum_u x_uj  s.t. one shard per
    device and feasibility (memory, >= min_steps in the window). Processing
    weak devices first prevents strong devices from exhausting the cheap
    (top) shards that only they would otherwise leave for nobody.
    """
    mem = {s.index: shard_memory(spec, s, cfg)["total"] for s in shards}
    flops = {s.index: shard_flops_per_step(spec, s, cfg) for s in shards}
    out = Assignment()
    for d in sorted(devices, key=lambda d: (d.mem_bytes, d.eff_flops * d.window_s)):
        feas = []
        for s in shards:
            if mem[s.index] > d.mem_bytes:
                continue
            steps = int((d.window_s - comm_s) * d.eff_flops / flops[s.index])
            if steps >= min_steps:
                feas.append((len(out.by_shard.get(s.index, [])), -flops[s.index], s.index, steps))
        if not feas:
            continue
        _, _, j, steps = min(feas)
        out.by_shard.setdefault(j, []).append(d.device_id)
        out.steps[d.device_id] = steps
    return out


def summarize(spec: TransformerSpec, rank: int, n_shards: int, cfg: TrainSetup = TrainSetup()) -> list[dict]:
    rows = []
    for s in make_shards(spec, rank, n_shards):
        m = shard_memory(spec, s, cfg)
        rows.append({
            "shard": s.index, "layers": f"{s.first_layer}-{s.last_layer - 1}", "trainable": s.trainable,
            "mem_GiB": m["total"] / GiB, "GFLOP_per_step": shard_flops_per_step(spec, s, cfg) / 1e9,
        })
    return rows


def human(n: float) -> str:
    for unit in ("", "K", "M", "B", "T"):
        if abs(n) < 1000:
            return f"{n:.3g}{unit}"
        n /= 1000
    return f"{n:.3g}P"


__all__ = ["TransformerSpec", "DECODER_1B", "DECODER_3B", "TrainSetup", "Shard", "make_shards", "shard_memory",
           "shard_flops_per_step", "DeviceProfile", "Assignment", "assign", "summarize", "human", "math"]

"""Device side: what runs inside the attested guest VM, plus the TA it talks to.

Split of responsibilities on a real device (whitepaper §11, fig. 3):

  guest VM (pKVM protected, dm-verity rootfs)    TrustZone TA (OP-TEE)
  ------------------------------------------    -----------------------------
  local training on the assigned shard          privacy ledger (Rényi filter)
  error feedback residual (sealed storage)      monotonic round counter (RPMB)
  clip -> rotate -> scale -> round -> noise     receipt: Sign(seq, round, H(y))
  SecAgg client (keys signed by DICE leaf)
  evidence: Sign_leaf(round_id, H(y))

The untrusted host OS only relays bytes between the two and the network.
"""

from __future__ import annotations

import hashlib
import secrets

import numpy as np

from .attestation import Component, DiceDevice, Evidence, Manufacturer
from .compression import ErrorFeedback
from .dp import skellam_noise
from .fixedpoint import RingCodec, conditional_round
from .model import FrozenBaseLoRA
from .plan import RoundPlan, ShardPlan
from .rotation import RandomizedHadamard
from .secagg import Identity, SecAggClient, SecAggParams
from .tz_ledger import LedgerTA


def update_payload(round_id: bytes, shard_id: int, uid: int, y: np.ndarray) -> bytes:
    return b"lunashard/update|" + round_id + shard_id.to_bytes(4, "little") + uid.to_bytes(4, "little") + y.tobytes()


def rotation_seed(round_id: bytes, shard_id: int) -> bytes:
    return hashlib.sha256(b"rot|" + round_id + shard_id.to_bytes(4, "little")).digest()


class Device:
    def __init__(self, device_id: int, X: np.ndarray, y: np.ndarray, manufacturer: Manufacturer,
                 components: list[Component], ledger: LedgerTA, rng: np.random.Generator, byzantine: bool = False):
        self.device_id = device_id
        self.X, self.y = X, y
        self.dice = DiceDevice(secrets.token_bytes(32), manufacturer, components)
        self.ledger = ledger
        self.rng = rng
        self.byzantine = byzantine
        self.ef: dict[int, ErrorFeedback] = {}
        self.identity = Identity(signing_pk=self._leaf_pk(), evidence=self.dice.chain)

    def _leaf_pk(self) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return self.dice.leaf_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    # -------------------------------------------------------------- training
    def train_local(self, model: FrozenBaseLoRA, params: dict, plan: ShardPlan) -> np.ndarray:
        start = model.get_shard(params, plan.shard_id)
        p = dict(params)
        n = len(self.y)
        for _ in range(plan.local_steps):
            b = self.rng.choice(n, size=min(plan.batch, n), replace=False)
            _, g = model.loss_and_grads(p, self.X[b], self.y[b])
            for k in model.SHARDS[plan.shard_id]:
                p[k] = p[k] - plan.lr * g[k]
        return model.get_shard(p, plan.shard_id) - start

    # -------------------------------------------------------------- encoding
    def encode_update(self, round_id: bytes, plan: ShardPlan, delta: np.ndarray) -> np.ndarray:
        codec = RingCodec(plan.ring_bits)
        ef = self.ef.setdefault(plan.shard_id, ErrorFeedback(plan.dim))
        v = ef.compress(delta, plan.idx, plan.clip)
        rot = RandomizedHadamard(plan.k, rotation_seed(round_id, plan.shard_id))
        y = rot.forward(v) * plan.scale
        if self.byzantine:
            # A device whose TEE was physically broken: skips clipping and noise
            # and pushes a large adversarial direction.
            return codec.embed(np.round(-40.0 * plan.scale * plan.clip * np.sign(y)).astype(np.int64))
        yi = conditional_round(y, plan.delta2, self.rng)
        noise = skellam_noise(plan.D, plan.mu_bucket / plan.noise_div, self.rng)
        return codec.embed(yi + noise)

    # ----------------------------------------------------------- protocol glue
    def secagg_client(self, uid: int, params: SecAggParams, identity_verifier) -> SecAggClient:
        return SecAggClient(uid, params, self.dice.leaf_key, self.identity, identity_verifier)

    def authorize(self, rp: RoundPlan, shard_id: int, uid: int, y: np.ndarray):
        """Guest signs the update; the TA charges the ledger and signs a receipt."""
        payload = update_payload(rp.round_id, shard_id, uid, y)
        ev: Evidence = self.dice.evidence(rp.round_id, payload)
        receipt, rsig = self.ledger.charge(rp.cfg_blob, rp.cfg_sig, hashlib.sha256(payload).digest())
        return ev, receipt, rsig

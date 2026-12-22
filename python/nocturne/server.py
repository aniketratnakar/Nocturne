"""The assimilator: plans rounds, runs secure aggregation, updates the model  (§13).

In production this runs inside an Arm CCA *Realm* (or another confidential VM)
on the "model assimilator" servers, and devices verify its attestation token
before joining. It is still treated as *untrusted for privacy*: secure
aggregation + distributed DP mean that even a fully compromised assimilator
learns only noisy bucket sums.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec

from . import secagg as sa
from .attestation import AttestationError, Verifier
from .client import Device, rotation_seed, update_payload
from .compression import shared_rand_k
from .dp import skellam_cost_vector
from .fixedpoint import RingCodec, choose_scale
from .model import FrozenBaseLoRA
from .plan import RoundPlan, ShardPlan
from .robust import assign_buckets, norm_ceiling, robust_mean
from .rotation import RandomizedHadamard, padded_dim
from .tz_ledger import RoundConfig, sign_raw, to_micro, verify_receipt


@dataclass
class ServerConfig:
    ring_bits: int = 32
    clip: float = 1.0
    noise_multiplier: float = 2.0
    k_frac: float = 1.0
    bucket_size: int = 100
    min_bucket: int = 12
    gamma: float = 0.1             # assumed max fraction of colluding clients per bucket
    degree: int | None = 16        # SecAgg+ neighbourhood size (None = complete graph)
    server_lr: float = 1.0
    server_opt: str = "avg"        # "avg" | "adam"
    local_steps: int = 10
    lr: float = 0.1
    batch: int = 32
    robust: str = "geomed"


@dataclass
class RoundStats:
    round_seq: int
    participants: dict[int, int] = field(default_factory=dict)       # shard -> contributors
    rejected_buckets: dict[int, list[int]] = field(default_factory=dict)
    refused_admission: int = 0
    attestation_failures: int = 0
    budget_refusals: int = 0
    aborted_buckets: int = 0


class Assimilator:
    def __init__(self, model: FrozenBaseLoRA, params: dict, cfg: ServerConfig, verifier: Verifier):
        self.model = model
        self.params = params
        self.cfg = cfg
        self.verifier = verifier
        self.cfg_sk = ec.generate_private_key(ec.SECP256R1())
        self.ta_registry: dict[int, ec.EllipticCurvePublicKey] = {}
        self.seq = 0
        self._adam: dict[int, tuple[np.ndarray, np.ndarray]] = {}

    @property
    def cfg_pk(self) -> ec.EllipticCurvePublicKey:
        return self.cfg_sk.public_key()

    def model_hash(self) -> bytes:
        h = hashlib.sha256()
        for k in sorted(self.params):
            h.update(self.params[k].tobytes())
        return h.digest()

    # ------------------------------------------------------------- planning
    def plan_round(self, by_shard: dict[int, list[int]]) -> RoundPlan:
        self.seq += 1
        mh = self.model_hash()
        rid = hashlib.sha256(b"round|" + self.seq.to_bytes(8, "little") + mh).digest()
        c = self.cfg
        shards, dev_shard, thr, deg = {}, {}, {}, {}
        costs = []
        n_c = 0
        for j, ids in by_shard.items():
            if len(ids) < c.min_bucket:
                continue
            dim = self.model.shard_dim(j)
            k = max(1, int(round(c.k_frac * dim)))
            idx = shared_rand_k(dim, k, rid, j)
            D = padded_dim(k)
            nb = max(1, len(ids) // c.bucket_size)
            buckets = assign_buckets(ids, nb, rid, j)
            n_max, n_min = max(map(len, buckets)), min(map(len, buckets))
            n_c = int(math.floor(c.gamma * n_max))
            t_min = sa.consistency_threshold(n_min, n_c)
            noise_div = max(1, t_min - n_c)  # noise survives even if n_C colluders add none
            sp = choose_scale(c.ring_bits, n_max, noise_div, c.clip, D, c.noise_multiplier)
            mu = (c.noise_multiplier * sp.delta2) ** 2
            shards[j] = ShardPlan(j, dim, idx, D, c.clip, sp.scale, sp.delta2, sp.delta1, mu, t_min, noise_div,
                                  c.ring_bits, buckets, c.local_steps, c.lr, c.batch)
            costs.append(skellam_cost_vector(sp.delta2, sp.delta1, mu))
            for b, members in enumerate(buckets):
                deg[(j, b)] = c.degree if (c.degree and c.degree < len(members) - 1) else None
                nbr = (deg[(j, b)] or (len(members) - 1))
                thr[(j, b)] = max(2, min(nbr, int(math.floor(nbr / 2)) + 1))
                for u in members:
                    dev_shard[u] = j
        cost = [max(col) for col in zip(*costs)] if costs else [0.0] * 17
        rc = RoundConfig(self.seq, rid, mh, tuple(to_micro(x) for x in cost))
        blob = rc.encode()
        return RoundPlan(self.seq, rid, mh, blob, sign_raw(self.cfg_sk, blob), shards, dev_shard, thr, deg, n_c)

    # ------------------------------------------------------------ execution
    def run_round(self, devices: dict[int, Device], rp: RoundPlan, rng: np.random.Generator,
                  p_drop: float = 0.0) -> RoundStats:
        st = RoundStats(rp.round_seq)
        new_params = dict(self.params)
        for j, sp in rp.shards.items():
            sums, sizes, ceilings = [], [], []
            for b, members in enumerate(sp.buckets):
                res = self._run_bucket(devices, rp, sp, b, members, rng, p_drop, st)
                if res is None:
                    st.aborted_buckets += 1
                    continue
                s, m = res
                sums.append(s)
                sizes.append(m)
                noise_std = math.sqrt(m * sp.mu_bucket / sp.noise_div) / sp.scale
                ceilings.append(norm_ceiling(m, sp.clip + math.sqrt(sp.D) / sp.scale, noise_std, sp.D))
            if not sums:
                continue
            try:
                mean_k, rejected = robust_mean(sums, sizes, ceilings, self.cfg.robust)
            except RuntimeError:  # every bucket failed the norm-ceiling test: skip this shard
                st.rejected_buckets[j] = list(range(len(sums)))
                st.participants[j] = 0
                continue
            st.rejected_buckets[j] = rejected
            st.participants[j] = sum(m for i, m in enumerate(sizes) if i not in rejected)
            full = np.zeros(sp.dim)
            full[sp.idx] = mean_k
            new_params = self.model.set_shard(new_params, j, self.model.get_shard(new_params, j) + self._server_step(j, full))
        self.params = new_params
        return st

    def _server_step(self, j: int, delta: np.ndarray) -> np.ndarray:
        if self.cfg.server_opt != "adam":
            return self.cfg.server_lr * delta
        b1, b2, tau = 0.9, 0.99, 1e-3  # FedAdam (Reddi et al. 2021)
        m, v = self._adam.get(j, (np.zeros_like(delta), np.zeros_like(delta)))
        m = b1 * m + (1 - b1) * delta
        v = b2 * v + (1 - b2) * delta**2
        self._adam[j] = (m, v)
        return self.cfg.server_lr * m / (np.sqrt(v) + tau)

    def _run_bucket(self, devices, rp: RoundPlan, sp: ShardPlan, b: int, members: list[int],
                    rng: np.random.Generator, p_drop: float, st: RoundStats):
        c = self.cfg
        bucket_rid = hashlib.sha256(rp.round_id + sp.shard_id.to_bytes(4, "little") + b.to_bytes(4, "little")).digest()
        params = sa.SecAggParams(bucket_rid, c.ring_bits, sp.D, rp.secagg_threshold[(sp.shard_id, b)],
                                 rp.secagg_degree[(sp.shard_id, b)], rp.max_corrupt, sp.t_min)
        server = sa.SecAggServer(params, self.verifier.identity_ok)
        clients = {u: devices[u].secagg_client(u, params, self.verifier.identity_ok) for u in members}
        try:
            adverts = server.receive_adverts([cl.advertise() for cl in clients.values()])
        except sa.SecAggAbort:
            return None
        st.attestation_failures += len(members) - len(adverts)
        alive = {u: clients[u] for u in adverts}
        alive = {u: cl for u, cl in alive.items() if rng.random() >= p_drop / 2}
        try:
            inboxes = server.receive_shares([cl.share_keys(adverts) for cl in alive.values()])
        except sa.SecAggAbort:
            return None
        masked = []
        for u, cl in list(alive.items()):
            if rng.random() < p_drop / 2:
                alive.pop(u)
                continue
            dev = devices[u]
            delta = dev.train_local(self.model, self.params, sp)
            y = dev.encode_update(rp.round_id, sp, delta)
            try:
                ev, receipt, rsig = dev.authorize(rp, sp.shard_id, u, y)
            except Exception:
                st.budget_refusals += 1
                alive.pop(u)
                continue
            if not self._admit(rp, sp, u, y, ev, receipt, rsig, cl.identity.signing_pk):
                st.refused_admission += 1
                alive.pop(u)
                continue
            try:
                masked.append(cl.masked_input(y, inboxes.get(u, {})))
            except sa.SecAggAbort:
                alive.pop(u)
        u3 = server.receive_masked(masked)
        try:
            cons = [alive[u].consistency(u3) for u in u3 if u in alive]
            sigs, idents = server.receive_consistency(cons)
            responses = [alive[u].unmask(u3, sigs, idents) for u in u3 if u in alive]
            total = server.finalize(responses)
        except sa.SecAggAbort:
            return None
        codec = RingCodec(c.ring_bits)
        rot = RandomizedHadamard(sp.k, rotation_seed(rp.round_id, sp.shard_id))
        bucket_sum = rot.inverse(codec.lift_signed(total).astype(np.float64) / sp.scale)
        return bucket_sum, len(u3)

    def _admit(self, rp, sp, u, y, ev, receipt, rsig, signing_pk) -> bool:
        payload = update_payload(rp.round_id, sp.shard_id, u, y)
        try:
            leaf = self.verifier.verify_evidence(ev, rp.round_id, payload)
            if leaf != signing_pk:
                return False
            verify_receipt(self.ta_registry[u], receipt, rsig, rp.round_seq, rp.round_id,
                           hashlib.sha256(payload).digest())
        except (AttestationError, ValueError, KeyError):
            return False
        return True

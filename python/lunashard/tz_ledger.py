"""Python twin of the TrustZone *privacy ledger* trusted application  (§9.4).

The C implementation lives in ``tee/ledger/ledger.c`` (pure logic, unit-tested
on the host) and ``tee/ta/lunashard_ta.c`` (OP-TEE glue: secure storage,
ECDSA-P256). Both use the byte formats defined here, so the Python server can
verify receipts produced by a real TA.

What the TA guarantees, even if the rich OS (Android/Linux) is fully
compromised:

1. *Authentic cost*: it only charges a round whose configuration (including the
   per-order RDP cost vector) is signed by the assimilator's config key.
2. *Anti-replay / one vote per round*: round_seq is strictly increasing;
   the last value lives in RPMB-backed secure storage, so rolling back the
   flash image does not reset it.
3. *Rényi filter*: it refuses once spent[alpha*] + cost[alpha*] > B. By
   Feldman & Zrnic (2021) the device's whole participation history is then
   (alpha*, B)-RDP regardless of how adaptively rounds were scheduled.
4. *Binding*: the receipt signs (round_seq, round_id, H(masked update)); the
   server accepts an update only with a matching receipt *and* matching
   guest-VM evidence, so neither the host nor the guest alone can forge one.

Wire formats (little-endian):

  RoundConfig (224 B): "LUNARCFG" | u32 version=1 | u32 n_orders=17 | u64 round_seq
                       | 32B round_id | 32B model_hash | 17 x u64 cost_micro
  Receipt     (104 B): "LUNARCPT" | u64 round_seq | 32B round_id | 32B update_hash
                       | u64 spent_micro[alpha*] | u64 budget_micro | u32 order_idx | u32 0
  Signatures: ECDSA-P256 over SHA-256, raw r||s (64 B) as in GlobalPlatform.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (Prehashed, decode_dss_signature,
                                                             encode_dss_signature)

from .dp import ORDERS

MICRO = 1_000_000
CFG_MAGIC = b"LUNARCFG"
RCPT_MAGIC = b"LUNARCPT"
N_ORDERS = len(ORDERS)
_CFG_FMT = "<8sIIQ32s32s" + "Q" * N_ORDERS
_RCPT_FMT = "<8sQ32s32sQQII"
CFG_SIZE = struct.calcsize(_CFG_FMT)
RCPT_SIZE = struct.calcsize(_RCPT_FMT)
assert CFG_SIZE == 224 and RCPT_SIZE == 104


def to_micro(x: float) -> int:
    """Round *up* so the ledger never under-charges."""
    import math
    return int(math.ceil(x * MICRO))


@dataclass(frozen=True)
class RoundConfig:
    round_seq: int
    round_id: bytes
    model_hash: bytes
    cost_micro: tuple[int, ...]

    def encode(self) -> bytes:
        return struct.pack(_CFG_FMT, CFG_MAGIC, 1, N_ORDERS, self.round_seq, self.round_id, self.model_hash,
                           *self.cost_micro)

    @staticmethod
    def decode(b: bytes) -> "RoundConfig":
        if len(b) != CFG_SIZE:
            raise ValueError("bad config size")
        magic, ver, n, seq, rid, mh, *cost = struct.unpack(_CFG_FMT, b)
        if magic != CFG_MAGIC or ver != 1 or n != N_ORDERS:
            raise ValueError("bad config header")
        return RoundConfig(seq, rid, mh, tuple(cost))


@dataclass(frozen=True)
class Receipt:
    round_seq: int
    round_id: bytes
    update_hash: bytes
    spent_micro: int
    budget_micro: int
    order_index: int

    def encode(self) -> bytes:
        return struct.pack(_RCPT_FMT, RCPT_MAGIC, self.round_seq, self.round_id, self.update_hash,
                           self.spent_micro, self.budget_micro, self.order_index, 0)

    @staticmethod
    def decode(b: bytes) -> "Receipt":
        magic, seq, rid, uh, spent, budget, idx, _ = struct.unpack(_RCPT_FMT, b)
        if magic != RCPT_MAGIC:
            raise ValueError("bad receipt")
        return Receipt(seq, rid, uh, spent, budget, idx)


def sign_raw(sk: ec.EllipticCurvePrivateKey, msg: bytes) -> bytes:
    der = sk.sign(hashlib.sha256(msg).digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(pk: ec.EllipticCurvePublicKey, sig: bytes, msg: bytes) -> bool:
    if len(sig) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pk.verify(der, hashlib.sha256(msg).digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


class LedgerRefused(Exception):
    pass


@dataclass
class LedgerTA:
    """State that the real TA keeps in RPMB-backed secure storage."""

    server_cfg_pk: ec.EllipticCurvePublicKey
    budget_micro: int
    order_index: int
    device_sk: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))
    last_seq: int = 0
    spent_micro: list[int] = field(default_factory=lambda: [0] * N_ORDERS)

    @property
    def device_pk(self) -> ec.EllipticCurvePublicKey:
        return self.device_sk.public_key()

    def charge(self, cfg_blob: bytes, cfg_sig: bytes, update_hash: bytes) -> tuple[bytes, bytes]:
        if not verify_raw(self.server_cfg_pk, cfg_sig, cfg_blob):
            raise LedgerRefused("config signature invalid")
        cfg = RoundConfig.decode(cfg_blob)
        if cfg.round_seq <= self.last_seq:
            raise LedgerRefused("replayed or stale round")
        i = self.order_index
        if cfg.cost_micro[i] == 0:
            raise LedgerRefused("zero-cost round (malformed config)")
        if self.spent_micro[i] + cfg.cost_micro[i] > self.budget_micro:
            raise LedgerRefused("privacy budget exhausted")
        # Commit state *before* releasing the receipt (crash-safe ordering).
        self.last_seq = cfg.round_seq
        self.spent_micro = [s + c for s, c in zip(self.spent_micro, cfg.cost_micro)]
        r = Receipt(cfg.round_seq, cfg.round_id, update_hash, self.spent_micro[i], self.budget_micro, i).encode()
        return r, sign_raw(self.device_sk, r)


def verify_receipt(device_pk: ec.EllipticCurvePublicKey, receipt: bytes, sig: bytes, round_seq: int,
                   round_id: bytes, update_hash: bytes) -> Receipt:
    if not verify_raw(device_pk, sig, receipt):
        raise ValueError("receipt signature invalid")
    r = Receipt.decode(receipt)
    if (r.round_seq, r.round_id, r.update_hash) != (round_seq, round_id, update_hash):
        raise ValueError("receipt does not bind this update")
    if r.spent_micro > r.budget_micro:
        raise ValueError("ledger over budget")
    return r

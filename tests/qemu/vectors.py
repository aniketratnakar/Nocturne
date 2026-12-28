#!/usr/bin/env python3
"""Inputs and receipt checks for the ledger TA test (see tests/qemu/README.md).

  vectors.py gen DIR      write server key, signed round configs and update hash
  vectors.py verify DIR   check the receipts the TA produced
"""
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from nocturne import tz_ledger as tl

ORDER = 2
BUDGET = 12_000
UPDATE_HASH = hashlib.sha256(b"nocturne qemu update").digest()
# name -> (round_seq, cost at every order)
ROUNDS = {"r1": (1, 4_000), "r2": (2, 1_000), "r3": (3, 4_000), "r4_over": (4, 5_000), "r5_exact": (5, 4_000)}
# receipts expected from the guest -> cumulative spend
EXPECTED = {"r1": 4_000, "r3": 8_000, "r5_exact": 12_000}


def config(name: str) -> tl.RoundConfig:
    seq, cost = ROUNDS[name]
    return tl.RoundConfig(seq, hashlib.sha256(name.encode()).digest(), bytes(32), (cost,) * tl.N_ORDERS)


def raw_public(key: ec.EllipticCurvePrivateKey) -> bytes:
    n = key.public_key().public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def gen(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    server, stranger = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    (d / "server_pub.bin").write_bytes(raw_public(server))
    (d / "update.sha256").write_bytes(UPDATE_HASH)
    for name in ROUNDS:
        blob = config(name).encode()
        (d / f"{name}.cfg").write_bytes(blob)
        (d / f"{name}.sig").write_bytes(tl.sign_raw(server, blob))
    blob = config("r1").encode()
    (d / "stranger.sig").write_bytes(tl.sign_raw(stranger, blob))
    (d / "tampered.cfg").write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    (d / "params").write_text(f"ORDER={ORDER}\nBUDGET={BUDGET}\n")


def verify(d: Path) -> None:
    pub = (d / "device_pub.bin").read_bytes()
    assert len(pub) == 64, "device public key must be 64 bytes"
    pk = ec.EllipticCurvePublicNumbers(int.from_bytes(pub[:32], "big"), int.from_bytes(pub[32:], "big"),
                                       ec.SECP256R1()).public_key()
    for name, spent in EXPECTED.items():
        out = (d / f"{name}.receipt").read_bytes()
        cfg = config(name)
        r = tl.verify_receipt(pk, out[:tl.RCPT_SIZE], out[tl.RCPT_SIZE:], cfg.round_seq, cfg.round_id, UPDATE_HASH)
        assert (r.spent_micro, r.budget_micro, r.order_index) == (spent, BUDGET, ORDER), f"{name}: {r}"
        print(f"receipt {name}: signature and contents OK")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("gen", "verify"):
        sys.exit(__doc__)
    {"gen": gen, "verify": verify}[sys.argv[1]](Path(sys.argv[2]))

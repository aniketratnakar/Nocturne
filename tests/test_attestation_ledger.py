import hashlib
import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from lunashard import attestation as at
from lunashard import tz_ledger as tl
from lunashard.secagg import Identity

ROOT = os.path.join(os.path.dirname(__file__), "..")


@pytest.fixture(scope="module")
def world():
    mfr = at.Manufacturer()
    comps = at.lunashard_boot_chain()
    return mfr, comps, at.Verifier([mfr.pk], at.reference_for(comps))


def test_good_device_verifies(world):
    mfr, comps, ver = world
    dev = at.DiceDevice(os.urandom(32), mfr, comps)
    ev = dev.evidence(b"n" * 32, b"payload")
    assert ver.verify_evidence(ev, b"n" * 32, b"payload") == dev.chain.leaf_pk


def test_keys_are_deterministic_per_device_and_code(world):
    mfr, comps, _ = world
    uds = os.urandom(32)
    a = at.DiceDevice(uds, mfr, comps)
    b = at.DiceDevice(uds, mfr, comps)
    c = at.DiceDevice(uds, mfr, at.lunashard_boot_chain(tamper="pkvm"))
    assert a.chain.leaf_pk == b.chain.leaf_pk
    assert a.chain.leaf_pk != c.chain.leaf_pk
    assert a.sealing_key(b"x") == b.sealing_key(b"x")


def test_sealing_survives_signed_update_but_not_foreign_code(world):
    mfr, comps, _ = world
    uds = os.urandom(32)
    base = at.DiceDevice(uds, mfr, comps)
    upd = at.DiceDevice(uds, mfr, at.lunashard_boot_chain(trainer_code=b"lunashard-trainer v0.2"))
    foreign = [at.Component(c.name, c.code, c.config, b"attacker" if c.name == "lunashard-trainer" else c.authority)
               for c in comps]
    assert base.sealing_key(b"s") == upd.sealing_key(b"s")
    assert base.sealing_key(b"s") != at.DiceDevice(uds, mfr, foreign).sealing_key(b"s")


@pytest.mark.parametrize("layer", ["tf-a-bl2", "bl31+optee", "pkvm", "pvmfw", "guest-kernel", "lunashard-trainer"])
def test_tampered_layer_rejected(world, layer):
    mfr, comps, ver = world
    dev = at.DiceDevice(os.urandom(32), mfr, at.lunashard_boot_chain(tamper=layer))
    with pytest.raises(at.AttestationError):
        ver.verify_chain(dev.chain)


def test_debug_mode_unknown_ca_revoked_and_stale_nonce(world):
    mfr, comps, ver = world
    with pytest.raises(at.AttestationError):
        ver.verify_chain(at.DiceDevice(os.urandom(32), mfr, comps, mode=at.MODE_DEBUG).chain)
    with pytest.raises(at.AttestationError):
        ver.verify_chain(at.DiceDevice(os.urandom(32), at.Manufacturer(), comps).chain)
    dev = at.DiceDevice(os.urandom(32), mfr, comps)
    ver2 = at.Verifier([mfr.pk], at.reference_for(comps), revoked=[dev.device_id_pk])
    with pytest.raises(at.AttestationError):
        ver2.verify_chain(dev.chain)
    ev = dev.evidence(b"old", b"p")
    with pytest.raises(at.AttestationError):
        ver.verify_evidence(ev, b"new", b"p")
    with pytest.raises(at.AttestationError):
        ver.verify_evidence(dev.evidence(b"n", b"p"), b"n", b"q")


def test_identity_adapter(world):
    mfr, comps, ver = world
    dev = at.DiceDevice(os.urandom(32), mfr, comps)
    good = Identity(dev.chain.leaf_pk, dev.chain)
    other = at.DiceDevice(os.urandom(32), mfr, comps)
    assert ver.identity_ok(1, good)
    assert not ver.identity_ok(1, Identity(other.chain.leaf_pk, dev.chain))


# ------------------------------------------------------------------ ledger
def _cfg(seq, cost=1000, rid=None):
    return tl.RoundConfig(seq, rid or hashlib.sha256(bytes([seq])).digest(), b"\x11" * 32,
                          tuple(cost * (i + 1) for i in range(tl.N_ORDERS)))


def test_ledger_flow():
    srv = ec.generate_private_key(ec.SECP256R1())
    ta = tl.LedgerTA(srv.public_key(), budget_micro=10_000, order_index=2)
    uh = b"\x5a" * 32
    for seq in (1, 2, 7):
        blob = _cfg(seq).encode()
        r, s = ta.charge(blob, tl.sign_raw(srv, blob), uh)
        rec = tl.verify_receipt(ta.device_pk, r, s, seq, _cfg(seq).round_id, uh)
        assert rec.spent_micro == 3000 * [1, 2, 7].index(seq) + 3000
    blob = _cfg(8).encode()
    with pytest.raises(tl.LedgerRefused, match="budget"):
        ta.charge(blob, tl.sign_raw(srv, blob), uh)
    blob = _cfg(7).encode()
    with pytest.raises(tl.LedgerRefused, match="replay"):
        ta.charge(blob, tl.sign_raw(srv, blob), uh)
    evil = ec.generate_private_key(ec.SECP256R1())
    blob = _cfg(9).encode()
    with pytest.raises(tl.LedgerRefused, match="signature"):
        ta.charge(blob, tl.sign_raw(evil, blob), uh)


def test_receipt_binding():
    srv = ec.generate_private_key(ec.SECP256R1())
    ta = tl.LedgerTA(srv.public_key(), 10**9, 0)
    blob = _cfg(1).encode()
    r, s = ta.charge(blob, tl.sign_raw(srv, blob), b"\x01" * 32)
    with pytest.raises(ValueError):
        tl.verify_receipt(ta.device_pk, r, s, 1, _cfg(1).round_id, b"\x02" * 32)
    with pytest.raises(ValueError):
        tl.verify_receipt(ec.generate_private_key(ec.SECP256R1()).public_key(), r, s, 1, _cfg(1).round_id, b"\x01" * 32)


@pytest.mark.skipif(shutil.which("cc") is None, reason="no C compiler")
def test_c_ledger_matches_python(tmp_path):
    """The TA's portable core and the Python twin produce identical receipts."""
    exe = tmp_path / "ledger_cli"
    src = os.path.join(ROOT, "tee", "ledger")
    subprocess.run(["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", str(exe),
                    os.path.join(src, "ledger.c"), os.path.join(src, "ledger_cli.c")], check=True)
    uh = hashlib.sha256(b"update").digest()
    cfgs = [_cfg(1), _cfg(2), _cfg(2), _cfg(5), _cfg(6), _cfg(9)]
    out = subprocess.run([str(exe), "2", "12000", uh.hex()] + [c.encode().hex() for c in cfgs],
                         check=True, capture_output=True, text=True).stdout.split("\n")
    srv = ec.generate_private_key(ec.SECP256R1())
    ta = tl.LedgerTA(srv.public_key(), 12000, 2)
    for line, c in zip(out, cfgs):
        blob = c.encode()
        try:
            r, _ = ta.charge(blob, tl.sign_raw(srv, blob), uh)
            assert line == "OK " + r.hex()
        except tl.LedgerRefused:
            assert line.startswith("ERR")

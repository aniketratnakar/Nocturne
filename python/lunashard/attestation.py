"""Layered device identity (DICE) and remote attestation  (whitepaper §9).

Boot chain on a Lunashard client (Armv8-A/Armv9-A phone or SBC):

    BootROM --(UDS)--> TF-A BL2 --> BL31 (EL3 monitor) + OP-TEE (S-EL1)
            --> host bootloader --> pKVM hypervisor (EL2) --> pvmfw
            --> guest kernel + dm-verity root hash --> lunashard-trainer

Each layer L measures layer L+1 *before* handing over control and derives

    CDI_attest[L+1] = HKDF(CDI_attest[L], salt = H(meas || H(config) || authority || mode), "CDI_Attest")
    CDI_seal[L+1]   = HKDF(CDI_seal[L],   salt = H(authority || mode),                  "CDI_Seal")
    (sk, pk)[L+1]   = Ed25519.from_seed(HKDF(CDI_attest[L+1], "Key Pair"))

and issues  cert[L+1] = Sign_{sk[L]}(pk[L+1], meas, H(config), authority, mode).
Layer L then erases CDI[L] and sk[L]. Consequences:

* A modified layer gets a different CDI -> different key -> the verifier
  sees an unexpected measurement *and* the old keys are unobtainable.
* CDI_seal depends on the signing authority, not the exact hash, so sealed
  state (error-feedback residual, local stats) survives signed updates but
  not foreign code.
* The root, UDS, never leaves the BootROM / fuse block; the manufacturer
  endorses only DeviceID = pk[0].

This module simulates the chain with real Ed25519/HKDF. Production encodes
certificates as the Android/Open-DICE CBOR "DICE chain"; the verification
logic is identical.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MODE_NOT_CONFIGURED = 0
MODE_NORMAL = 1
MODE_DEBUG = 2
MODE_RECOVERY = 3

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _hkdf(ikm: bytes, salt: Optional[bytes], info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _pk(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(_RAW, _RAW_PUB)


def _key_from_cdi(cdi: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_hkdf(cdi, None, b"Key Pair"))


@dataclass(frozen=True)
class Component:
    name: str
    code: bytes
    config: bytes = b""
    authority: bytes = b""  # public key (or hash) of whoever signed this image

    @property
    def measurement(self) -> bytes:
        return H(self.code)

    @property
    def config_hash(self) -> bytes:
        return H(self.config)

    @property
    def authority_hash(self) -> bytes:
        return H(self.authority)


@dataclass(frozen=True)
class DiceCert:
    issuer_pk: bytes
    subject_pk: bytes
    component: str
    measurement: bytes
    config_hash: bytes
    authority_hash: bytes
    mode: int
    sig: bytes = b""

    def tbs(self) -> bytes:
        name = self.component.encode()
        return (b"lunashard/dice-cert/v1|" + self.issuer_pk + self.subject_pk + struct.pack(">H", len(name)) + name
                + self.measurement + self.config_hash + self.authority_hash + bytes([self.mode]))


@dataclass(frozen=True)
class Endorsement:
    """Manufacturer CA's signature over a DeviceID public key (done at the factory)."""

    ca_pk: bytes
    device_id_pk: bytes
    sig: bytes

    def tbs(self) -> bytes:
        return b"lunashard/endorsement/v1|" + self.ca_pk + self.device_id_pk


@dataclass(frozen=True)
class DiceChain:
    endorsement: Endorsement
    certs: tuple[DiceCert, ...]

    @property
    def leaf_pk(self) -> bytes:
        return self.certs[-1].subject_pk if self.certs else self.endorsement.device_id_pk


@dataclass(frozen=True)
class Evidence:
    chain: DiceChain
    nonce: bytes
    payload_hash: bytes
    sig: bytes

    @staticmethod
    def tbs(nonce: bytes, payload_hash: bytes) -> bytes:
        return b"lunashard/evidence/v1|" + nonce + payload_hash


class Manufacturer:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self.pk = _pk(self._sk)

    def endorse(self, device_id_pk: bytes) -> Endorsement:
        e = Endorsement(self.pk, device_id_pk, b"")
        return Endorsement(self.pk, device_id_pk, self._sk.sign(e.tbs()))


class DiceDevice:
    """Simulates the boot of one device. Only the final layer's secrets are kept."""

    def __init__(self, uds: bytes, manufacturer: Manufacturer, components: Iterable[Component], mode: int = MODE_NORMAL):
        if len(uds) != 32:
            raise ValueError("UDS must be 32 bytes")
        dev_sk = _key_from_cdi(_hkdf(uds, None, b"DeviceID"))
        self.device_id_pk = _pk(dev_sk)
        endorsement = manufacturer.endorse(self.device_id_pk)
        cdi_a, cdi_s = uds, _hkdf(uds, None, b"Seal root")
        issuer_sk = dev_sk
        certs = []
        for comp in components:
            salt_a = H(comp.measurement + comp.config_hash + comp.authority_hash + bytes([mode]))
            salt_s = H(comp.authority_hash + bytes([mode]))
            cdi_a = _hkdf(cdi_a, salt_a, b"CDI_Attest")
            cdi_s = _hkdf(cdi_s, salt_s, b"CDI_Seal")
            subj_sk = _key_from_cdi(cdi_a)
            c = DiceCert(_pk(issuer_sk), _pk(subj_sk), comp.name, comp.measurement, comp.config_hash,
                         comp.authority_hash, mode)
            certs.append(DiceCert(**{**c.__dict__, "sig": issuer_sk.sign(c.tbs())}))
            issuer_sk = subj_sk  # previous layer's key is now "erased"
        self._leaf_sk = issuer_sk
        self.sealing_cdi = cdi_s
        self.chain = DiceChain(endorsement, tuple(certs))

    @property
    def leaf_key(self) -> Ed25519PrivateKey:
        return self._leaf_sk

    def evidence(self, nonce: bytes, payload: bytes) -> Evidence:
        ph = H(payload)
        return Evidence(self.chain, nonce, ph, self._leaf_sk.sign(Evidence.tbs(nonce, ph)))

    def sealing_key(self, label: bytes) -> bytes:
        return _hkdf(self.sealing_cdi, None, b"lunashard/seal|" + label)


class AttestationError(Exception):
    pass


def _ver(pk: bytes, sig: bytes, msg: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
    except (InvalidSignature, ValueError) as e:
        raise AttestationError("bad signature") from e


@dataclass
class ReferenceValues:
    """Appraisal policy: which component, in which order, with which measurements."""

    layers: list[str]
    allowed: dict[str, set[bytes]]                      # name -> allowed measurements
    allowed_config: dict[str, set[bytes]] = field(default_factory=dict)
    require_mode: int = MODE_NORMAL


class Verifier:
    def __init__(self, ca_pks: Iterable[bytes], policy: ReferenceValues, revoked: Iterable[bytes] = ()):
        self.ca_pks = set(ca_pks)
        self.policy = policy
        self.revoked = set(revoked)
        self._cache: dict[bytes, bytes] = {}

    def verify_chain(self, chain: DiceChain) -> bytes:
        key = H(repr(chain).encode())
        if key in self._cache:
            return self._cache[key]
        e = chain.endorsement
        if e.ca_pk not in self.ca_pks:
            raise AttestationError("unknown manufacturer CA")
        _ver(e.ca_pk, e.sig, e.tbs())
        if e.device_id_pk in self.revoked:
            raise AttestationError("device revoked")
        if [c.component for c in chain.certs] != self.policy.layers:
            raise AttestationError("unexpected boot chain shape")
        issuer = e.device_id_pk
        for c in chain.certs:
            if c.issuer_pk != issuer:
                raise AttestationError(f"broken chain at {c.component}")
            _ver(issuer, c.sig, c.tbs())
            if c.mode != self.policy.require_mode:
                raise AttestationError(f"{c.component} booted in mode {c.mode}")
            if c.measurement not in self.policy.allowed.get(c.component, set()):
                raise AttestationError(f"{c.component} measurement not in reference values")
            allowed_cfg = self.policy.allowed_config.get(c.component)
            if allowed_cfg is not None and c.config_hash not in allowed_cfg:
                raise AttestationError(f"{c.component} configuration not allowed")
            issuer = c.subject_pk
        self._cache[key] = issuer
        return issuer

    def verify_evidence(self, ev: Evidence, expected_nonce: bytes, payload: bytes) -> bytes:
        if ev.nonce != expected_nonce:
            raise AttestationError("stale nonce")
        if ev.payload_hash != H(payload):
            raise AttestationError("payload mismatch")
        leaf = self.verify_chain(ev.chain)
        _ver(leaf, ev.sig, Evidence.tbs(ev.nonce, ev.payload_hash))
        return leaf

    def identity_ok(self, uid: int, identity) -> bool:
        """Adapter for secagg.IdentityVerifier: identity.evidence is a DiceChain."""
        try:
            return isinstance(identity.evidence, DiceChain) and self.verify_chain(identity.evidence) == identity.signing_pk
        except AttestationError:
            return False


def lunashard_boot_chain(trainer_code: bytes = b"lunashard-trainer v0.1", verity_root: bytes = b"\x00" * 32,
                        tamper: Optional[str] = None) -> list[Component]:
    """The reference boot chain used in tests and the simulation."""
    auth = b"lunashard-release-key"
    comps = [
        Component("tf-a-bl2", b"TF-A BL2 v2.12", authority=b"soc-vendor"),
        Component("bl31+optee", b"BL31 v2.12 + OP-TEE 4.x + lunashard-ledger TA", authority=b"soc-vendor"),
        Component("pkvm", b"Linux pKVM hypervisor (EL2)", authority=b"oem"),
        Component("pvmfw", b"pvmfw protected-VM firmware", authority=b"oem"),
        Component("guest-kernel", b"guest kernel 6.x", config=b"dm-verity root=" + verity_root.hex().encode(), authority=auth),
        Component("lunashard-trainer", trainer_code, authority=auth),
    ]
    if tamper:
        comps = [Component(c.name, c.code + b" [patched]", c.config, c.authority) if c.name == tamper else c for c in comps]
    return comps


def reference_for(components: list[Component]) -> ReferenceValues:
    return ReferenceValues(
        layers=[c.name for c in components],
        allowed={c.name: {c.measurement} for c in components},
        allowed_config={c.name: {c.config_hash} for c in components},
    )

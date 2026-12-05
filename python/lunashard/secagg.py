"""Dropout-robust secure aggregation with attested identities  (whitepaper §6).

Protocol: Bonawitz et al. (CCS 2017) with the sparse neighbour graph of
SecAgg+ (Bell et al., CCS 2020) and a global signature-based consistency check.
Every message that carries keys is signed by the device's *attested* leaf key
(DICE, attestation.py), which removes the Sybil problem: a malicious server
cannot invent clients to break the threshold assumptions.

Rounds (u = client, N(u) = neighbours, t = Shamir threshold, all mod R = 2^b):

  0  AdvertiseKeys  u -> S : (c_u^PK, s_u^PK, identity_u, sig_u)
  1  ShareKeys      u -> S : { Enc_{K(c_u,c_v)}( u, v, [s_u^SK]_v, [b_u]_v ) }_{v in N(u)}
  2  MaskedInput    u -> S : y_u = x_u + PRG(b_u) + sum_{v in N(u) cap U2} sgn(u,v) PRG(s_uv)
  3  Consistency    u -> S : Sig_u(round, U3)            (S forwards all signatures)
  4  Unmask         u -> S : [b_v]_u  for v in U3,  [s_v^SK]_u for v in U2 \\ U3

with s_uv = HKDF(X25519(s_u^SK, s_v^PK)) and sgn(u,v) = +1 if u < v else -1, so
pairwise masks cancel in the sum. The server reconstructs b_v for survivors and
s_v^SK for dropped clients and outputs  sum_{u in U3} x_u  (mod R).

Security invariants enforced client-side (see §6.4 for the proofs):
  * never reveal both [b_v] and [s_v^SK] for the same v;
  * reveal nothing unless >= T_cons valid signatures on one identical U3, where
    T_cons = floor((|U2| + n_C)/2) + 1  (two conflicting views would need a
    common honest signer);
  * reveal nothing unless |U3 cap N(u)| >= t (u's input stays masked by honest
    neighbours).
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass, field
from typing import Callable, Optional

import numpy as np
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import shamir
from .fixedpoint import RingCodec
from .prg import prg_generator, prg_ring

_RAW = serialization.Encoding.Raw
_RAW_PRIV = serialization.PrivateFormat.Raw
_RAW_PUB = serialization.PublicFormat.Raw
_NOENC = serialization.NoEncryption()
_SHARE_LEN = 66  # ceil(521 / 8)


class SecAggAbort(Exception):
    """Raised by an honest client when a safety check fails."""


# ------------------------------------------------------------------ parameters
@dataclass(frozen=True)
class SecAggParams:
    round_id: bytes          # 32-byte public round identifier / seed
    ring_bits: int
    dim: int
    threshold: int           # t: Shamir threshold within a neighbourhood
    degree: Optional[int]    # k: neighbours per client (None = complete graph)
    max_corrupt: int = 0     # n_C: assumed bound on colluding clients (for T_cons)
    min_survivors: int = 0   # refuse to unmask if |U3| is smaller (DP noise is calibrated to it)


def neighbor_graph(ids: list[int], degree: Optional[int], seed: bytes) -> dict[int, frozenset[int]]:
    """Public neighbour graph: complete, or a Harary-style circulant on a random order.

    The circulant on a uniformly random permutation is k-regular, symmetric and
    k-connected; randomisation makes the neighbourhood of any fixed client a
    uniform k-subset in distribution, which is what the SecAgg+ analysis uses.
    """
    ids = sorted(ids)
    n = len(ids)
    if degree is None or degree >= n - 1:
        return {u: frozenset(v for v in ids if v != u) for u in ids}
    if degree % 2:
        degree += 1
    order = [ids[i] for i in prg_generator(seed, b"secagg-graph").permutation(n)]
    pos = {u: i for i, u in enumerate(order)}
    nbrs = {}
    for u in ids:
        p = pos[u]
        nbrs[u] = frozenset(order[(p + j) % n] for j in range(-degree // 2, degree // 2 + 1) if j != 0)
    return nbrs


def consistency_threshold(n2: int, max_corrupt: int) -> int:
    return (n2 + max_corrupt) // 2 + 1


# -------------------------------------------------------------------- messages
@dataclass
class Identity:
    """Attested identity: Ed25519 signing key + opaque evidence for the verifier."""

    signing_pk: bytes
    evidence: object = None


@dataclass
class AdvertiseKeys:
    uid: int
    c_pk: bytes
    s_pk: bytes
    identity: Identity
    sig: bytes


@dataclass
class ShareKeysMsg:
    uid: int
    ciphertexts: dict[int, bytes]


@dataclass
class MaskedInput:
    uid: int
    y: np.ndarray


@dataclass
class ConsistencySig:
    uid: int
    sig: bytes


@dataclass
class UnmaskResponse:
    uid: int
    b_shares: dict[int, int]
    s_shares: dict[int, int]


def _advert_bytes(round_id: bytes, uid: int, c_pk: bytes, s_pk: bytes) -> bytes:
    return b"lunashard/secagg/advert|" + round_id + struct.pack(">I", uid) + c_pk + s_pk


def _u3_bytes(round_id: bytes, u3: list[int]) -> bytes:
    return b"lunashard/secagg/u3|" + round_id + b"".join(struct.pack(">I", v) for v in sorted(u3))


def _kdf(secret: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


def _verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


IdentityVerifier = Callable[[int, Identity], bool]


# ---------------------------------------------------------------------- client
class SecAggClient:
    def __init__(self, uid: int, params: SecAggParams, signing_key: Ed25519PrivateKey,
                 identity: Identity, identity_verifier: Optional[IdentityVerifier] = None):
        if uid <= 0:
            raise ValueError("uids are Shamir x-coordinates and must be positive")
        self.uid = uid
        self.p = params
        self.codec = RingCodec(params.ring_bits)
        self._sk = signing_key
        self.identity = identity
        self._verify_identity = identity_verifier or (lambda uid, ident: True)
        self._c = X25519PrivateKey.generate()
        self._s = X25519PrivateKey.generate()
        self._b = secrets.token_bytes(32)
        self._peers: dict[int, AdvertiseKeys] = {}
        self._u1: set[int] = set()
        self._nbrs: frozenset[int] = frozenset()
        self._received: dict[int, tuple[int, int]] = {}  # v -> (share of s_v, share of b_v)
        self._u2: set[int] = set()
        self._revealed_b: set[int] = set()
        self._revealed_s: set[int] = set()
        self._signed_u3: Optional[tuple[int, ...]] = None

    # round 0
    def advertise(self) -> AdvertiseKeys:
        c_pk = self._c.public_key().public_bytes(_RAW, _RAW_PUB)
        s_pk = self._s.public_key().public_bytes(_RAW, _RAW_PUB)
        sig = self._sk.sign(_advert_bytes(self.p.round_id, self.uid, c_pk, s_pk))
        return AdvertiseKeys(self.uid, c_pk, s_pk, self.identity, sig)

    def _enc_key(self, v: int) -> bytes:
        peer = X25519PublicKey.from_public_bytes(self._peers[v].c_pk)
        lo, hi = sorted((self.uid, v))
        return _kdf(self._c.exchange(peer), b"lunashard/secagg/enc|" + self.p.round_id + struct.pack(">II", lo, hi))

    # round 1
    def share_keys(self, adverts: dict[int, AdvertiseKeys]) -> ShareKeysMsg:
        graph = neighbor_graph(list(adverts), self.p.degree, self.p.round_id)
        if self.uid not in graph:
            raise SecAggAbort("not in U1")
        self._nbrs = graph[self.uid]
        self._u1 = set(adverts)
        for v in self._nbrs:
            a = adverts[v]
            if a.uid != v or not self._verify_identity(v, a.identity):
                raise SecAggAbort(f"identity of {v} failed attestation")
            if not _verify(a.identity.signing_pk, a.sig, _advert_bytes(self.p.round_id, v, a.c_pk, a.s_pk)):
                raise SecAggAbort(f"bad key signature from {v}")
            if a.c_pk == a.s_pk:
                raise SecAggAbort("reused key")
            self._peers[v] = a
        if len(self._nbrs) < self.p.threshold:
            raise SecAggAbort("fewer neighbours than threshold")
        s_int = shamir.bytes_to_int(self._s.private_bytes(_RAW, _RAW_PRIV, _NOENC))
        b_int = shamir.bytes_to_int(self._b)
        xs = sorted(self._nbrs)
        s_sh = shamir.split(s_int, xs, self.p.threshold)
        b_sh = shamir.split(b_int, xs, self.p.threshold)
        cts = {}
        for v in xs:
            pt = struct.pack(">II", self.uid, v) + shamir.int_to_bytes(s_sh[v], _SHARE_LEN) + shamir.int_to_bytes(b_sh[v], _SHARE_LEN)
            nonce = secrets.token_bytes(12)
            aad = self.p.round_id + struct.pack(">II", self.uid, v)
            cts[v] = nonce + AESGCM(self._enc_key(v)).encrypt(nonce, pt, aad)
        return ShareKeysMsg(self.uid, cts)

    def _pair_mask(self, v: int) -> np.ndarray:
        peer = X25519PublicKey.from_public_bytes(self._peers[v].s_pk)
        lo, hi = sorted((self.uid, v))
        seed = _kdf(self._s.exchange(peer), b"lunashard/secagg/mask|" + self.p.round_id + struct.pack(">II", lo, hi))
        return prg_ring(seed, self.p.dim, self.p.ring_bits, domain=b"pair")

    # round 2
    def masked_input(self, x: np.ndarray, inbox: dict[int, bytes]) -> MaskedInput:
        if x.shape != (self.p.dim,) or x.dtype != np.uint64:
            raise ValueError("input must be a uint64 ring vector of length dim")
        for v, ct in inbox.items():
            if v not in self._nbrs:
                raise SecAggAbort(f"share from non-neighbour {v}")
            nonce, body = ct[:12], ct[12:]
            aad = self.p.round_id + struct.pack(">II", v, self.uid)
            try:
                pt = AESGCM(self._enc_key(v)).decrypt(nonce, body, aad)
            except InvalidTag as e:
                raise SecAggAbort(f"tampered share from {v}") from e
            src, dst = struct.unpack(">II", pt[:8])
            if (src, dst) != (v, self.uid):
                raise SecAggAbort("misrouted share")
            s_share = int.from_bytes(pt[8:8 + _SHARE_LEN], "big")
            b_share = int.from_bytes(pt[8 + _SHARE_LEN:], "big")
            self._received[v] = (s_share, b_share)
        self._u2 = set(inbox) | {self.uid}
        if len(self._u2 & self._nbrs) < self.p.threshold:
            raise SecAggAbort("too few neighbours survived ShareKeys")
        y = self.codec.add(x, prg_ring(self._b, self.p.dim, self.p.ring_bits, domain=b"self"))
        for v in sorted(self._u2 & self._nbrs):
            m = self._pair_mask(v)
            y = self.codec.add(y, m) if self.uid < v else self.codec.sub(y, m)
        return MaskedInput(self.uid, y)

    # round 3
    def consistency(self, u3: list[int]) -> ConsistencySig:
        if self._signed_u3 is not None and self._signed_u3 != tuple(sorted(u3)):
            raise SecAggAbort("server presented two different U3 views")
        if self.uid not in u3 or not set(u3) <= self._u1:
            raise SecAggAbort("malformed U3")
        self._signed_u3 = tuple(sorted(u3))
        return ConsistencySig(self.uid, self._sk.sign(_u3_bytes(self.p.round_id, u3)))

    # round 4
    def unmask(self, u3: list[int], sigs: dict[int, bytes], signing_keys: dict[int, Identity]) -> UnmaskResponse:
        if self._signed_u3 != tuple(sorted(u3)):
            raise SecAggAbort("U3 differs from the one we signed")
        if not (self._u2 & self._nbrs) <= set(signing_keys):
            raise SecAggAbort("server hid identities of U2 members we know")
        msg = _u3_bytes(self.p.round_id, u3)
        valid = 0
        for v, sig in sigs.items():
            ident = signing_keys.get(v)
            if v in u3 and ident is not None and self._verify_identity(v, ident) and _verify(ident.signing_pk, sig, msg):
                valid += 1
        need = consistency_threshold(len(self._u2_global_hint(signing_keys)), self.p.max_corrupt)
        if valid < need:
            raise SecAggAbort(f"only {valid} valid consistency signatures, need {need}")
        u3s = set(u3)
        if len(u3s) < self.p.min_survivors:
            raise SecAggAbort("fewer survivors than the DP noise was calibrated for")
        if len(u3s & self._nbrs) < self.p.threshold:
            raise SecAggAbort("too few surviving neighbours; refusing to unmask")
        b_out, s_out = {}, {}
        for v, (s_share, b_share) in self._received.items():
            if v in u3s:
                if v in self._revealed_s:
                    raise SecAggAbort("invariant: would reveal b after s")
                b_out[v] = b_share
                self._revealed_b.add(v)
            else:
                if v in self._revealed_b:
                    raise SecAggAbort("invariant: would reveal s after b")
                s_out[v] = s_share
                self._revealed_s.add(v)
        return UnmaskResponse(self.uid, b_out, s_out)

    @staticmethod
    def _u2_global_hint(signing_keys: dict[int, Identity]) -> set[int]:
        # The server forwards the identities of all of U2 together with the
        # signatures; their count is the |U2| used in T_cons. Inflating it only
        # raises the threshold (harmless); deflating it requires dropping
        # attested identities that honest neighbours already know.
        return set(signing_keys)


# ---------------------------------------------------------------------- server
class SecAggServer:
    def __init__(self, params: SecAggParams, identity_verifier: Optional[IdentityVerifier] = None):
        self.p = params
        self.codec = RingCodec(params.ring_bits)
        self._verify_identity = identity_verifier or (lambda uid, ident: True)
        self.adverts: dict[int, AdvertiseKeys] = {}
        self.graph: dict[int, frozenset[int]] = {}
        self.inboxes: dict[int, dict[int, bytes]] = {}
        self.u2: set[int] = set()
        self.masked: dict[int, np.ndarray] = {}
        self.u3: list[int] = []
        self.sigs: dict[int, bytes] = {}

    def receive_adverts(self, msgs: list[AdvertiseKeys]) -> dict[int, AdvertiseKeys]:
        for m in msgs:
            if self._verify_identity(m.uid, m.identity) and _verify(
                m.identity.signing_pk, m.sig, _advert_bytes(self.p.round_id, m.uid, m.c_pk, m.s_pk)
            ):
                self.adverts[m.uid] = m
        if len(self.adverts) < self.p.threshold + 1:
            raise SecAggAbort("too few clients in U1")
        self.graph = neighbor_graph(list(self.adverts), self.p.degree, self.p.round_id)
        return dict(self.adverts)

    def receive_shares(self, msgs: list[ShareKeysMsg]) -> dict[int, dict[int, bytes]]:
        for m in msgs:
            self.u2.add(m.uid)
            for v, ct in m.ciphertexts.items():
                self.inboxes.setdefault(v, {})[m.uid] = ct
        return {v: box for v, box in self.inboxes.items() if v in self.u2}

    def receive_masked(self, msgs: list[MaskedInput]) -> list[int]:
        for m in msgs:
            if m.uid in self.u2:
                self.masked[m.uid] = m.y
        self.u3 = sorted(self.masked)
        return list(self.u3)

    def receive_consistency(self, msgs: list[ConsistencySig]) -> tuple[dict[int, bytes], dict[int, Identity]]:
        for m in msgs:
            self.sigs[m.uid] = m.sig
        idents = {u: self.adverts[u].identity for u in self.u2}
        return dict(self.sigs), idents

    def finalize(self, responses: list[UnmaskResponse]) -> np.ndarray:
        b_shares: dict[int, dict[int, int]] = {}
        s_shares: dict[int, dict[int, int]] = {}
        for r in responses:
            for v, sh in r.b_shares.items():
                b_shares.setdefault(v, {})[r.uid] = sh
            for v, sh in r.s_shares.items():
                s_shares.setdefault(v, {})[r.uid] = sh
        total = np.zeros(self.p.dim, dtype=np.uint64)
        for u in self.u3:
            total = self.codec.add(total, self.masked[u])
        t = self.p.threshold
        for u in self.u3:
            sh = b_shares.get(u, {})
            if len(sh) < t:
                raise SecAggAbort(f"cannot recover self-mask of {u}")
            b = shamir.int_to_bytes(shamir.reconstruct(dict(list(sh.items())[:t])), 32)
            total = self.codec.sub(total, prg_ring(b, self.p.dim, self.p.ring_bits, domain=b"self"))
        for v in sorted(self.u2 - set(self.u3)):
            sh = s_shares.get(v, {})
            if len(sh) < t:
                raise SecAggAbort(f"cannot recover key of dropped client {v}")
            s_v = X25519PrivateKey.from_private_bytes(shamir.int_to_bytes(shamir.reconstruct(dict(list(sh.items())[:t])), 32))
            for u in sorted(self.graph[v] & set(self.u3)):
                peer = X25519PublicKey.from_public_bytes(self.adverts[u].s_pk)
                lo, hi = sorted((u, v))
                seed = _kdf(s_v.exchange(peer), b"lunashard/secagg/mask|" + self.p.round_id + struct.pack(">II", lo, hi))
                m = prg_ring(seed, self.p.dim, self.p.ring_bits, domain=b"pair")
                # u added sgn(u,v) * m; remove it.
                total = self.codec.sub(total, m) if u < v else self.codec.add(total, m)
        return total


# ----------------------------------------------------------------- orchestrator
@dataclass
class SecAggTranscript:
    total: np.ndarray
    u3: list[int]
    dropped: list[int] = field(default_factory=list)
    aborted: list[int] = field(default_factory=list)


def run_secagg(clients: dict[int, SecAggClient], inputs: dict[int, np.ndarray], server: SecAggServer,
               drop_before_shares: set[int] = frozenset(), drop_before_masked: set[int] = frozenset(),
               drop_before_unmask: set[int] = frozenset()) -> SecAggTranscript:
    """Drive one honest-server execution in-process, with scripted dropouts."""
    alive = dict(clients)
    adverts = server.receive_adverts([c.advertise() for c in alive.values()])
    for u in drop_before_shares:
        alive.pop(u, None)
    share_msgs = [c.share_keys(adverts) for c in alive.values()]
    inboxes = server.receive_shares(share_msgs)
    for u in drop_before_masked:
        alive.pop(u, None)
    masked = [c.masked_input(inputs[u], inboxes.get(u, {})) for u, c in alive.items()]
    u3 = server.receive_masked(masked)
    cons = [alive[u].consistency(u3) for u in u3 if u in alive]
    sigs, idents = server.receive_consistency(cons)
    for u in drop_before_unmask:
        alive.pop(u, None)
    responses = [alive[u].unmask(u3, sigs, idents) for u in u3 if u in alive]
    total = server.finalize(responses)
    dropped = sorted(set(clients) - set(u3))
    return SecAggTranscript(total=total, u3=u3, dropped=dropped)


def new_identity() -> tuple[Ed25519PrivateKey, Identity]:
    """Unattested identity (tests only)."""
    sk = Ed25519PrivateKey.generate()
    return sk, Identity(signing_pk=sk.public_key().public_bytes(_RAW, _RAW_PUB))


def round_id_from(*parts: bytes) -> bytes:
    return hashlib.sha256(b"lunashard/round|" + b"|".join(parts)).digest()

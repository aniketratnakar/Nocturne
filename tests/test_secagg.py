import numpy as np
import pytest

from lunashard import secagg as sa
from lunashard.fixedpoint import RingCodec


def setup(n=10, degree=None, threshold=4, dim=257, max_corrupt=1, min_survivors=0, seed=0):
    rng = np.random.default_rng(seed)
    p = sa.SecAggParams(sa.round_id_from(b"test", bytes([seed])), 32, dim, threshold, degree, max_corrupt, min_survivors)
    clients, inputs = {}, {}
    for u in range(1, n + 1):
        sk, ident = sa.new_identity()
        clients[u] = sa.SecAggClient(u, p, sk, ident)
        inputs[u] = rng.integers(0, 2**32, dim, dtype=np.uint64)
    return p, clients, inputs


def expected(inputs, u3):
    c = RingCodec(32)
    acc = np.zeros(len(next(iter(inputs.values()))), dtype=np.uint64)
    for u in u3:
        acc = c.add(acc, inputs[u])
    return acc


@pytest.mark.parametrize("degree", [None, 4, 6])
def test_sum_no_dropouts(degree):
    p, clients, inputs = setup(n=12, degree=degree, threshold=3)
    tr = sa.run_secagg(clients, inputs, sa.SecAggServer(p))
    assert tr.u3 == list(range(1, 13))
    assert np.array_equal(tr.total, expected(inputs, tr.u3))


@pytest.mark.parametrize("degree", [None, 6])
def test_dropouts_at_every_stage(degree):
    p, clients, inputs = setup(n=14, degree=degree, threshold=3)
    tr = sa.run_secagg(clients, inputs, sa.SecAggServer(p), drop_before_shares={2},
                       drop_before_masked={5, 9}, drop_before_unmask={11})
    assert set(tr.u3) == set(range(1, 15)) - {2, 5, 9}
    assert np.array_equal(tr.total, expected(inputs, tr.u3))


def test_masked_input_reveals_nothing_obvious():
    p, clients, inputs = setup(n=6)
    srv = sa.SecAggServer(p)
    adverts = srv.receive_adverts([c.advertise() for c in clients.values()])
    inbox = srv.receive_shares([c.share_keys(adverts) for c in clients.values()])
    zero = np.zeros(p.dim, dtype=np.uint64)
    y = clients[1].masked_input(zero, inbox[1]).y
    # masked encoding of the all-zero vector looks uniform
    assert abs(y.astype(float).mean() / 2**31 - 1) < 0.15


def run_until_consistency(n=8, **kw):
    p, clients, inputs = setup(n=n, **kw)
    srv = sa.SecAggServer(p)
    adverts = srv.receive_adverts([c.advertise() for c in clients.values()])
    inbox = srv.receive_shares([c.share_keys(adverts) for c in clients.values()])
    masked = [c.masked_input(inputs[u], inbox[u]) for u, c in clients.items()]
    u3 = srv.receive_masked(masked)
    return p, clients, inputs, srv, u3


def test_client_refuses_two_u3_views():
    p, clients, inputs, srv, u3 = run_until_consistency()
    clients[1].consistency(u3)
    with pytest.raises(sa.SecAggAbort):
        clients[1].consistency(u3[:-1])


def test_unmask_requires_enough_signatures():
    p, clients, inputs, srv, u3 = run_until_consistency(n=8, max_corrupt=1)
    sigs = {u: clients[u].consistency(u3).sig for u in u3}
    idents = {u: clients[u].identity for u in clients}
    few = dict(list(sigs.items())[:3])  # T_cons = (8 + 1)//2 + 1 = 5
    with pytest.raises(sa.SecAggAbort):
        clients[1].unmask(u3, few, idents)
    forged = {u: b"\x00" * 64 for u in u3}
    with pytest.raises(sa.SecAggAbort):
        clients[2].unmask(u3, forged, idents)
    assert clients[3].unmask(u3, sigs, idents).b_shares


def test_min_survivors_guard():
    p, clients, inputs = setup(n=8, threshold=3, min_survivors=8)
    with pytest.raises(sa.SecAggAbort):
        sa.run_secagg(clients, inputs, sa.SecAggServer(p), drop_before_masked={4})


def test_tampered_share_detected():
    p, clients, inputs = setup(n=6)
    srv = sa.SecAggServer(p)
    adverts = srv.receive_adverts([c.advertise() for c in clients.values()])
    inbox = srv.receive_shares([c.share_keys(adverts) for c in clients.values()])
    box = dict(inbox[1])
    v = next(iter(box))
    ct = bytearray(box[v])
    ct[-1] ^= 1
    box[v] = bytes(ct)
    with pytest.raises(sa.SecAggAbort):
        clients[1].masked_input(inputs[1], box)


def test_unattested_identity_rejected():
    p, clients, inputs = setup(n=6)
    bad = {2}
    verifier = lambda uid, ident: uid not in bad  # noqa: E731
    srv = sa.SecAggServer(p, verifier)
    adverts = srv.receive_adverts([c.advertise() for c in clients.values()])
    assert 2 not in adverts


def test_neighbor_graph_is_symmetric_regular():
    ids = list(range(1, 51))
    g = sa.neighbor_graph(ids, 8, b"seed" * 8)
    assert all(len(g[u]) == 8 for u in ids)
    assert all(u in g[v] for u in ids for v in g[u])


def test_consistency_threshold_prevents_two_views():
    # two signer sets of size T_cons out of n2 must share > n_C members
    for n2 in range(3, 60):
        for nc in range(0, n2 // 3):
            T = sa.consistency_threshold(n2, nc)
            assert 2 * T - n2 > nc

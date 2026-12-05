"""End-to-end simulation of a Lunashard deployment.

    python -m lunashard.simulate                 # default population
    python -m lunashard.simulate --quick         # small, fast configuration
    python -m lunashard.simulate --compare-plain # also run non-private FedAvg

Everything security-relevant is real: DICE chains and Ed25519 evidence,
attested SecAgg identities, X25519 + AES-GCM share transport, Shamir
recovery of dropped clients, Skellam distributed DP with RDP accounting,
ECDSA-P256 ledger receipts enforcing a per-device Rényi filter, bucketed
robust aggregation that rejects a device with a broken TEE.
"""

from __future__ import annotations

import argparse
import math
import time
from dataclasses import dataclass

import numpy as np

from .attestation import Manufacturer, Verifier, lunashard_boot_chain, reference_for
from .client import Device
from .dp import best_filter_order, eps_from_rdp, filter_budget_for, skellam_cost_vector, ORDERS
from .fixedpoint import choose_scale
from .model import FrozenBaseLoRA, make_federated_data
from .rotation import padded_dim
from .secagg import consistency_threshold
from .server import Assimilator, ServerConfig
from .tz_ledger import LedgerTA, to_micro


@dataclass
class SimConfig:
    devices: int = 1500
    rounds: int = 30
    p_avail: float = 0.3
    p_drop: float = 0.08
    byzantine: int = 2
    tampered: int = 2
    eps_target: float = 8.0
    delta: float = 1e-6
    d_in: int = 32
    d_hidden: int = 64
    classes: int = 10
    rank: int = 4
    seed: int = 7


def provision_budget(scfg: ServerConfig, sim: SimConfig, model: FrozenBaseLoRA) -> tuple[int, int, list[float]]:
    """Factory provisioning: pick the filter order alpha* and budget B for every TA."""
    worst = None
    for j in model.SHARDS:
        D = padded_dim(max(1, int(round(scfg.k_frac * model.shard_dim(j)))))
        n_max = scfg.bucket_size + scfg.bucket_size // 2
        n_min = max(scfg.min_bucket, scfg.bucket_size // 2)
        n_c = int(math.floor(scfg.gamma * n_max))
        t_min = consistency_threshold(n_min, n_c)
        sp = choose_scale(scfg.ring_bits, n_max, max(1, t_min - n_c), scfg.clip, D, scfg.noise_multiplier)
        cost = skellam_cost_vector(sp.delta2, sp.delta1, (scfg.noise_multiplier * sp.delta2) ** 2)
        worst = cost if worst is None else [max(a, b) for a, b in zip(worst, cost)]
    idx, k = best_filter_order(sim.eps_target, sim.delta, worst)
    budget = filter_budget_for(sim.eps_target, sim.delta, ORDERS[idx])
    return idx, to_micro(budget) - 1, worst


def run(sim: SimConfig, scfg: ServerConfig, verbose: bool = True, compare_plain: bool = False) -> dict:
    rng = np.random.default_rng(sim.seed)
    model = FrozenBaseLoRA(sim.d_in, sim.d_hidden, sim.classes, sim.rank, rng)
    data, (Xt, yt) = make_federated_data(sim.devices, sim.d_in, sim.classes, rng)
    params0 = model.init_params(rng)

    mfr = Manufacturer()
    good = lunashard_boot_chain()
    verifier = Verifier([mfr.pk], reference_for(good))
    srv = Assimilator(model, dict(params0), scfg, verifier)

    order_idx, budget_micro, cost_est = provision_budget(scfg, sim, model)
    max_parts = int(budget_micro // max(1, to_micro(cost_est[order_idx])))

    ids = list(range(1, sim.devices + 1))
    perm = rng.permutation(ids)
    byz = set(int(i) for i in perm[: sim.byzantine])
    tam = set(int(i) for i in perm[sim.byzantine: sim.byzantine + sim.tampered])
    devices = {}
    for i in ids:
        comps = lunashard_boot_chain(tamper="lunashard-trainer") if i in tam else good
        ledger = LedgerTA(srv.cfg_pk, budget_micro, order_idx)
        X, y = data[i - 1]
        devices[i] = Device(i, X, y, mfr, comps, ledger, np.random.default_rng(sim.seed * 100_003 + i), byzantine=i in byz)
        srv.ta_registry[i] = ledger.device_pk

    if verbose:
        print(f"Lunashard simulation: {sim.devices} devices, {sim.rounds} rounds, "
              f"{len(byz)} broken-TEE (byzantine), {len(tam)} tampered images")
        print(f"Privacy: target (eps={sim.eps_target}, delta={sim.delta:g}); Rényi filter at alpha*={ORDERS[order_idx]}, "
              f"B={budget_micro / 1e6:.3f} -> about {max_parts} participations per device")
        print(f"{'round':>5} {'acc':>6} {'contrib':>8} {'attest_fail':>11} {'budget_ref':>10} {'rej_bkts':>8} {'time':>6}")

    history = []
    for r in range(1, sim.rounds + 1):
        t0 = time.time()
        avail = [i for i in ids if rng.random() < sim.p_avail and _can_afford(devices[i], cost_est)]
        rng.shuffle(avail)
        by_shard = {j: sorted(avail[j::len(model.SHARDS)]) for j in model.SHARDS}
        rp = srv.plan_round(by_shard)
        st = srv.run_round(devices, rp, rng, sim.p_drop)
        acc = model.accuracy(srv.params, Xt, yt)
        rej = sum(len(v) for v in st.rejected_buckets.values())
        history.append({"round": r, "acc": acc, "contrib": sum(st.participants.values()),
                        "attest_fail": st.attestation_failures, "budget_refusals": st.budget_refusals,
                        "rejected_buckets": rej, "aborted": st.aborted_buckets})
        if verbose and (r % max(1, sim.rounds // 15) == 0 or r == 1 or r == sim.rounds):
            print(f"{r:>5} {acc:>6.3f} {history[-1]['contrib']:>8} {st.attestation_failures:>11} "
                  f"{st.budget_refusals:>10} {rej:>8} {time.time() - t0:>5.1f}s")

    spent = [d.ledger.spent_micro[order_idx] / 1e6 for d in devices.values()]
    eps_guarantee = eps_from_rdp(budget_micro / 1e6, ORDERS[order_idx], sim.delta)
    out = {"final_acc": history[-1]["acc"], "history": history, "eps_guarantee": eps_guarantee,
           "alpha_star": ORDERS[order_idx], "max_spent_frac": max(spent) / (budget_micro / 1e6),
           "rejected_buckets_total": sum(h["rejected_buckets"] for h in history),
           "attest_fail_total": sum(h["attest_fail"] for h in history)}
    if verbose:
        print(f"\nfinal accuracy {out['final_acc']:.3f}; every device is ({eps_guarantee:.2f}, {sim.delta:g})-DP "
              f"(user-level, enforced by its TA); max budget used {100 * out['max_spent_frac']:.0f}%")
        print(f"buckets rejected by the norm-ceiling test: {out['rejected_buckets_total']}; "
              f"attestation rejections: {out['attest_fail_total']}")
    if compare_plain:
        out["plain_acc"] = plain_fedavg(model, params0, data, (Xt, yt), sim, scfg, verbose)
    return out


def _can_afford(dev: Device, cost_est: list[float]) -> bool:
    i = dev.ledger.order_index
    return dev.ledger.spent_micro[i] + to_micro(cost_est[i]) <= dev.ledger.budget_micro


def plain_fedavg(model, params0, data, test, sim: SimConfig, scfg: ServerConfig, verbose: bool) -> float:
    """Non-private, non-robust FedAvg with the same participation pattern (upper reference)."""
    rng = np.random.default_rng(sim.seed + 1)
    p = dict(params0)
    for r in range(sim.rounds):
        avail = [i for i in range(sim.devices) if rng.random() < sim.p_avail]
        for j in model.SHARDS:
            deltas = []
            for i in avail[j::len(model.SHARDS)]:
                X, y = data[i]
                q = dict(p)
                for _ in range(scfg.local_steps):
                    b = rng.choice(len(y), size=min(scfg.batch, len(y)), replace=False)
                    _, g = model.loss_and_grads(q, X[b], y[b])
                    for k in model.SHARDS[j]:
                        q[k] = q[k] - scfg.lr * g[k]
                deltas.append(model.get_shard(q, j) - model.get_shard(p, j))
            if deltas:
                p = model.set_shard(p, j, model.get_shard(p, j) + scfg.server_lr * np.mean(deltas, 0))
    acc = model.accuracy(p, *test)
    if verbose:
        print(f"reference non-private FedAvg accuracy: {acc:.3f}")
    return acc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="small configuration (~1 min)")
    ap.add_argument("--devices", type=int)
    ap.add_argument("--rounds", type=int)
    ap.add_argument("--noise", type=float, help="noise multiplier z")
    ap.add_argument("--eps", type=float, help="per-device epsilon target")
    ap.add_argument("--bucket", type=int, help="target bucket size")
    ap.add_argument("--compare-plain", action="store_true")
    ap.add_argument("--seed", type=int)
    a = ap.parse_args(argv)
    sim, scfg = SimConfig(), ServerConfig()
    if a.quick:
        sim.devices, sim.rounds, sim.byzantine, sim.tampered = 400, 15, 1, 1
        scfg.bucket_size, scfg.noise_multiplier = 20, 1.0
        sim.eps_target = 16.0
    for k_arg, obj, attr in [("devices", sim, "devices"), ("rounds", sim, "rounds"), ("noise", scfg, "noise_multiplier"),
                             ("eps", sim, "eps_target"), ("bucket", scfg, "bucket_size"), ("seed", sim, "seed")]:
        v = getattr(a, k_arg)
        if v is not None:
            setattr(obj, attr, v)
    run(sim, scfg, verbose=True, compare_plain=a.compare_plain)


if __name__ == "__main__":
    main()

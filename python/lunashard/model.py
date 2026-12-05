"""A tiny frozen-base + LoRA + head classifier, in NumPy, for the simulation.

It is the smallest model that still has the structure Lunashard relies on:
a frozen base matrix W0, a low-rank adapter Delta = B A on it (shard 0), and a
trainable head (shard 1). Real deployments substitute a quantised transformer
(see partition.py) -- the protocol only ever sees flat shard vectors.
"""

from __future__ import annotations

import numpy as np


class FrozenBaseLoRA:
    SHARDS = {0: ("A", "B"), 1: ("W1", "b1")}

    def __init__(self, d_in: int, d_hidden: int, n_classes: int, rank: int, rng: np.random.Generator):
        self.W0 = rng.normal(0, 1 / np.sqrt(d_in), (d_hidden, d_in))  # frozen, never federated
        self.shapes = {"A": (rank, d_in), "B": (d_hidden, rank), "W1": (n_classes, d_hidden), "b1": (n_classes,)}
        self.n_classes = n_classes

    def init_params(self, rng: np.random.Generator) -> dict[str, np.ndarray]:
        r, d_in = self.shapes["A"]
        return {
            "A": rng.normal(0, 1 / np.sqrt(d_in), self.shapes["A"]),
            "B": np.zeros(self.shapes["B"]),                 # standard LoRA init: Delta = 0
            "W1": rng.normal(0, 0.01, self.shapes["W1"]),
            "b1": np.zeros(self.shapes["b1"]),
        }

    # ---- flat shard views
    def shard_dim(self, j: int) -> int:
        return int(sum(np.prod(self.shapes[k]) for k in self.SHARDS[j]))

    def get_shard(self, params, j: int) -> np.ndarray:
        return np.concatenate([params[k].ravel() for k in self.SHARDS[j]])

    def set_shard(self, params, j: int, flat: np.ndarray) -> dict:
        out = dict(params)
        o = 0
        for k in self.SHARDS[j]:
            n = int(np.prod(self.shapes[k]))
            out[k] = flat[o:o + n].reshape(self.shapes[k]).copy()
            o += n
        return out

    # ---- forward / backward
    def _forward(self, p, X):
        Z = X @ (self.W0 + p["B"] @ p["A"]).T
        Hh = np.maximum(Z, 0)
        logits = Hh @ p["W1"].T + p["b1"]
        return Z, Hh, logits

    def loss_and_grads(self, p, X, y):
        Z, Hh, logits = self._forward(p, X)
        logits = logits - logits.max(1, keepdims=True)
        P = np.exp(logits)
        P /= P.sum(1, keepdims=True)
        n = X.shape[0]
        loss = -np.log(P[np.arange(n), y] + 1e-12).mean()
        G = P
        G[np.arange(n), y] -= 1
        G /= n
        gW1 = G.T @ Hh
        gb1 = G.sum(0)
        dZ = (G @ p["W1"]) * (Z > 0)
        gW = dZ.T @ X
        return loss, {"A": p["B"].T @ gW, "B": gW @ p["A"].T, "W1": gW1, "b1": gb1}

    def accuracy(self, p, X, y) -> float:
        return float((self._forward(p, X)[2].argmax(1) == y).mean())


def make_federated_data(n_devices: int, d_in: int, n_classes: int, rng: np.random.Generator,
                        dirichlet: float = 0.5, min_n: int = 40, max_n: int = 200, test_n: int = 4000):
    """Gaussian-mixture classes with label skew per device (Dirichlet(alpha) priors)."""
    means = rng.normal(0, 1.0, (n_classes, d_in)) * 0.6
    mix = rng.normal(0, 1 / np.sqrt(d_in), (d_in, d_in)) + np.eye(d_in)

    def sample(labels):
        X = means[labels] + rng.normal(0, 1.0, (len(labels), d_in))
        return np.tanh(X @ mix), labels

    devices = []
    for _ in range(n_devices):
        prior = rng.dirichlet(np.full(n_classes, dirichlet))
        n = int(rng.integers(min_n, max_n + 1))
        devices.append(sample(rng.choice(n_classes, size=n, p=prior)))
    test = sample(rng.integers(0, n_classes, test_n))
    return devices, test

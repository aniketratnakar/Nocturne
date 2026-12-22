"""Nocturne: attested, privacy-preserving federated training on idle edge devices.

Copyright (c) 2026 Aniket Ratnakar. All rights reserved. See LICENSE.

This package is the *reference implementation* of the protocol described in
``docs/WHITEPAPER.md``. It is written for clarity and testability (pure Python +
NumPy + ``cryptography``), not for on-device performance. Production clients run
the same algorithms inside a dm-verity-protected, pKVM-isolated guest VM; see
``vm/`` and ``tee/``.

Module map (whitepaper section in brackets):

* :mod:`nocturne.fixedpoint`  - real -> Z_{2^b} encoding, scale selection      [§6.2]
* :mod:`nocturne.rotation`    - randomized Walsh-Hadamard flattening            [§6.3]
* :mod:`nocturne.prg`         - ChaCha20 PRG for masks and public randomness    [§6.1]
* :mod:`nocturne.shamir`      - Shamir secret sharing over GF(2^521 - 1)        [§6.1]
* :mod:`nocturne.secagg`      - dropout-robust secure aggregation (SecAgg/SecAgg+) [§6]
* :mod:`nocturne.dp`          - clipping, Skellam noise, RDP accounting, filter [§7]
* :mod:`nocturne.compression` - shared rand-k with error feedback              [§5]
* :mod:`nocturne.partition`   - model decomposition into device-sized shards    [§4]
* :mod:`nocturne.robust`      - bucketed median-of-means, norm-ceiling test     [§8]
* :mod:`nocturne.attestation` - DICE layered identity, evidence, verifier      [§9]
* :mod:`nocturne.tz_ledger`   - Python twin of the TrustZone privacy ledger TA  [§9.4]
* :mod:`nocturne.verity`      - dm-verity (v1) hash tree builder and verifier  [§10]
* :mod:`nocturne.scheduler`   - downtime eligibility, thermal/energy, cohorts   [§12]
* :mod:`nocturne.model`       - toy frozen-base + LoRA model used in simulation
* :mod:`nocturne.server`      - the assimilator: round orchestration, FedAdam  [§13]
* :mod:`nocturne.client`      - the device-side trainer (guest VM logic)       [§11]
* :mod:`nocturne.simulate`    - end-to-end simulation
"""

__version__ = "0.1.0"

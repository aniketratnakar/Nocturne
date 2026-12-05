"""Lunashard: attested, privacy-preserving federated training on idle edge devices.

Copyright (c) 2026 Aniket Ratnakar. All rights reserved. See LICENSE.

This package is the *reference implementation* of the protocol described in
``docs/WHITEPAPER.md``. It is written for clarity and testability (pure Python +
NumPy + ``cryptography``), not for on-device performance. Production clients run
the same algorithms inside a dm-verity-protected, pKVM-isolated guest VM; see
``vm/`` and ``tee/``.

Module map (whitepaper section in brackets):

* :mod:`lunashard.fixedpoint`  - real -> Z_{2^b} encoding, scale selection      [§6.2]
* :mod:`lunashard.rotation`    - randomized Walsh-Hadamard flattening            [§6.3]
* :mod:`lunashard.prg`         - ChaCha20 PRG for masks and public randomness    [§6.1]
* :mod:`lunashard.shamir`      - Shamir secret sharing over GF(2^521 - 1)        [§6.1]
* :mod:`lunashard.secagg`      - dropout-robust secure aggregation (SecAgg/SecAgg+) [§6]
* :mod:`lunashard.dp`          - clipping, Skellam noise, RDP accounting, filter [§7]
* :mod:`lunashard.compression` - shared rand-k with error feedback              [§5]
* :mod:`lunashard.partition`   - model decomposition into device-sized shards    [§4]
* :mod:`lunashard.robust`      - bucketed median-of-means, norm-ceiling test     [§8]
* :mod:`lunashard.attestation` - DICE layered identity, evidence, verifier      [§9]
* :mod:`lunashard.tz_ledger`   - Python twin of the TrustZone privacy ledger TA  [§9.4]
* :mod:`lunashard.verity`      - dm-verity (v1) hash tree builder and verifier  [§10]
* :mod:`lunashard.scheduler`   - downtime eligibility, thermal/energy, cohorts   [§12]
* :mod:`lunashard.model`       - toy frozen-base + LoRA model used in simulation
* :mod:`lunashard.server`      - the assimilator: round orchestration, FedAdam  [§13]
* :mod:`lunashard.client`      - the device-side trainer (guest VM logic)       [§11]
* :mod:`lunashard.simulate`    - end-to-end simulation
"""

__version__ = "0.1.0"

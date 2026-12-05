# Roadmap

## Where things stand (v0.1)

| Component | State |
|---|---|
| Secure aggregation (SecAgg + SecAgg+ graph, consistency check, dropout recovery) | implemented, tested |
| Fixed-point encoding, randomized Hadamard rotation, scale selection | implemented, tested |
| Skellam distributed DP, RDP accounting, Rényi filter | implemented, tested |
| Shared rand-k + error feedback | implemented, tested |
| Bucketed robust aggregation (norm ceiling, geometric median) | implemented, tested |
| DICE layered attestation (simulated boot, real crypto) | implemented, tested |
| Privacy-ledger core (C) | implemented, unit-tested with ASan/UBSan, byte-identical to Python |
| OP-TEE TA glue (C) | written; type-checks against GP API stubs; **not yet built in an OP-TEE tree** |
| dm-verity tree builder/verifier, veritysetup-compatible superblock | implemented, tested; CI is set up to cross-check with `veritysetup` |
| Guest image build, crosvm/AVF configs, guest init, seccomp policy | written; not yet booted on hardware |
| Model decomposition planner, assignment, scheduler, thermal model | implemented, tested |
| End-to-end simulator | implemented |

## Milestones

**M1: OP-TEE in CI.** Build the TA and `lunashard-ledger` against OP-TEE's QEMU-armv8 target in a container, and run provision/charge/replay/budget tests under QEMU with the REE-FS storage backend.

**M2: networked transport.** `lunashard.guest_main` (guest side, vsock), a host relay daemon (vsock ↔ TLS ↔ libteec), and an assimilator RPC service. Wire format: CBOR + COSE, matching the Android DICE chain encoding.

**M3: real training kernels.** Replace the NumPy toy model with a quantised transformer runtime inside the guest (for example a llama.cpp-style backend with LoRA backward), with GPU/NPU passthrough where pKVM allows it.

**M4: boot on hardware.** Tier A: an Android device with AVF protected VMs. Tier B: an i.MX8M or RK3588 board with OP-TEE and RPMB. Measure step time, energy and thermals, and replace the planning constants with measurements.

**M5: stronger robustness.** Zero-knowledge L2 range proofs on client inputs (ACORN-robust / RoFL style) as an optional mode for deployments that can't rely on attestation alone.

**M6: assimilator in a CCA realm.** Run the planner and config signer in an Arm CCA realm, and have devices verify the realm token before joining.

**M7: audits.** Mechanise Claim 6.2 / Lemma 9.1 (for example in Tamarin or ProVerif for the protocol, and Frama-C for the ledger core), then get an external audit.

## Contributing

Contributions are by arrangement with the owner; see [CONTRIBUTING.md](../CONTRIBUTING.md). M1 and M2 are the most valuable places to start.

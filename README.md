# Lunashard

**Attested, privacy-preserving federated training on idle edge devices.**

Lunashard trains large AI models on phones and single-board computers while they sit idle overnight: charging, screen off, on Wi-Fi. Each device trains a small, device-sized piece of the model inside a hypervisor-isolated virtual machine, then sends back a masked, noised update. A small central service, the **assimilator**, combines updates from thousands of devices into the shared model. It never sees any single device's contribution.

The aim is to move fine-tuning and continual learning off giant data-centre training clusters and onto hardware that already exists and is otherwise asleep, without trusting either the devices or the server.

> **Status:** research reference implementation (v0.1). The protocol, cryptography, privacy accounting, attestation, dm-verity and TrustZone ledger logic are implemented and tested. On-device deployment is on the [roadmap](docs/ROADMAP.md). See [Project status](#project-status).

---

## Contents

- [Why Lunashard](#why-lunashard)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [The math, in brief](#the-math-in-brief)
- [Results](#results)
- [Quick start](#quick-start)
- [Running the simulator](#running-the-simulator)
- [Planning a deployment](#planning-a-deployment)
- [Building for real hardware](#building-for-real-hardware)
- [Repository layout](#repository-layout)
- [Testing and CI](#testing-and-ci)
- [Project status](#project-status)
- [Limitations](#limitations)
- [FAQ](#faq)
- [Documentation](#documentation)
- [License](#license)

---

## Why Lunashard

Training and adapting large models is concentrated in a few huge data centres. Meanwhile, billions of capable phones and boards sit idle for hours every night, and they already hold the private data that models most need to learn from. Using them is hard for three reasons, and Lunashard addresses each one:

| Problem | Lunashard's answer |
|---|---|
| **Models don't fit.** A phone can't hold a billion-parameter model's optimizer state. | Freeze a 4-bit quantised base model and train only low-rank adapters (LoRA), split by layer range into shards. Each device trains one shard that fits its memory and its idle window. |
| **Privacy.** Uploading updates can leak the data they were trained on. | Secure aggregation means the server only ever sees sums of thousands of devices. Distributed differential privacy (DP) noise protects every sum, and a per-device privacy budget is enforced inside ARM TrustZone. |
| **Integrity.** Anyone can modify their phone's software and send poisoned updates. | Training runs in a pKVM-protected VM with a dm-verity-pinned root filesystem, and a DICE measured-boot chain attests every layer from the boot ROM up. Devices that break their TEE anyway are caught by a norm-ceiling test and a robust median. |

## How it works

### System architecture

```mermaid
flowchart LR
  subgraph Device["Personal device (Armv8-A / Armv9-A)"]
    direction TB
    ROM["BootROM + fuses (UDS)"] --> TFA["TF-A (EL3)"]
    TFA --> OPTEE["OP-TEE (S-EL1)<br/>Ledger TA (S-EL0)"]
    TFA --> PKVM["pKVM hypervisor (EL2)"]
    PKVM --> HOST["Host OS (EL1)<br/>untrusted relay"]
    PKVM --> PVM["Protected VM<br/>dm-verity rootfs + trainer"]
  end
  subgraph DC["Assimilator (confidential VM)"]
    PLAN["Round planner"] --> AGG["Secure aggregation<br/>(per bucket)"]
    AGG --> ROB["Norm ceiling +<br/>geometric median"] --> OPT["Server optimizer"]
  end
  PVM <-- "vsock" --> HOST
  HOST <-- "libteec" --> OPTEE
  HOST <-- "masked updates, evidence, receipts" --> AGG
```

Each part of the device has a deliberately narrow job:

| Component | Runs at | Job | Trusted? |
|---|---|---|---|
| **Ledger TA** | TrustZone secure world (OP-TEE, S-EL0) | Holds the device key and privacy budget, refuses replayed rounds, signs a receipt for every contribution | Yes, kept tiny (~600 lines of C) |
| **Trainer** | pKVM protected VM (EL1 guest) | Trains the assigned shard, then clips, noises and masks the update | Measured and attested |
| **Host OS** | Normal world (EL1) | Relays bytes between the VM, the TA and the network | **No.** It can't read the VM, forge receipts or alter updates |
| **Assimilator** | Data centre, confidential VM | Plans rounds, aggregates, updates the model | **Not for privacy.** Privacy holds even if it's fully malicious |

### One training round

1. **Eligibility.** The device checks that it's charging, idle for at least 10 minutes, on unmetered Wi-Fi, cool and has enough free memory. It then checks in and verifies the assimilator's attestation.
2. **Plan.** It receives a signed round configuration: which shard to train, the noise level, its secure-aggregation bucket, and the privacy cost of the round.
3. **Train.** Inside the protected VM, it runs τ local SGD steps on its shard, sized so the job finishes before the predicted end of its idle window.
4. **Encode.** It applies error feedback, keeps a shared random subset of coordinates, clips to norm C, applies a randomised Hadamard rotation, scales and rounds to integers, and adds its share of Skellam noise.
5. **Mask.** It runs the secure-aggregation protocol, with every key signed by its attested DICE identity.
6. **Authorise.** The VM signs a hash of its masked update. The TrustZone TA charges the privacy budget and signs a receipt over the same hash. The server accepts the update only if both signatures match.
7. **Aggregate.** The server unmasks only bucket sums, rejects any bucket that fails the norm-ceiling test, takes the geometric median of the bucket means, and updates the model.

## Security model

Lunashard assumes the **server is malicious for privacy**, the **device's own OS is hostile**, and a **few devices may have their TEE physically broken**.

| Property | Guarantee | Mechanism |
|---|---|---|
| **Input privacy** | The server learns only the sum over at least t_min devices | Secure aggregation (Bonawitz et al. + SecAgg+), attested identities so no Sybils, consistency-threshold signatures |
| **Output privacy** | Each device is (ε, δ)-DP at the user level over its whole lifetime | Distributed Skellam noise, robust to colluders adding none; Rényi filter in TrustZone |
| **Code integrity** | Only reference-valued code on non-debug, non-revoked devices contributes | DICE measured boot, dm-verity, pKVM protected VM |
| **Budget integrity** | No device exceeds its budget or votes twice in a round, even with a hostile OS | TrustZone ledger with RPMB anti-rollback, receipts bound to each update |
| **Bounded influence** | A device with a broken TEE can't wreck the model | Per-bucket norm ceiling + geometric median of bucket means |

The full threat model, trusted computing base and attack table are in [whitepaper §3 and §15](docs/WHITEPAPER.md#3-threat-model).

## The math, in brief

Every formula below is derived in the [whitepaper](docs/WHITEPAPER.md) and implemented in the module named.

- **Model decomposition** (`partition.py`). Peak memory for shard j starting at layer a_j is the frozen base, plus 16 bytes per trainable parameter, plus checkpoints for the (L − a_j) layers above it, plus one recomputed layer. Bottom shards cost more because backpropagation must traverse every layer above them. Shards are assigned by greedy max-min coverage.
- **Convergence** (§4.4). A descent-lemma bound shows that DP noise adds L·η_g·d·σ²_ξ/(η_l·τ) to the error, with σ_ξ = zC√B/m. Contributors per round must therefore grow like z√(dB), which sets bucket sizes in the thousands.
- **Fixed point** (`fixedpoint.py`, `rotation.py`). The Hadamard rotation flattens every coordinate to about C·√(2ln(2D/β)/D), roughly 60× smaller for D = 2¹⁸. The scale s is the largest value for which the integer sum can't wrap around the 32-bit ring.
- **Secure aggregation** (`secagg.py`). A consistency threshold T_cons = ⌊(|U₂| + n_C)/2⌋ + 1 prevents the server from showing different views to different clients. The neighbourhood size k comes from binomial tail bounds and grows only logarithmically: k = 40 at 10,000 devices.
- **Differential privacy** (`dp.py`). It uses the Skellam RDP bound of Agarwal, Kairouz and Liu (2021), the Canonne-Kamath-Steinke conversion to (ε, δ), and a Rényi filter (Feldman and Zrnic 2021) so each device's adaptively chosen history stays within budget. No sampling amplification is claimed, because real device availability isn't random.
- **Robustness** (`robust.py`). The Laurent-Massart norm ceiling has a false-rejection rate of about 1.5×10⁻⁸. Minsker's geometric-median bound applies, and robustness to ⌊(B−1)/2⌋ adversaries costs a factor √B in noise.
- **dm-verity** (`verity.py`). The hash tree has fanout 128, ⌈log₁₂₈ N⌉ levels and 0.787% space overhead, and it's veritysetup-compatible.
- **Thermals** (`scheduler.py`). A first-order RC model gives the power cap P_cap that keeps the device below its skin-temperature limit for the whole window. The resulting duty cycle sets the VM's CPU quota.

## Results

### End-to-end simulation

`make sim` runs 1,500 devices with non-IID data for 30 rounds, at about 30% nightly availability with 8% dropout. Two devices have broken TEEs and send adversarial updates 40× the clip norm; two run tampered trainer images. Every cryptographic step is real: X25519, AES-GCM, Shamir sharing, Ed25519 DICE chains and ECDSA ledger receipts.

| | Lunashard | Plain FedAvg (no privacy, no defences) |
|---|---|---|
| Test accuracy | **0.736** | 0.750 |
| Privacy | (ε = 8, δ = 10⁻⁶) user-level, per device | None |
| Tampered images | Rejected at attestation (16 attempts) | — |
| Buckets containing a broken-TEE device | 13 of 13 rejected, none accepted | — |

Privacy and robustness cost under 2 points of accuracy at this scale.

### Planning numbers at population scale

From [`docs/PARAMETERS.md`](docs/PARAMETERS.md), which `scripts/plan_deployment.py` generates:

| | 1.24B-parameter decoder | 3.21B-parameter decoder |
|---|---|---|
| Trainable parameters per shard (LoRA r = 16, 4 shards) | 2.82M | 6.08M |
| Peak device memory | ~1.15 GiB | ~2.2 GiB |
| Step time at 0.5 TFLOP/s sustained | 4.7 to 7.8 s | 11.4 to 20.3 s |
| Upload per device per round | 1.0 MiB | ~2 MiB |
| Participations per device at (ε = 8, δ = 10⁻⁹) | 23 | 23 |

Full fine-tuning of the 1.24B model with Adam would need about 18 GiB of weight and optimizer state.

## Quick start

Requirements: Python 3.10+, a C compiler (gcc or clang) and `make`.

```bash
git clone https://github.com/aniketratnakar/Lunashard.git
cd Lunashard
python3 -m pip install numpy cryptography pytest

make test        # Python test suite + C ledger tests under ASan/UBSan
make sim-quick   # ~20-second end-to-end simulation
```

## Running the simulator

```bash
make sim                                   # the full run above (~5 minutes)
PYTHONPATH=python python3 -m lunashard.simulate --help
```

| Option | Default | Meaning |
|---|---|---|
| `--quick` | off | Small configuration: 400 devices, 15 rounds, buckets of 20, z = 1.0, ε = 16 |
| `--devices N` | 1500 | Number of simulated devices |
| `--rounds N` | 30 | Training rounds |
| `--noise Z` | 2.0 | DP noise multiplier per bucket |
| `--eps E` | 8.0 | Per-device ε target (δ = 10⁻⁶) |
| `--bucket N` | 100 | Target secure-aggregation bucket size |
| `--compare-plain` | off | Also run non-private FedAvg as a reference |
| `--seed N` | 7 | Random seed |

Each output row shows test accuracy, contributors, attestation rejections, budget refusals and rejected buckets. Contributors fall late in a long run as device budgets run out; that's the Rényi filter working.

Most other settings live in `ServerConfig` (`python/lunashard/server.py`): ring size, clip norm, rand-k fraction, collusion bound γ, SecAgg+ degree, server optimizer (`avg` or `adam`), local steps, learning rate and robust-aggregation method.

## Planning a deployment

```bash
python3 scripts/plan_deployment.py
```

This prints memory, compute, communication, fixed-point, DP, secure-aggregation, dm-verity and thermal figures for your assumptions. Edit the constants at the top of the script: model, LoRA rank, shard count, rand-k fraction, noise multiplier, bucket size, collusion and dropout rates, and the ε and δ targets. `make plan` regenerates `docs/PARAMETERS.md`, and CI fails if that file is out of date.

## Building for real hardware

Step-by-step instructions are in [`docs/BUILD.md`](docs/BUILD.md). In outline:

1. **TrustZone ledger TA.** Build `tee/ta` with the OP-TEE TA dev kit and `tee/host` against `optee_client`. Replace OP-TEE's development TA signing key. Provision each device once with the assimilator's key and its privacy budget.
2. **Guest image.** `vm/build_guest_image.sh <rootfs> <out> <key.pem>` builds a read-only ext4 root, its dm-verity hash tree, a signed manifest and the kernel command line (`dm-mod.create=… root=/dev/dm-0`).
3. **Run the VM.** Use `vm/crosvm/run_trainer_pvm.sh` on a Linux pKVM host, or `vm/android/vm_config.json` with the Android Virtualization Framework.

Supported hardware tiers:

| Tier | Isolation | Examples | Admitted? |
|---|---|---|---|
| A | TrustZone + RPMB + pKVM protected VM | Android devices with AVF protected-VM support | Yes |
| B | TrustZone + RPMB + KVM VM | i.MX8M or RK3588 boards running OP-TEE | Yes; the host is trusted with the device's own data |
| C | No isolating TEE | Including Raspberry Pi OP-TEE ports, which lack a secure-memory controller | No |

## Repository layout

```
docs/
  WHITEPAPER.md          full design and math (start here)
  PARAMETERS.md          generated worked numbers
  BUILD.md               building the TA and guest image, running on hardware
  ROADMAP.md             status and milestones
python/lunashard/
  secagg.py              secure aggregation (SecAgg + SecAgg+, consistency check)
  dp.py                  clipping, Skellam noise, RDP accounting, Rényi filter
  fixedpoint.py          ring encoding, conditional rounding, scale selection
  rotation.py            randomised Walsh-Hadamard rotation
  compression.py         shared rand-k + error feedback
  robust.py              buckets, norm ceiling, geometric median
  attestation.py         DICE layered identity, evidence, verifier
  tz_ledger.py           Python twin of the TrustZone ledger (byte-compatible)
  verity.py, verity_cli.py   dm-verity tree builder, verifier, CLI
  partition.py           model decomposition, memory/compute model, assignment
  scheduler.py           eligibility, idle windows, thermals, cohort sizing
  server.py, client.py   assimilator and device logic
  model.py, simulate.py  toy model and end-to-end simulator
tee/
  ta/                    OP-TEE trusted application (privacy ledger)
  ledger/                its portable core, unit tests, cross-check driver
  host/                  normal-world libteec client
  stubs/                 GlobalPlatform API stubs for CI type-checking
vm/
  build_guest_image.sh   rootfs -> dm-verity -> signed manifest -> cmdline
  crosvm/, android/      VM launch configs
  guest/                 guest init and seccomp allowlist
scripts/plan_deployment.py   deployment planner
tests/                   pytest suite
```

## Testing and CI

```bash
make check   # everything below
make pytest  # Python suite (73 tests; the veritysetup cross-check skips if it isn't installed)
make ctest   # C ledger tests under AddressSanitizer + UndefinedBehaviorSanitizer
make typecheck   # TA and host client against GlobalPlatform API stubs
make plan-check  # docs/PARAMETERS.md matches the planner
```

The tests cover the secure-aggregation invariants (dropouts at every stage, forged signatures, conflicting views, tampered ciphertexts), DP accounting identities, every attestation failure mode, ledger replay and budget exhaustion, dm-verity corruption detection, and a byte-for-byte check that the C ledger and its Python twin produce identical receipts.

GitHub Actions (`.github/workflows/ci.yml`) runs the Python suite on 3.10, 3.12 and 3.13. It also builds the C code with gcc and clang, runs shellcheck, and cross-checks the dm-verity output against `veritysetup`.

## Project status

| Area | State |
|---|---|
| Protocol, cryptography, DP accounting, robust aggregation | Implemented and tested |
| DICE attestation | Implemented and tested (simulated boot, real cryptography) |
| TrustZone ledger core (C) | Implemented, sanitizer-tested, byte-identical to Python |
| OP-TEE TA glue | Written and type-checked; not yet built in an OP-TEE tree |
| dm-verity | Implemented and tested; `veritysetup` cross-check runs in CI |
| Guest image, VM configs, seccomp | Written; not yet booted on hardware |
| Networked transport, on-device training kernels | Roadmap (M2, M3) |
| Independent security audit | Not done |

## Limitations

- **Not a replacement for pretraining.** The base model is pretrained centrally. Lunashard handles fine-tuning, continual adaptation and personalisation.
- **ε = 8 per device** is meaningful but far from ε ≈ 1. Lower ε needs larger cohorts.
- **Robustness is per shard-round.** More than B/2 broken-TEE devices in one shard-round defeats the median.
- **Hardware support varies.** pKVM protected VMs and RPMB aren't available everywhere.
- **The proofs are sketches**, not machine-checked.

## FAQ

**Why not train inside TrustZone?** Secure-world memory is tens of MiB, there's normally no GPU or NPU access there, and every added line enlarges the most privileged code on the device. TrustZone holds only the small, critical state. The protected VM does the training.

**Why does the server need buckets at all?** Secure aggregation hides individual updates, so the server can't inspect them for attacks. Splitting devices into buckets lets it check each bucket's sum and take a robust median across buckets. The cost is a factor √B in noise.

**Why not use privacy amplification by sampling?** It assumes devices participate at random. Real devices participate when they're idle and charging, which follows people's habits, so Lunashard charges the full cost of every participation.

**Can the device owner cheat?** Modified software is rejected at attestation. Feeding misleading data to unmodified code is a data-quality problem, which DP and robust aggregation bound but don't prevent.

## Documentation

- [Design whitepaper](docs/WHITEPAPER.md): goals, threat model, derivations, proofs and references
- [Worked parameters](docs/PARAMETERS.md)
- [Build guide](docs/BUILD.md)
- [Roadmap](docs/ROADMAP.md)
- [VM sandbox](vm/README.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Copyright © 2026 Aniket Ratnakar. All rights reserved.

This is proprietary software. The source is published for viewing only. No permission is granted to use, copy, modify, distribute or deploy it without the owner's written consent. See [LICENSE](LICENSE). For licensing enquiries, contact [@aniketratnakar](https://github.com/aniketratnakar).

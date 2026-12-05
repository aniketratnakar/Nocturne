# Lunashard: attested, privacy-preserving federated training on idle edge devices

*Design whitepaper, v0.1. Copyright (c) 2026 Aniket Ratnakar. All rights reserved. Every equation here is implemented in `python/lunashard/`. The module is named next to each section.*

---

## Abstract

Lunashard trains large models on phones and single-board computers while they are idle (charging, screen off, on Wi-Fi, overnight). A small **assimilator** service then combines their updates into the shared model. It's built to be safe in both directions:

* **The operator learns almost nothing about any individual device.** Updates are combined with dropout-robust secure aggregation, so the server only sees sums of thousands of devices. Each device adds a share of discrete Skellam noise, so every released sum is user-level differentially private. A per-device privacy budget is enforced *inside ARM TrustZone* by a Rényi filter.
* **A device can't poison the model by modifying its software.** Training runs inside a pKVM-protected virtual machine whose root filesystem is pinned by dm-verity. Every layer from the boot ROM up is measured into a DICE identity chain, and the server only accepts an update that carries guest evidence plus a TrustZone receipt, both bound to the same masked vector. If a device's TEE is physically broken anyway, its influence is capped by a norm-ceiling test and a median over secure-aggregation buckets.

Models are decomposed into a frozen, quantised base plus low-rank adapters. The adapters are split into layer-range shards, and each device trains the one shard that fits its memory and its predicted idle window. For a 1.24B-parameter decoder this means about 1.2 GiB of peak memory and about 1 MiB uploaded per device per round. A 1,500-device simulation of the whole protocol, with real cryptography throughout, reaches 73.6% test accuracy at (ε = 8, δ = 10⁻⁶) user-level DP, against 75.0% for non-private FedAvg on the same task. In the same run, devices with tampered software are rejected and devices with broken TEEs are filtered out.

---

## Contents

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [System overview](#2-system-overview)
3. [Threat model](#3-threat-model)
4. [Breaking a model into device-sized jobs](#4-breaking-a-model-into-device-sized-jobs)
5. [Communication](#5-communication)
6. [Secure aggregation](#6-secure-aggregation)
7. [Differential privacy](#7-differential-privacy)
8. [Byzantine robustness under secure aggregation](#8-byzantine-robustness-under-secure-aggregation)
9. [Attestation and the TrustZone ledger](#9-attestation-and-the-trustzone-ledger)
10. [dm-verity](#10-dm-verity)
11. [Hypervisor sandbox](#11-hypervisor-sandbox)
12. [Scheduling, energy and thermals](#12-scheduling-energy-and-thermals)
13. [The assimilator](#13-the-assimilator)
14. [Worked example and simulation](#14-worked-example-and-simulation)
15. [Security analysis summary](#15-security-analysis-summary)
16. [Limitations](#16-limitations)
17. [References](#17-references)

---

## 1. Goals and non-goals

**Goals**

| | Goal | Mechanism |
|---|---|---|
| G1 | Train models far larger than a phone can fine-tune whole | frozen quantised base + low-rank adapters, sharded by layer range (§4) |
| G2 | The operator can't learn individual updates | secure aggregation with attested identities (§6) |
| G3 | Released sums don't reveal individuals | distributed Skellam DP, Rényi filter enforced in TrustZone (§7, §9.4) |
| G4 | Modified clients can't inject arbitrary updates | DICE attestation, dm-verity, pKVM isolation (§9 to §11) |
| G5 | Clients that defeat G4 anyway have bounded influence | norm ceiling + geometric median of bucket means (§8) |
| G6 | Devices are never noticeably used | eligibility predicate, idle-window quantile, thermal duty cycle (§12) |
| G7 | The whole thing can be inspected and reproduced | published source and reference values, measured releases, deterministic image builds |

**Non-goals.** Lunashard doesn't replace data-centre *pretraining* of the base model. A phone can't run a full forward and backward pass with optimizer state for billions of parameters, and federated optimisation over non-IID data is less sample-efficient than centralised training. What it does replace is the large and growing share of compute spent on **fine-tuning, continual adaptation and personalisation on private data**. That's exactly the data that shouldn't be uploaded in the first place. Lunashard also doesn't defend against a device owner who simply feeds *honest code* misleading data. That's a data-quality problem, and DP plus robust aggregation bound its effect.

## 2. System overview

```mermaid
flowchart LR
  subgraph Device["Personal device (Armv8-A / Armv9-A)"]
    direction TB
    ROM["BootROM + fuses (UDS)"] --> TFA["TF-A BL2/BL31 (EL3)"]
    TFA --> OPTEE["OP-TEE (S-EL1)<br/>Ledger TA (S-EL0)"]
    TFA --> PKVM["pKVM hypervisor (EL2)"]
    PKVM --> HOST["Host OS (EL1) - untrusted relay"]
    PKVM --> PVM["Protected VM: pvmfw -> guest kernel<br/>dm-verity rootfs -> trainer"]
  end
  subgraph DC["Assimilator (Arm CCA Realm or other confidential VM)"]
    PLAN["Round planner + config signer"] --> AGG["SecAgg servers (per bucket)"]
    AGG --> ROB["Norm ceiling + geometric median"] --> OPT["Server optimizer (FedAvg/FedAdam)"]
  end
  PVM <-- "vsock" --> HOST
  HOST <-- "libteec" --> OPTEE
  HOST <-- "TLS: masked vectors, shares, evidence, receipts" --> AGG
```

**One round**, from a device's point of view:

1. The device is eligible (§12), checks in, and verifies the assimilator's attestation (§13).
2. It receives a signed `RoundConfig`. This contains the round sequence number, model hash, and the per-order RDP cost of this round, plus the public plan: shard, rand-k coordinates, scale, noise, buckets.
3. The guest VM trains the assigned shard for τ local steps (§4). It applies error feedback, clipping, rotation, scaling, conditional rounding and Skellam noise (§5 to §7).
4. SecAgg rounds 0 to 2 run, with keys signed by the guest's DICE leaf key (§6).
5. Before releasing its masked vector y, the guest signs H(round, y). The host asks the TrustZone ledger TA to charge the round, and the TA returns a receipt over the same hash (§9.4).
6. The server admits y only if both signatures verify and bind the same hash. The consistency and unmasking rounds then finish, and the server learns only bucket sums.
7. The assimilator filters bucket sums by the norm ceiling, takes the geometric median of bucket means, and applies the server optimizer (§8, §13).

## 3. Threat model

**Actors and capabilities**

| Actor | Capability | Trusted for |
|---|---|---|
| Assimilator operator | Fully malicious for *privacy*: sees all traffic, deviates from protocol, colludes with ≤ n_C clients per bucket | Liveness only |
| Host OS / malware on a device | Arbitrary code at EL1/EL0 in the normal world: reads/writes host memory, drops/reorders messages | Nothing |
| Device owner | Everything the host can do, plus chooses the device's data | Nothing (G4 protects against modified code, not honest code on chosen data) |
| Physical attacker | Breaks the TEE of a *small number* f of devices (fault injection, key extraction) | — |
| Network | Dolev-Yao | — |

**Trusted computing base (per device):** BootROM and fuse block; TF-A (EL3); OP-TEE OS and the ledger TA; pKVM (EL2) and pvmfw; the guest kernel and trainer, which are *measured*, not trusted blindly. The host kernel, Android/Linux userspace and the network are **outside** the TCB.

**Security properties targeted**

* **P1, input privacy.** A malicious server colluding with ≤ n_C clients per bucket learns nothing about an honest device's update beyond the sum over a set U₃ with |U₃| ≥ t_min.
* **P2, output privacy.** Every release involving a device, over its whole lifetime, is (ε, δ)-DP at the user level, even if the server chooses rounds adaptively and up to n_C colluders per bucket add no noise.
* **I1, code integrity.** Every admitted update was produced by reference-valued code on a non-debug, non-revoked device.
* **I2, budget integrity.** No device contributes more than its budget allows, and none contributes twice in a round, even with a malicious host.
* **R1, bounded influence.** A device that violates I1 (broken TEE) can shift an accepted shard update by a bounded amount, and by nothing if it's grossly malicious.

## 4. Breaking a model into device-sized jobs

*Module: `partition.py`*

### 4.1 Frozen base plus low-rank adapters

For each linear map $W_0\in\mathbb R^{d_\text{out}\times d_\text{in}}$ of the pretrained model, Lunashard learns a low-rank correction (LoRA, Hu et al. 2021):

$$W = W_0 + \tfrac{\alpha}{r} B A,\qquad A\in\mathbb R^{r\times d_\text{in}},\ B\in\mathbb R^{d_\text{out}\times r},\ r\ll \min(d_\text{in},d_\text{out}).$$

$W_0$ is shipped once, 4-bit quantised, inside the dm-verity-protected image. Its hash is part of the attested configuration, so a device can't train against a different base. Only $\Delta=\{A,B\}$ is federated. For a transformer with hidden size $h$, KV width $h_{kv}$ and FFN width $f$, adapting the q, k, v, o, gate, up and down projections gives, per layer:

$$P_\text{LoRA}^{(\ell)} = r\big[(h+h) + 2(h+h_{kv}) + (h+h) + 2(h+f) + (f+h)\big].$$

### 4.2 Sharding by layer range

The adapters are partitioned into $S$ shards by contiguous layer ranges $[a_j, b_j)$. The key observation is that the **cost of a shard depends on how deep it is**. To get gradients for the adapters of layer $a$, backpropagation has to traverse layers $a,\dots,L-1$ and the LM head. Layers below $a$ run forward-only, with no stored activations.

*Memory.* With activation checkpointing at layer boundaries, sequence length $s$, micro-batch $b$, activation width $\beta$ bytes, base precision $q$ bits and $P_j$ trainable parameters:

$$
M_j \;=\; \underbrace{\tfrac{q}{8}P_\text{base}}_{\text{frozen base}} \;+\; \underbrace{16\,P_j}_{\text{fp32 } w, g, m, v} \;+\; \underbrace{(L-a_j)\, s b h \beta}_{\text{checkpoints}} \;+\; \underbrace{s b\,(34h + 5 n_\text{heads} s)\tfrac{\beta}{2}}_{\text{one layer recomputed}} \;+\; \underbrace{4\,c\,V}_{\text{chunked logits}} \;+\; M_\text{rt}. \tag{4.3}
$$

The one-layer activation term is Korthikanti et al. (2022). The logits term uses chunked cross-entropy with chunk length $c$, so the $s\times V$ logits matrix is never materialised.

*Compute.* For $T=sb$ tokens, a forward pass costs about $2P_\text{base}T$ FLOPs. Activation-gradient backpropagation through the layers above $a_j$ costs $2P_{\ge a_j}T$, and recomputing their checkpointed forward costs another $2P_{\ge a_j}T$. Adapter weight gradients are $O(r/h)$ of that and are ignored:

$$F_j \approx 2P_\text{base}T + 4P_{\ge a_j}T + (L + 2(L-a_j))\cdot 4 s^2 h b. \tag{4.4}$$

So $M_j$ and $F_j$ both *decrease* with $a_j$: **top shards are cheap, bottom shards expensive** (see the table in `docs/PARAMETERS.md`). The spread is modest for the memory term, which the frozen base dominates, but large for compute.

### 4.3 Assignment

Let $x_{uj}\in\{0,1\}$ mean that device $u$ trains shard $j$ this round. Device $u$ has memory $m_u$, sustained throughput $\phi_u$ (after the thermal duty cycle, §12), and predicted window $w_u$. The assignment is

$$\max_x\ \min_j \sum_u x_{uj}\quad\text{s.t.}\quad \sum_j x_{uj}\le 1,\qquad x_{uj}=1\Rightarrow M_j\le m_u\ \wedge\ \Big\lfloor\tfrac{(w_u - t_\text{comm})\phi_u}{F_j}\Big\rfloor \ge \tau_\text{min}.$$

This max-min-coverage problem is an integer program. Lunashard uses the natural greedy: process devices from weakest to strongest, and give each one the feasible shard with the lowest current coverage, breaking ties toward the most expensive shard. Weak devices go first so that strong devices don't use up the cheap top shards, which are the only ones weak devices can take (`partition.assign`, tested in `tests/test_systems.py`).

### 4.4 Optimisation: block-coordinate federated averaging

Let $f(x)=\frac1N\sum_u f_u(x)$ over the adapter vector $x=(x_1,\dots,x_S)$. In round $t$, cohort $\mathcal C_j$ trains block $j$ for $\tau$ local SGD steps with step $\eta_l$. The server receives a noisy robust mean $\hat\Delta_j$ and sets

$$x_j^{t+1} = x_j^{t} + \eta_g\,\hat\Delta_j^t,\qquad \hat\Delta_j^t = \bar\Delta_j^t + \xi_j^t,\quad \mathbb E\,\xi_j^t=0,\ \mathbb E\|\xi_j^t\|^2 = d_j\sigma_\xi^2 .$$

Blocks that miss quorum keep their value, so the step is a randomised block-coordinate step with block-update probability $p_j$.

**Proposition 4.1 (descent with DP noise).** Assume $f$ is $L$-smooth, and that the noise $\xi^t$ is independent of the past and of $\bar\Delta^t$. Then the noise contributes exactly $\tfrac{L}{2}\eta_g^2 d\sigma_\xi^2$ per round to the expected descent inequality.

*Proof.* Smoothness gives $f(x+\eta_g\hat\Delta)\le f(x)+\eta_g\langle\nabla f(x),\hat\Delta\rangle+\tfrac{L}{2}\eta_g^2\|\hat\Delta\|^2$. Take expectations over $\xi$: the cross terms $\langle\nabla f,\xi\rangle$ and $\langle\bar\Delta,\xi\rangle$ vanish, and $\mathbb E\|\hat\Delta\|^2=\mathbb E\|\bar\Delta\|^2+d\sigma_\xi^2$. ∎

Combining this with standard local-SGD analyses for non-convex objectives (Karimireddy et al. 2020; Wang et al. 2021), and with block sampling (Nesterov 2012; Richtárik and Takáč 2014), gives a bound of the form

$$
\frac1T\sum_{t<T}\mathbb E\|\nabla f(x^t)\|^2 \;\lesssim\;
\underbrace{\frac{F_0}{p_\text{min}\,\eta_g\eta_l\tau T}}_{\text{optimisation}}
+\underbrace{\frac{L\eta_g\eta_l\,\sigma^2}{m}}_{\text{SGD noise}}
+\underbrace{L^2\eta_l^2\tau^2\big(\tfrac{\sigma^2}{\tau}+\zeta^2\big)}_{\text{client drift}}
+\underbrace{\frac{L\,\eta_g\,d\,\sigma_\xi^2}{\eta_l\tau}}_{\text{DP noise (Prop. 4.1)}}
+\ \mathcal E_\text{EF}
\tag{4.5}
$$

Here $F_0=f(x^0)-f^\star$, $\sigma^2$ is the stochastic-gradient variance, $\zeta^2$ is gradient heterogeneity, $m=\min_j|\mathcal C_j|$, and $\mathcal E_\text{EF}$ is the higher-order error-feedback term (§5). Only the DP term is derived in full here; the others carry the constants of the cited analyses. **Eq. (4.5) is what drives the parameter choices:** with $\sigma_\xi = zC\sqrt{B}/m$ (§7, §8), the DP term scales as $d z^2 C^2 B/m^2$, so the number of contributors per shard-round must grow like $z\sqrt{dB}$. That's why Lunashard uses buckets of thousands and shared rand-k ($d\to k$, §5).

## 5. Communication

*Module: `compression.py`, `rotation.py`*

**Shared random-k.** Top-k sparsification gives every device a different support, and secure aggregation needs aligned vectors, because masks make every message dense anyway. Lunashard instead draws one public index set $I_t\subset[d]$ with $|I_t|=k$ per (round, shard) from the round seed. Let $\mathcal S_I\in\{0,1\}^{k\times d}$ select those coordinates. Everyone sends $\mathcal S_{I_t}v$, and SecAgg runs in $\mathbb R^k$. For any fixed $v$,

$$\mathbb E_{I}\,\|v - \mathcal S_I^{\top}\mathcal S_I v\|^2 = \Big(1-\frac kd\Big)\|v\|^2,$$

so $\mathcal S_I^{\top}\mathcal S_I$ is a $\delta$-contraction with $\delta = k/d$.

**Error feedback.** Each device keeps a residual $e$ in DICE-sealed storage. It sends $c=\mathrm{clip}_C\big(\mathcal S_I(\Delta+e)\big)$ and updates $e \leftarrow \Delta + e - \mathcal S_I^{\top}c$. Mass is conserved: $\sum_t \mathcal S_{I_t}^{\top}c_t + e_T = \sum_t \Delta_t$ (tested). With a $\delta$-contractive compressor, EF-SGD keeps the uncompressed rate up to a term of order $\eta^2/\delta^2$ (Stich et al. 2018; Karimireddy et al. 2019). Clipping is applied *last*, so the DP sensitivity of each release is exactly $C$ whatever the residual size, and the clipped-off mass goes back into $e$.

**Rotation.** Before fixed-point encoding, the device applies $U=\frac{1}{\sqrt D}H_D\,\mathrm{diag}(\varsigma)$, where $H_D$ is the Walsh-Hadamard matrix, $D=2^{\lceil\log_2 k\rceil}$, and $\varsigma$ are Rademacher signs drawn from the public seed. $U$ is orthogonal, applied in $O(D\log D)$, and inverted by the server after aggregation (§6.3 explains why it's needed).

**Bits per device per round:** $D\cdot b$ for ring $\mathbb Z_{2^b}$, plus $O(k_\text{nbr}\log n)$ for keys and shares, against $32d$ for dense fp32. For decoder-1B shard 0 ($d=2.82$M, $k=5\%$, $b=32$) that's 1.0 MiB against 10.8 MiB.

## 6. Secure aggregation

*Module: `secagg.py`*

### 6.1 Protocol

Lunashard uses Bonawitz et al. (2017) with the sparse neighbour graph of SecAgg+ (Bell et al. 2020), attested identities, and a global consistency check. Write $N(u)$ for the neighbours of $u$, $t$ for the Shamir threshold within a neighbourhood, $R=2^b$, and $\mathrm{PRG}$ for ChaCha20 expanded into $\mathbb Z_R^D$.

| Round | Message |
|---|---|
| 0 Advertise | $u\to S$: $(c_u^{PK}, s_u^{PK})$, signed by $u$'s DICE leaf key, with the evidence chain |
| 1 ShareKeys | $u\to S\to v$: $\mathrm{AEAD}_{K(c_u,c_v)}\big(u,v,[s_u^{SK}]_v,[b_u]_v\big)$ for $v\in N(u)$ |
| 2 Masked | $u\to S$: $y_u = x_u + \mathrm{PRG}(b_u) + \sum_{v\in N(u)\cap U_2}\mathrm{sgn}(u,v)\,\mathrm{PRG}(s_{uv})$ |
| 3 Consistency | $u\to S$: $\mathrm{Sig}_u(\text{round}, U_3)$; $S$ forwards all signatures |
| 4 Unmask | $u\to S$: $[b_v]_u$ for $v\in U_3$, $[s_v^{SK}]_u$ for $v\in U_2\setminus U_3$ |

Here $s_{uv}=\mathrm{HKDF}(\mathrm{X25519}(s_u^{SK},s_v^{PK}))$, $\mathrm{sgn}(u,v)=+1$ if $u<v$ and $-1$ otherwise, and $[\cdot]_v$ is a Shamir share over $\mathrm{GF}(2^{521}-1)$. That field is large enough that a 32-byte key is one field element.

**Correctness.** Summing over $U_3$, every pairwise mask with both endpoints in $U_3$ appears twice with opposite signs and cancels. The server reconstructs $b_u$ for $u\in U_3$ and $s_v^{SK}$ for $v\in U_2\setminus U_3$, recomputes $s_{uv}$ for those pairs, and removes the rest:

$$\sum_{u\in U_3}y_u-\sum_{u\in U_3}\mathrm{PRG}(b_u)-\sum_{\substack{u\in U_3,\ v\in U_2\setminus U_3\\ v\in N(u)}}\mathrm{sgn}(u,v)\,\mathrm{PRG}(s_{uv}) \;=\; \sum_{u\in U_3}x_u \pmod R.$$

### 6.2 Fixed-point encoding and scale selection

*Module: `fixedpoint.py`*

A device sends $\tilde y_u = \mathrm{round}_\text{cond}(s\,U c_u) + \nu_u$, where $c_u$ is the clipped sub-vector ($\|c_u\|\le C$), $s$ is the public scale, and $\nu_u$ is its Skellam share (§7). Decoding is exact iff the integer sum stays in $[-2^{b-1},2^{b-1})$. If a bucket holds at most $n$ contributors, each adding noise variance $\mu/t'$ with $\mu=(z\Delta_2)^2$, and each coordinate of $Uc_u$ is bounded by $B_\infty$ (§6.3), then sufficient for every coordinate with tail factor $\kappa$ is

$$ n\big(sB_\infty + 1\big) + \kappa\, z\,\big(sC+\sqrt D\big)\sqrt{n/t'} \;<\; 2^{b-1}. \tag{6.2}$$

`choose_scale` returns the largest $s$ satisfying (6.2) with $\kappa=12$ (sub-Gaussian tail below $10^{-31}$ per coordinate). Wrap-around is impossible in practice, and precision is as high as the ring allows. For the worked example, $s\approx 9.2\times10^{6}$, so the quantisation step is $5.5\times 10^{-5}$ of a typical coordinate.

### 6.3 Why rotate: the flattening lemma

**Lemma 6.1.** For $\|x\|_2\le C$ and $U=\frac{1}{\sqrt D}H_D\mathrm{diag}(\varsigma)$ with Rademacher $\varsigma$, each coordinate satisfies $\Pr\big[|(Ux)_i|>\lambda\big]\le 2\exp\!\big(-\tfrac{D\lambda^2}{2C^2}\big)$. Hence, with probability $\ge1-\beta$,

$$\|Ux\|_\infty \le B_\infty := C\sqrt{\tfrac{2\ln(2D/\beta)}{D}}.$$

*Proof.* $(Ux)_i=\sum_j \varsigma_j\,\frac{H_{ij}x_j}{\sqrt D}$ is a Rademacher sum with coefficients $a_j$, where $\sum_j a_j^2=\|x\|^2/D$. Hoeffding's inequality gives the tail, and a union bound over $D$ coordinates gives the max. ∎

Without rotation, $B_\infty=C$, since one coordinate can carry the whole norm. Rotation shrinks $B_\infty$ by $\sqrt{D/(2\ln(2D/\beta))}$, about 60× for $D=2^{18}$, which buys 6 bits of precision in (6.2).

### 6.4 Security invariants and the consistency threshold

Honest clients enforce four invariants (`SecAggClient`):

1. **Never reveal both** $[b_v]$ and $[s_v^{SK}]$ for the same $v$.
2. **One view.** Sign at most one $U_3$. Reveal nothing unless at least $T_\text{cons}$ valid signatures from attested members of $U_2$ cover the same $U_3$, where

   $$T_\text{cons}=\Big\lfloor\frac{|U_2|+n_C}{2}\Big\rfloor+1. \tag{6.4}$$

   *Why it works:* if the server held $T_\text{cons}$ signatures on each of two different sets, the signer sets would overlap in at least $2T_\text{cons}-|U_2|>n_C$ members, so some honest client would have signed both. Invariant 2 rules that out. The counting argument is checked exhaustively for small sizes in the tests. See Bonawitz et al. §6 for the original active-security analysis.
3. **Enough survivors.** Reveal nothing unless $|U_3|\ge t_\text{min}$, where $t_\text{min}$ is the survivor count the DP noise was calibrated for (§7.3), and unless $|U_3\cap N(u)|\ge t$.
4. **Sybil resistance.** Accept a peer's keys only with a valid DICE chain (§9). The server can't fabricate "clients" to satisfy the thresholds, because every identity must chain to a manufacturer-endorsed DeviceID.

**Claim 6.2 (P1).** Suppose a malicious server colludes with at most $n_C$ clients per bucket, and every honest client has fewer than $t$ corrupt neighbours. Then the server's view can be simulated from $\sum_{u\in U_3}x_u$ for a single set $U_3$ with $|U_3|\ge\max(T_\text{cons}, t_\text{min})$. The argument follows the active-security proofs of Bonawitz et al. and Bell et al.: invariants 1 and 2 ensure the server holds at most one of the two secrets per honest client. Masks derived from unrevealed secrets are computationally indistinguishable from uniform under DDH on X25519 and PRG security. This is a proof sketch, not a mechanised proof.

### 6.5 Choosing the neighbourhood size

With a random $k$-regular graph, an honest client's neighbourhood has $\mathrm{Bin}(k,\gamma)$ corrupt members and $\mathrm{Bin}(k,1-p_\text{drop})$ survivors. Lunashard picks the smallest even $k$, and for it the smallest $t$, such that, with a union bound over $n$ clients,

$$ n\Pr[\mathrm{Bin}(k,\gamma)\ge t]\le\varepsilon_\text{priv},\qquad n\Pr[\mathrm{Bin}(k,1-p_\text{drop})<t]\le\varepsilon_\text{live}. \tag{6.5}$$

With $\gamma=0.05$, $p_\text{drop}=0.15$ and $\varepsilon=10^{-6}$, $k$ goes from 32 at $n=500$ to only 42 at $n=10^5$. The $\log n$ growth is what makes buckets of $10^4$ affordable (`scheduler.choose_degree`).

**Costs per round.** A client does $O(k)$ key agreements, $O(kD)$ PRG work, $O(k)$ shares, and $O(n)$ signature checks. The checks are independent of $D$; at $n=10^4$ that's about 0.3 s of Ed25519, plus checking each signer's DICE chain (about 7 signatures per peer, a few seconds at $n=10^4$, and cacheable across rounds). The server does $O(nD)$ PRG work to strip self-masks, which parallelises perfectly, plus $O(|U_2\setminus U_3|\,k\,D)$ for dropouts.

## 7. Differential privacy

*Module: `dp.py`, `fixedpoint.py`*

### 7.1 Neighbouring relation

Lunashard protects **devices (users), not examples**. Two executions are neighbours if one device's contribution to every round is replaced by the zero vector: the "zero-out" relation, under which the device's noise share is still present. Each round's release to the server is the set of bucket sums. A device is in exactly one bucket of one shard per round, so by parallel composition its per-round cost is that of a single bucket sum.

### 7.2 Sensitivity after rounding

Clipping and rotation give $\|sUc_u\|_2\le sC$. Stochastic rounding $\tilde v$ of $v$ satisfies $\mathbb E\tilde v=v$ and $|\tilde v_i-v_i|<1$. Write $\delta=\tilde v-v$. Then $\|\tilde v\|^2=\|v\|^2+2\langle v,\delta\rangle+\|\delta\|^2$. Hoeffding on the independent bounded terms gives, with probability $\ge 1-\beta$ each, $2\langle v,\delta\rangle\le \|v\|\sqrt{2\ln(1/\beta)}$ and $\|\delta\|^2\le \tfrac D4+\sqrt{\tfrac{D\ln(1/\beta)}{2}}$. Therefore

$$\Delta_2 = \min\Big\{sC+\sqrt D,\ \sqrt{s^2C^2+\tfrac D4+\sqrt{2\ln(1/\beta)}\big(sC+\tfrac{\sqrt D}{2}\big)}\Big\},\qquad \Delta_1\le\min\{\Delta_2^2,\sqrt D\,\Delta_2\}. \tag{7.2}$$

This matches Agarwal et al. (2021, Prop. 4.2). The $\Delta_1$ bound uses $|v_i|\le v_i^2$ for integers. *Conditional* rounding re-draws until $\|\tilde v\|\le\Delta_2$, so (7.2) holds deterministically for every released vector.

### 7.3 Distributed Skellam noise

The symmetric Skellam distribution $\mathrm{Sk}(\mu)=\mathrm{Poisson}(\mu/2)-\mathrm{Poisson}(\mu/2)$ has variance $\mu$ and is closed under addition. Each device adds $\mathrm{Sk}(\mu/t')$ per coordinate, with

$$t' = t_\text{min}-n_C,\qquad \mu=(z\Delta_2)^2 .$$

Clients refuse to unmask with fewer than $t_\text{min}$ survivors (invariant 3), and at most $n_C$ of the survivors are colluders who might add no noise. So any bucket sum the server can decode contains at least $t'$ honest shares, which is noise at least $\mathrm{Sk}(\mu)$. Nobody, the server included, ever sees a less noisy sum.

### 7.4 Rényi accounting

For integer $\alpha>1$ the multi-dimensional Skellam mechanism satisfies (Agarwal, Kairouz and Liu 2021, Cor. 3.6)

$$\varepsilon_\text{Sk}(\alpha)\;\le\;\frac{\alpha\Delta_2^2}{2\mu}+\min\Big\{\frac{(2\alpha-1)\Delta_2^2+6\Delta_1}{4\mu^2},\ \frac{3\Delta_1}{2\mu}\Big\}. \tag{7.4}$$

The first term is exactly the Gaussian RDP $\alpha/(2z^2)$, and the correction is $O(1/\mu)$. For the worked example ($\mu\approx 10^{15}$) it doesn't show at five decimals. RDP composes additively. Conversion uses Canonne, Kamath and Steinke (2020):

$$\varepsilon(\delta)=\min_\alpha\Big[\rho(\alpha)+\log\tfrac{\alpha-1}{\alpha}-\tfrac{\log\delta+\log\alpha}{\alpha-1}\Big].$$

**No amplification by sampling.** The Poisson-subsampled Gaussian bound (Mironov et al. 2019) would make each round far cheaper. It assumes, though, that participation is random and independent of everything else. In the wild, devices take part when they're idle and charging, which correlates with people's habits. Lunashard therefore charges the **full, unamplified cost** for every participation. The subsampled bound is in `dp.py` only for what-if planning.

### 7.5 The per-device Rényi filter

Fixed-horizon accounting is awkward here: rounds are adaptive, and each device takes part in an unpredictable subset of them. Lunashard uses **individual accounting with a Rényi filter** (Feldman and Zrnic 2021). Each device's TrustZone TA is provisioned with a fixed order $\alpha^\star$ and budget

$$B=\varepsilon^\star-\log\tfrac{\alpha^\star-1}{\alpha^\star}+\tfrac{\log\delta+\log\alpha^\star}{\alpha^\star-1},$$

and it accepts a round only if $\rho_{\alpha^\star}+\mathrm{cost}_{\alpha^\star}\le B$. The filter theorem says the device's entire adaptively chosen, adaptively stopped history is then $(\alpha^\star,B)$-RDP, hence $(\varepsilon^\star,\delta)$-DP (**P2**). Costs are integers in micro-RDP units, rounded *up* by the issuer, so integer arithmetic in the TA can never under-charge. $\alpha^\star$ is chosen at provisioning to maximise the number of affordable participations (`dp.best_filter_order`). For $z=4$, $\varepsilon^\star=8$, $\delta=10^{-9}$, that gives $\alpha^\star=6$ and **23 participations**.

## 8. Byzantine robustness under secure aggregation

*Module: `robust.py`*

### 8.1 The problem

Secure aggregation hides individual updates, so the usual defences that inspect each client (Krum, trimmed mean, norm checks) can't run at the server. Attestation (§9) is the first line of defence. This section bounds the damage from devices whose TEE is physically broken.

### 8.2 Buckets and the norm ceiling

The cohort for shard $j$ is split into $B$ buckets by a public random assignment, and SecAgg runs per bucket. For an all-honest bucket of $m$ survivors, $\|S_b\|\le m(C+\sqrt D/s)+\|\nu\|$, using the deterministic rounding bound. For the noise, the Laurent-Massart $\chi^2$ tail, with Skellam treated as Gaussian at $\mu\gg1$, gives $\|\nu\|\le\sigma(\sqrt D+\sqrt{2x})$ with probability $\ge1-e^{-x}$. The **norm ceiling** is therefore

$$\|S_b\|\;\le\;m\Big(C+\frac{\sqrt D}{s}\Big)+\sigma_b\big(\sqrt D+6\big),\qquad \sigma_b=\frac{\sqrt{m\mu/t'}}{s}, \tag{8.2}$$

with a false-rejection probability of $e^{-18}\approx1.5\times10^{-8}$ per bucket. A bucket that violates (8.2) *provably* contains a misbehaving member and is dropped. Within an accepted bucket, a malicious vector can shift the bucket mean by at most about $2C+2\sigma_b\sqrt D/m$.

### 8.3 Geometric median of bucket means and the price of robustness

The surviving bucket means are combined with the geometric median (Weiszfeld's algorithm). If at most a fraction $a<\tfrac12$ of the buckets is bad, and every good bucket mean is within $r$ of the true mean, then (Minsker 2015, Lemma 2.1)

$$\|\mathrm{GM}-\mu\|\le C_a\,r,\qquad C_a=\frac{1-a}{\sqrt{1-2a}}.$$

Each broken device spoils at most one bucket, so a shard-round tolerates fewer than $B/2$ *arbitrary* adversaries. Beyond that, the norm ceiling still caps each one's influence.

**The privacy-robustness trade-off.** The server learns $B$ sums instead of one, so each needs its own noise. The averaged update then carries per-coordinate noise $\sigma_\xi = zC\sqrt{B}/m$ instead of $zC/m$. **Robustness to $\lfloor (B-1)/2\rfloor$ adversaries costs a factor $\sqrt B$ in noise**, which enters (4.5) as a factor $B$. Lunashard defaults to $B=5$.

## 9. Attestation and the TrustZone ledger

*Modules: `attestation.py`, `tz_ledger.py`; C: `tee/`*

### 9.1 Boot chain and exception levels

```
EL3   TF-A BL31 (secure monitor)                 <- measured by BL2, which ROM measured
S-EL1 OP-TEE OS  ->  S-EL0 Lunashard ledger TA    <- TA signed; OP-TEE verifies before load
EL2   pKVM (protected KVM)                       <- part of the kernel image, verified via AVB (vbmeta)
EL1   host kernel (deprivileged by pKVM stage-2) <- untrusted
EL1g  protected VM: pvmfw -> guest kernel (dm-verity root) -> trainer
```

### 9.2 DICE layering

The fuse-held Unique Device Secret (UDS) is readable only by the BootROM. For each layer $L\to L{+}1$, with measurement $\mathrm{meas}$, configuration hash $H(\text{cfg})$, signing authority $\text{auth}$ and boot mode:

$$
\begin{aligned}
\mathrm{CDI}^\text{att}_{L+1}&=\mathrm{HKDF}\big(\mathrm{CDI}^\text{att}_L,\ \text{salt}=H(\mathrm{meas}\,\|\,H(\text{cfg})\,\|\,H(\text{auth})\,\|\,\text{mode}),\ \text{"CDI\_Attest"}\big)\\
\mathrm{CDI}^\text{seal}_{L+1}&=\mathrm{HKDF}\big(\mathrm{CDI}^\text{seal}_L,\ \text{salt}=H(H(\text{auth})\,\|\,\text{mode}),\ \text{"CDI\_Seal"}\big)\\
(sk,pk)_{L+1}&=\mathrm{Ed25519.KeyGen}\big(\mathrm{HKDF}(\mathrm{CDI}^\text{att}_{L+1},\text{"Key Pair"})\big),\qquad
\mathrm{cert}_{L+1}=\mathrm{Sig}_{sk_L}\big(pk_{L+1},\mathrm{meas},H(\text{cfg}),H(\text{auth}),\text{mode}\big).
\end{aligned}
$$

Layer $L$ erases $\mathrm{CDI}_L$ and $sk_L$ before jumping. This has three consequences, all tested:

* Modified code at any layer yields a different key *and* a measurement outside the reference values.
* Sealed state (the error-feedback residual, the scratch disk) survives a *signed update* of the trainer, because $\mathrm{CDI}^\text{seal}$ depends on the authority rather than the hash. Foreign code can't unseal it.
* The manufacturer endorses only the DeviceID key $pk_0$, at the factory.

The guest-kernel layer's configuration is the signed manifest containing the **dm-verity root hash** (§10), so the verifier learns exactly which root filesystem the trainer booted from.

### 9.3 Appraisal

The verifier checks the manufacturer endorsement, the revocation list, the chain shape (the exact layer sequence), every signature, `mode == NORMAL`, and each measurement and configuration against **reference values** published with each release. Production releases should log reference values in a transparency log, so anyone can check that every device runs the same published build. Freshness comes from signing $(\text{round\_id}, H(\text{payload}))$ with the leaf key.

### 9.4 The privacy-ledger TA

The TA (`tee/ta/lunashard_ta.c`, portable core `tee/ledger/ledger.c`) is about 600 lines of C. It holds:

* a device ECDSA-P256 key, generated in the TA and never exported;
* the assimilator's config-verification key, set once at provisioning;
* `last_seq`, `spent[17]`, `budget`, `α*`, in `TEE_STORAGE_PRIVATE_RPMB`.

`CHARGE(cfg, sig_server, H(y))` runs these steps:

1. Copy all inputs out of shared memory, to prevent double-fetch races.
2. Verify the server's ECDSA signature over `cfg`.
3. Require `cfg.round_seq > last_seq`.
4. Require `spent[α*] + cost[α*] ≤ budget`.
5. **Persist** the new state atomically, then sign a receipt over `(round_seq, round_id, H(y), spent[α*], budget, α*)`.

**Lemma 9.1 (I2).** Assume the TA's code and secure storage are intact, and RPMB rollback protection holds. Then (a) at most one receipt is ever issued per `round_seq`; (b) the sum of charged costs at $\alpha^\star$ never exceeds $B$; (c) a receipt is issued only for a config signed by the assimilator.

*Proof.* (a) `last_seq` strictly increases and is committed before any receipt is released. A crash after the commit loses the receipt but never the increment. RPMB's authenticated write counter prevents restoring an older state. (b) The check and the add are integer operations with overflow guards, and the state is committed only if the check passes. (c) This is step 2. ∎

**Binding (I1 ∧ I2).** The server admits $y$ only if the guest's evidence over $H(\text{round},y)$ *and* a TA receipt over the same hash both verify. A malicious host that lies to the TA about the hash produces a receipt that doesn't match, so all it can do is burn its own device's budget, which is privacy-safe. pKVM guests don't need SMC access to OP-TEE; the untrusted host is just the relay.

**Why not train inside TrustZone?** Secure-world carve-outs are tens of MiB, S-EL0 normally has no GPU or NPU access, and every added line enlarges the most privileged TCB on the device. TrustZone holds the *small, critical* state. The protected VM does the heavy lifting.

## 10. dm-verity

*Module: `verity.py`, `verity_cli.py`; script: `vm/build_guest_image.sh`*

### 10.1 Tree geometry

With data blocks of 4 KiB, SHA-256 digests (32 bytes, already a power of two) and hash blocks of 4 KiB, the fanout is $F=128$. Format version 1 hashes every node as $H(\text{salt}\,\|\,\text{block})$. For $N$ data blocks:

$$L=\min\{\ell: F^\ell\ge N\}=\lceil\log_{128}N\rceil,\qquad \#\text{hash blocks}=\sum_{j=0}^{L-1}\Big\lceil\frac{N}{F^{j+1}}\Big\rceil\approx\frac{N}{F-1}. \tag{10.1}$$

The space overhead is $1/127\approx0.787\%$, matching the table in `PARAMETERS.md`. A cold random read costs $L+1$ hashes: 4 for anything up to 8 GiB. The hash device stores levels top-first, after a 4 KiB superblock. `verity.py` reproduces this layout, and CI checks it byte-for-byte against `veritysetup`.

### 10.2 Security

In the random-oracle model, an adversary making $q$ hash queries finds a modified block that verifies with probability at most $(q+1)M/2^{256}$, where $M$ is the number of tree nodes. Each node is a second-preimage target. The per-image random salt prevents precomputation shared across images or devices. Integrity therefore reduces to the authenticity of the **root hash**, which Lunashard pins three ways:

1. The kernel command line carries `dm-mod.create="lunashard-root,,,ro,0 <sectors> verity 1 /dev/vda /dev/vdb 4096 4096 <N> 1 sha256 <root> <salt> 1 panic_on_corruption"` and `root=/dev/dm-0`. Any mismatching block panics the guest. The guest never sees unverified data.
2. The command line and root hash are in a signed manifest. The guest-kernel DICE layer measures that manifest as its configuration, so a different root hash means a different attested identity.
3. Optionally, kernels with `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG` can additionally check a PKCS#7 signature on the root hash against the built-in keyring (`root_hash_sig_key_desc`).

The frozen base weights $W_0$ live on the verity volume too, so a device can't train against tampered base weights either.

## 11. Hypervisor sandbox

*Directory: `vm/`*

**pKVM.** On Armv8 with pKVM, the hypervisor runs at EL2 and *deprivileges* the host kernel. The host runs under stage-2 translation that pKVM controls. Memory donated to a protected VM is unmapped from the host's stage-2 tables, so the host kernel, or an attacker who owns it, can't read or write guest pages. The SMMU is programmed by the hypervisor, so devices can't DMA into the guest either. pvmfw, the protected-VM firmware, verifies and measures the guest payload and extends the DICE chain into the VM.

**Guest hardening** (`vm/guest/`):

* read-only dm-verity root filesystem, `panic_on_corruption`;
* no network devices at all, enforced at init: the only channel is virtio-vsock;
* writable state only in tmpfs and a dm-crypt scratch disk keyed from $\mathrm{CDI}^\text{seal}$;
* an unprivileged trainer process with `no_new_privs` that installs its own seccomp allowlist once its imports are loaded, so `execve` can be left out entirely and sockets are limited to `AF_VSOCK`;
* a host-side cgroup with `cpu.max` set from the thermal duty cycle (§12), plus `nice 19` and idle I/O class, so the owner always wins.

**What each compromise yields**

| Compromised | Can | Cannot |
|---|---|---|
| Host OS | drop or delay messages, deny service, burn the device's own budget | read guest memory or data, forge evidence or receipts, alter $y$ |
| Guest (runtime exploit in the trainer) | send an arbitrary update: for integrity this equals a broken TEE, so §8 bounds it | exceed the budget or double-vote (TA), escape to the host (pKVM), read other devices' data |
| pKVM | read guest memory on that device | forge TA receipts or budget, affect other devices |
| TA / OP-TEE (physical attack) | forge receipts, skip noise: a "broken TEE" device | escape the norm ceiling and median (§8) |

**Side channels.** Cache-timing and power side channels between host and guest are outside pKVM's guarantees. Crypto uses constant-time primitives (X25519, ChaCha20, AES-GCM). What the server ultimately sees is DP-noised, so a side channel that leaks the *update* is bounded by the same budget once it's released. Leaking the *raw data* through a side channel is residual risk. Tier-A devices should pin guest vCPUs to dedicated cores.

**Hardware tiers** (detail in `vm/README.md`): **A**, TrustZone with RPMB plus pKVM protected VM; **B**, TrustZone with RPMB plus a non-protected KVM VM; **C**, no isolating TEE (including Raspberry Pi OP-TEE ports, which lack a secure-memory controller), excluded. Privacy against the server holds for every admitted tier. The tier only changes how far the device's own host is trusted with its local data.

## 12. Scheduling, energy and thermals

*Module: `scheduler.py`*

**Eligibility:** charging ∧ battery ≥ 80% ∧ screen off ∧ idle ≥ 10 min ∧ unmetered network ∧ temperature ≤ 35 °C ∧ free memory ≥ the shard's $M_j$.

**Window.** From the device's history of idle-charging sessions $W$ (conditioned on already having lasted 10 minutes), use the empirical quantile $w_p$ with $\Pr[W\ge w_p]\ge 1-p$. The local step count is

$$\tau=\Big\lfloor\frac{(w_p-t_\text{comm})\,d_\text{duty}}{t_\text{step}}\Big\rfloor,$$

so the job finishes before the owner returns with probability $\ge1-p$.

**Thermal cap.** Use a first-order RC model with thermal resistance $R$, capacitance $C$, ambient $T_a$ and start temperature $T_0$. At constant power $P$, $T(t)=T_a+(T_0-T_a)e^{-t/RC}+PR(1-e^{-t/RC})$, which is monotone in $t$. Requiring $T(w)\le T_\text{max}$ gives

$$P_\text{cap}=\frac{T_\text{max}-T_a-(T_0-T_a)e^{-w/RC}}{R\,(1-e^{-w/RC})},\qquad d_\text{duty}=\mathrm{clip}_{[0,1]}\frac{P_\text{cap}-P_\text{idle}}{P_\text{train}-P_\text{idle}}. \tag{12.1}$$

For an illustrative phone ($R=8$ K/W, $C=40$ J/K, $T_\text{max}=38$ °C), $P_\text{cap}=1.63$ W and $d_\text{duty}=0.32$. The guest's cgroup quota is set to $d_\text{duty}$.

**Cohort over-provisioning.** To finish with $n$ survivors with probability $1-\varepsilon$, invite the smallest $n'$ with $\Pr[\mathrm{Bin}(n',1-p_\text{drop})\ge n]\ge1-\varepsilon$. For example, $n'=11{,}986$ for $n=10^4$ at $p_\text{drop}=0.15$ and $\varepsilon=10^{-6}$. Liveness of the consistency check needs $(1-p_\text{drop})>(1+\gamma)/2$, i.e. $p_\text{drop}<(1-\gamma)/2$.

**Selection bias.** Devices that are idle more often contribute more until their budget runs out. The Rényi filter caps every device equally, which also caps the over-representation of heavy chargers in the model.

## 13. The assimilator

*Module: `server.py`*

The assimilator is deliberately small. It plans rounds and signs `RoundConfig`s, runs one SecAgg server per bucket (these scale out horizontally as edge aggregators), decodes $\frac1s U^{\top}(\cdot)$, applies the norm ceiling and the geometric median, and takes a server-optimizer step. With FedAdam (Reddi et al. 2021):

$$m\leftarrow\beta_1m+(1-\beta_1)\hat\Delta,\quad v\leftarrow\beta_2v+(1-\beta_2)\hat\Delta^2,\quad x\leftarrow x+\eta_g\frac{m}{\sqrt v+\tau}.$$

The assimilator runs inside an **Arm CCA Realm** (or another confidential VM). Before joining, devices verify its attestation token: the platform token plus a realm token carrying the Realm Initial Measurement. That protects the signing key for round configs and gives operators accountability. **Privacy doesn't depend on it**, though: P1 and P2 hold against a fully malicious assimilator.

**Compute moved off the data centre.** Per device-night on decoder-1B, about 1,600 steps at about 3.4 TFLOP each is about 5 PFLOP. With 170,000 devices per round (4 shards × 5 buckets × 8,500), that's about $9\times10^{20}$ FLOP per round, on the order of 600 H100-hours at 40% utilisation, done on hardware that already exists and is otherwise idle. Per bucket, the assimilator itself does $O(nD)$ additions and PRG expansions.

## 14. Worked example and simulation

**Planning model** (`docs/PARAMETERS.md`, generated by `scripts/plan_deployment.py`):

| | decoder-1B (1.24B) | decoder-3B (3.21B) |
|---|---|---|
| trainable per shard (r=16, 4 shards) | 2.82M | 6.08M |
| peak device memory | 1.14 to 1.17 GiB | 2.19 to 2.25 GiB |
| step time at 0.5 TFLOP/s | 4.7 to 7.8 s | 11.4 to 20.3 s |
| upload per round (5% rand-k, 32-bit ring) | 1.0 MiB | about 2 MiB |
| participations per device at (8, 10⁻⁹), z = 4 | 23 | 23 |
| SecAgg+ neighbours at n = 10⁴ | 40 | 40 |

**End-to-end simulation** (`python -m lunashard.simulate --compare-plain`). 1,500 devices, non-IID (Dirichlet 0.5), 30 rounds, about 30% nightly availability, 8% dropout. Two devices have broken TEEs and send scaled adversarial vectors; two run tampered trainer images. Every cryptographic step is real.

| | Lunashard (secure agg + DP + robust) | Plain FedAvg (no privacy, no defences) |
|---|---|---|
| final test accuracy | **0.736** | 0.750 |
| privacy | (8, 10⁻⁶) user-level, enforced per device by the TA filter | none |
| tampered images admitted | 0 (every attempt rejected at attestation) | n/a |
| buckets containing a broken-TEE device | 13 of 13 rejected by the norm ceiling, none accepted | n/a |

```
round    acc  contrib attest_fail budget_ref rej_bkts
    1  0.408      410           0          0        0
    4  0.516      297           1          0        1
   10  0.652      394           0          0        0
   18  0.704      318           1          0        1
   24  0.727      151           0          0        1
   28  0.731      195           0          0        0
   30  0.736      190           0          0        0
final accuracy 0.736; every device is (8.00, 1e-06)-DP; max budget used 97%
buckets rejected by the norm-ceiling test: 13; attestation rejections: 16
reference non-private FedAvg accuracy: 0.750
```

Two effects are visible late in the run. First, contributors fall as device budgets run out (the Rényi filter at work), which is why a real deployment needs a population much larger than one round's cohort. Second, as cohorts shrink, shards fall back to one or two buckets, so a single rejected bucket removes a large share of a round's contributors: round 24 kept only 151. If every bucket of a shard contains a broken-TEE device, that shard doesn't move at all that round. That's the $B/2$ limit of §8.3 in miniature, and it's why production sizing keeps $B\ge5$.

## 15. Security analysis summary

| Attack | Defence | Residual risk |
|---|---|---|
| Server inspects one device's update | SecAgg (P1), Sybil-free via DICE | collusion beyond $n_C$ per bucket |
| Server isolates a device by declaring the others dropped | $t_\text{min}$ and $T_\text{cons}$ checks, neighbourhood threshold | none within the model |
| Server shows different views to different clients | one-view signatures, $T_\text{cons}$ (6.4) | none within the model |
| Membership or reconstruction attack on sums | distributed Skellam DP (P2), unamplified accounting | ε = 8 is a meaningful but not tiny guarantee |
| Many rounds wear privacy down | TA Rényi filter, RPMB anti-rollback | budget renewal policy is an operator decision; disclose it |
| Modified trainer or kernel | DICE measurement + dm-verity + reference values (I1) | bugs in reference-valued code |
| Host replays or forges a contribution | TA anti-replay + receipt binding (I2) | DoS |
| Broken TEE sends a huge update | norm ceiling (8.2) | — |
| Broken TEE sends a subtle update | influence ≤ about 2C per bucket; geometric median over B buckets | > B/2 broken devices in one shard-round |
| Side channel on the device | constant-time crypto, DP on outputs, core pinning | raw-data leakage on Tier-B hosts |
| Supply chain (malicious build) | reproducible builds, transparency-logged reference values | the transparency log must actually be monitored |

## 16. Limitations

* **Not a pretraining replacement** (§1). The base model comes from somewhere else, and adapters limit what can be learned.
* **ε = 8 per device.** That's a meaningful guarantee, but far from ε ≈ 1. Lower ε needs larger cohorts (Eq. 4.5) or fewer participations per device.
* **Robustness is per shard-round.** More than $B/2$ broken TEEs in one shard-round defeats the median. Zero-knowledge range proofs on inputs (ACORN-robust, RoFL, EIFFeL) would remove that limit at a large compute cost and are on the roadmap.
* **Hardware heterogeneity.** pKVM protected VMs and RPMB aren't available everywhere. Tier B trusts the host with the device's own data.
* **Proofs are sketches.** Claim 6.2 and Lemma 9.1 aren't mechanised. The TA hasn't been formally verified or independently audited.
* **The reference implementation is a simulator.** The networked transport (guest ↔ vsock relay ↔ assimilator RPC) and on-device kernels are milestones M2 and M3 in the [roadmap](ROADMAP.md).

## 17. References

* Agarwal, Kairouz, Liu. *The Skellam Mechanism for Differentially Private Federated Learning.* NeurIPS 2021.
* Bell, Bonawitz, Gascón, Lepoint, Raykova. *Secure Single-Server Aggregation with (Poly)Logarithmic Overhead.* CCS 2020.
* Bonawitz et al. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* CCS 2017.
* Canonne, Kamath, Steinke. *The Discrete Gaussian for Differential Privacy.* NeurIPS 2020.
* Feldman, Zrnic. *Individual Privacy Accounting via a Rényi Filter.* NeurIPS 2021.
* Hu et al. *LoRA: Low-Rank Adaptation of Large Language Models.* ICLR 2022.
* Kairouz, Liu, Steinke. *The Distributed Discrete Gaussian Mechanism for Federated Learning with Secure Aggregation.* ICML 2021.
* Karimireddy et al. *SCAFFOLD: Stochastic Controlled Averaging for Federated Learning.* ICML 2020.
* Karimireddy, Rebjock, Stich, Jaggi. *Error Feedback Fixes SignSGD and other Gradient Compression Schemes.* ICML 2019.
* Korthikanti et al. *Reducing Activation Recomputation in Large Transformer Models.* 2022.
* Laurent, Massart. *Adaptive estimation of a quadratic functional by model selection.* Ann. Statist. 2000.
* Minsker. *Geometric median and robust estimation in Banach spaces.* Bernoulli 2015.
* Mironov, Talwar, Zhang. *Rényi Differential Privacy of the Sampled Gaussian Mechanism.* 2019.
* Nesterov. *Efficiency of coordinate descent methods on huge-scale optimization problems.* SIAM J. Optim. 2012.
* Reddi et al. *Adaptive Federated Optimization.* ICLR 2021.
* Richtárik, Takáč. *Iteration complexity of randomized block-coordinate descent methods.* Math. Program. 2014.
* Stich, Cordonnier, Jaggi. *Sparsified SGD with Memory.* NeurIPS 2018.
* Wang et al. *A Field Guide to Federated Optimization.* 2021.
* Trusted Computing Group. *DICE Layering Architecture*; Open DICE profile; Android Virtualization Framework (pKVM, pvmfw) documentation.
* Linux kernel documentation: *dm-verity*, *dm-init*; cryptsetup `veritysetup`.
* GlobalPlatform. *TEE Internal Core API Specification v1.3*; OP-TEE documentation (secure storage, RPMB).
* Arm. *Confidential Compute Architecture* (Realm Management Extension) specification.

# Sandbox: the trainer guest VM

Training runs inside a VM, never in the device's normal OS and never inside TrustZone.

TrustZone (OP-TEE) is the right place for **small, critical secrets and counters**: device keys, the privacy ledger, monotonic round counters. It is the wrong place for training. Secure-world memory carve-outs are tens of MiB, there is usually no GPU/NPU access from S-EL0, and every line of code you add there enlarges the most privileged trusted computing base on the device. So Lunashard splits the work:

| Component | Where | Why |
|---|---|---|
| Ledger TA (`tee/ta`) | TrustZone, S-EL0 under OP-TEE | tiny, must survive a compromised kernel *and* hypervisor bugs |
| Trainer (`python/lunashard/client.py` logic) | pKVM **protected VM** (EL1 guest) | needs GBs of RAM, must be isolated from the host OS |
| Relay | host OS (untrusted) | moves bytes over vsock ↔ network ↔ libteec |

## Files

| File | Purpose |
|---|---|
| `build_guest_image.sh` | ext4 rootfs → dm-verity hash tree → signed manifest → kernel cmdline with `dm-mod.create` |
| `crosvm/run_trainer_pvm.sh` | launches the guest with `--protected-vm`, read-only disks, vsock only, cgroup CPU quota from the thermal duty cycle |
| `android/vm_config.json` | the same guest for the Android Virtualization Framework (`vm run`) |
| `guest/lunashard-init` | guest PID 1: verifies there's no network, opens DICE-sealed scratch storage, drops privileges, applies seccomp |
| `guest/trainer.seccomp` | syscall allowlist (sockets restricted to `AF_VSOCK`) |

## Deployment tiers

Not every device has pKVM. Lunashard admits three tiers and the verifier knows which one it is talking to from the DICE chain:

| Tier | Isolation | Example hardware | Policy |
|---|---|---|---|
| **A** | TrustZone ledger + pKVM protected VM + dm-verity | Android phones whose AVF supports protected VMs (check `ro.boot.hypervisor.protected_vm.supported`) | full participation |
| **B** | TrustZone ledger + KVM (non-protected) VM + dm-verity | Armv8 boards with a real TrustZone address-space controller (TZC-400 or equivalent) and RPMB-capable eMMC/UFS running OP-TEE, e.g. NXP i.MX8M or Rockchip RK3588 boards | participates; host is trusted for the *confidentiality of the device's own data* but cannot forge receipts or exceed the privacy budget |
| **C** | no TEE, or a TEE without memory isolation | anything else, including Raspberry Pi OP-TEE ports (no secure-memory controller; OP-TEE documents them as non-secure) | excluded by default (cannot hold a budget the server can trust) |

Isolation strength differs, but the **server-side guarantees do not**: privacy against the assimilator comes from secure aggregation plus distributed DP, which hold for every admitted tier. The tier only changes how much you rely on the device itself to keep its local data and residuals private from its own host OS.

## Channel between guest and TA

pKVM protected guests usually can't make SMCs to OP-TEE directly. Lunashard therefore doesn't need them to:

1. The guest computes the masked update `y` and signs `H(round_id, y)` with its DICE leaf key (evidence).
2. The host relay passes `(RoundConfig, server signature, H(y))` to the TA through libteec (`tee/host`).
3. The TA checks the server's signature, round sequence and budget, commits its state, and signs a receipt over the same `H(y)`.
4. The server accepts `y` only if the guest evidence **and** the TA receipt bind the same hash.

A malicious host can drop or delay messages. It cannot alter `y` without breaking the guest signature, cannot obtain a receipt for a different `y` without that receipt failing to match, and cannot replay an old receipt. Lying to the TA only burns the device's own budget, which is privacy-safe.

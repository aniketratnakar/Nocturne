# Ledger test under QEMU (roadmap M1)

Boots OP-TEE's `qemu_v8` target, installs the ledger TA, and checks provisioning, charging, replay, bad signatures, budget exhaustion and the signed receipts.

You need Linux, about 40 GB of free disk, `expect`, `repo`, and the [OP-TEE build prerequisites](https://optee.readthedocs.io/en/latest/building/prerequisites.html). The first OP-TEE build takes a long time; later runs only rebuild the TA.

```bash
mkdir -p ~/optee && cd ~/optee
repo init -u https://github.com/OP-TEE/manifest.git -m qemu_v8.xml && repo sync -j4
cd build && make -j2 toolchains && make -j"$(nproc)" all QEMU_VIRTFS_ENABLE=y

cd /path/to/Nocturne
python3 -m pip install numpy cryptography
tests/qemu/run.sh ~/optee
```

**Not covered:** rollback protection. QEMU has no RPMB, so this build stores the ledger in normal-world storage. Testing that needs emulated RPMB or a board (M4).

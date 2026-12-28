# Building and running

## 1. Reference implementation (any machine)

```bash
python3 -m pip install numpy cryptography pytest
make test          # pytest + C ledger unit tests
make sim-quick     # small end-to-end run
make plan          # regenerate docs/PARAMETERS.md
```

## 2. TrustZone ledger TA (OP-TEE)

You need an OP-TEE build tree (see the OP-TEE "build" repository; the QEMU-armv8 target is the easiest place to start).

```bash
# Trusted application
make -C tee/ta CROSS_COMPILE=aarch64-linux-gnu- \
     TA_DEV_KIT_DIR=$OPTEE_OS/out/arm/export-ta_arm64
# -> tee/ta/4d3af643-48b4-4f08-bf8e-6e213831330b.ta   (install to /lib/optee_armtz/)

# Normal-world client
make -C tee/host CROSS_COMPILE=aarch64-linux-gnu- TEEC_EXPORT=$OPTEE_CLIENT/out/export/usr
```

The TA signing key in the dev kit defaults to OP-TEE's well-known development key. **Replace it** for anything real (`TA_SIGN_KEY=`), and publish the TA hash as a reference value.

Storage defaults to `TEE_STORAGE_PRIVATE_RPMB`. On boards without an eMMC/UFS RPMB partition (and on QEMU), build with `CFLAGS_NOCT=-DNOCT_STORAGE=TEE_STORAGE_PRIVATE_REE`. Rollback protection of the ledger is then lost, so only do this for development.

To run the TA in QEMU end to end, see [tests/qemu](../tests/qemu/README.md).

Provisioning, done once at the factory or enrolment station:

```bash
# server_pub.bin: the assimilator's config-signing key, P-256 X||Y (64 bytes)
nocturne-ledger provision server_pub.bin <order_index> <budget_micro> device_pub.bin
```

`order_index` and `budget_micro` come from `nocturne.dp.best_filter_order` / `filter_budget_for` (see `simulate.provision_budget`). Register `device_pub.bin` with the assimilator.

## 3. Guest image (dm-verity)

```bash
openssl genpkey -algorithm ed25519 -out release.pem
vm/build_guest_image.sh path/to/rootfs out/ release.pem
cat out/cmdline.txt     # dm-mod.create=... root=/dev/dm-0
```

If `veritysetup` is missing, the script falls back to `python -m nocturne.verity_cli`, which writes the same on-disk format. Check an image with:

```bash
PYTHONPATH=python python3 -m nocturne.verity_cli verify out/rootfs.img out/rootfs.hash $(grep ROOT_HASH out/verity.env | cut -d= -f2)
```

## 4. Running the guest

* **Linux + crosvm (pKVM host):** `vm/crosvm/run_trainer_pvm.sh out/ Image`
* **Android (AVF):** push `Image`, `rootfs.img`, `rootfs.hash` and `scratch.img` to `/data/local/tmp/nocturne/`, then `adb shell /apex/com.android.virt/bin/vm run vm/android/vm_config.json`.

Check whether a device supports protected VMs with `adb shell getprop ro.boot.hypervisor.protected_vm.supported`.

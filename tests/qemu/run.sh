#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Proprietary
# Build the ledger TA and client against an OP-TEE qemu_v8 tree and test them
# in QEMU. Usage: tests/qemu/run.sh /path/to/optee   (see README.md)
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 OPTEE_ROOT" >&2; exit 2; }
optee=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
kit=$optee/optee_os/out/arm/export-ta_arm64
teec=$optee/out-br/staging/usr
cross=${CROSS_COMPILE:-$optee/toolchains/aarch64/bin/aarch64-linux-gnu-}

for need in "$kit/mk/ta_dev_kit.mk" "$teec/include/tee_client_api.h" "${cross}gcc"; do
	[ -e "$need" ] || { echo "missing $need: build OP-TEE first (README.md)" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
share=$work/share
export PYTHONPATH=$root/python
python3 "$root/tests/qemu/vectors.py" gen "$share"

# Build a copy, so objects never land in the source tree. QEMU has no RPMB:
# this build uses normal-world storage, which has no rollback protection.
cp -r "$root/tee" "$work/tee"
make -C "$work/tee/ta" CROSS_COMPILE="$cross" TA_DEV_KIT_DIR="$kit" \
	CFLAGS_NOCT=-DNOCT_STORAGE=TEE_STORAGE_PRIVATE_REE
make -C "$work/tee/host" CROSS_COMPILE="$cross" TEEC_EXPORT="$teec"
cp "$work"/tee/ta/*.ta "$work/tee/host/nocturne-ledger" "$root/tests/qemu/guest_test.sh" "$share/"

make -C "$optee/build" -f "$root/tests/qemu/nocturne.mk" nocturne-boot NOCT_SHARE="$share" NOCT_ROOT="$root"
python3 "$root/tests/qemu/vectors.py" verify "$share"
echo "QEMU ledger test passed"

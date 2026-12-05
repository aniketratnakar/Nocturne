#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Proprietary
# Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
#
# Build the Lunashard trainer guest: a read-only ext4 root filesystem protected by
# dm-verity, a signed manifest binding the verity root hash, and the kernel
# command line that makes the guest kernel refuse to run anything else.
#
#   vm/build_guest_image.sh <rootfs_dir> <out_dir> <signing_key.pem>
#
# Produces in <out_dir>:
#   rootfs.img         ext4, read-only, block size 4096
#   rootfs.hash        dm-verity hash device (superblock + tree, top level first)
#   verity.env         ROOT_HASH, SALT, DATA_BLOCKS, TABLE
#   cmdline.txt        guest kernel parameters (dm-mod.create=..., root=/dev/dm-0)
#   manifest.json      {root_hash, salt, data_blocks, kernel_sha256, cmdline_sha256}
#   manifest.sig       signature over manifest.json with <signing_key.pem>
#
# The manifest hash is what the guest-kernel DICE layer measures as its
# *configuration* (attestation.py: Component("guest-kernel", config=...)), so a
# verifier learns exactly which root filesystem the trainer ran from.
set -euo pipefail

ROOTFS_DIR=${1:?rootfs dir}
OUT=${2:?out dir}
KEY=${3:?signing key (PEM, ed25519 or EC P-256)}
KERNEL=${KERNEL:-}
SIZE_MB=${SIZE_MB:-768}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"

echo "[1/5] creating ext4 image (${SIZE_MB} MiB)"
truncate -s "${SIZE_MB}M" "$OUT/rootfs.img"
# -E root_owner, no journal (read-only fs), deterministic UUID/hash seed for reproducibility
mkfs.ext4 -q -F -b 4096 -O ^has_journal -E root_owner=0:0,hash_seed=6c756e61-7368-6172-6400-000000000001 \
  -U 6c756e61-7368-6172-6400-000000000000 -d "$ROOTFS_DIR" "$OUT/rootfs.img"

SALT=${SALT:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}
echo "[2/5] building dm-verity tree (salt $SALT)"
if command -v veritysetup >/dev/null; then
  veritysetup format --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
    --salt="$SALT" "$OUT/rootfs.img" "$OUT/rootfs.hash" > "$OUT/veritysetup.log"
  ROOT_HASH=$(awk '/Root hash:/{print $3}' "$OUT/veritysetup.log")
else
  echo "      veritysetup not found; using the bundled Python implementation"
  PYTHONPATH="$HERE/../python" python3 -m lunashard.verity_cli format "$OUT/rootfs.img" "$OUT/rootfs.hash" \
    --salt "$SALT" > "$OUT/veritysetup.log"
  ROOT_HASH=$(awk '/Root hash:/{print $3}' "$OUT/veritysetup.log")
fi
DATA_BLOCKS=$(( $(stat -c %s "$OUT/rootfs.img") / 4096 ))
SECTORS=$(( DATA_BLOCKS * 8 ))
# hash_start_block = 1: the tree follows the 4 KiB superblock on the hash device
TABLE="0 $SECTORS verity 1 /dev/vda /dev/vdb 4096 4096 $DATA_BLOCKS 1 sha256 $ROOT_HASH $SALT 1 panic_on_corruption"

echo "[3/5] writing kernel command line"
cat > "$OUT/verity.env" <<EOF
ROOT_HASH=$ROOT_HASH
SALT=$SALT
DATA_BLOCKS=$DATA_BLOCKS
TABLE="$TABLE"
EOF
# dm-mod.create = "<name>,<uuid>,<minor>,<flags>,<table>"   (Documentation/admin-guide/device-mapper/dm-init.rst)
CMDLINE="console=hvc0 panic=-1 ro dm-mod.waitfor=/dev/vda,/dev/vdb dm-mod.create=\"lunashard-root,,,ro,$TABLE\" root=/dev/dm-0 rootfstype=ext4 init=/sbin/lunashard-init lockdown=confidentiality module.sig_enforce=1"
printf '%s\n' "$CMDLINE" > "$OUT/cmdline.txt"

echo "[4/5] writing manifest"
KSHA=null
if [ -n "$KERNEL" ]; then KSHA="\"$(sha256sum "$KERNEL" | cut -d' ' -f1)\""; fi
cat > "$OUT/manifest.json" <<EOF
{
  "format": "lunashard-guest-manifest/v1",
  "root_hash": "$ROOT_HASH",
  "salt": "$SALT",
  "data_blocks": $DATA_BLOCKS,
  "hash_algorithm": "sha256",
  "kernel_sha256": $KSHA,
  "cmdline_sha256": "$(sha256sum "$OUT/cmdline.txt" | cut -d' ' -f1)"
}
EOF

echo "[5/5] signing manifest"
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$OUT/manifest.json" -out "$OUT/manifest.sig" 2>/dev/null \
  || openssl dgst -sha256 -sign "$KEY" -out "$OUT/manifest.sig" "$OUT/manifest.json"

echo "done: root hash $ROOT_HASH"

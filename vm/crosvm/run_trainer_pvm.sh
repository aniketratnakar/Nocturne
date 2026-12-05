#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Proprietary
# Copyright (c) 2026 Aniket Ratnakar. All rights reserved.
#
# Launch the trainer as a *protected* VM under pKVM with crosvm (Linux hosts and
# Android devices with AVF). Flags follow current upstream crosvm; check
# `crosvm run --help` on your build, as option spellings change between releases.
#
#   vm/crosvm/run_trainer_pvm.sh <image_dir> <kernel> [mem_mib] [cpus]
#
# Isolation properties (whitepaper §11):
#   --protected-vm   pKVM unmaps guest memory from the host stage-2 tables: the
#                    host kernel (and anything that compromises it) cannot read
#                    or write guest pages; pvmfw verifies and measures the payload.
#   block devices    rootfs + hash device attached read-only; the guest kernel
#                    enforces dm-verity, so a modified image panics on first read.
#   no network       the only channel is virtio-vsock to the host relay, which
#                    carries end-to-end authenticated SecAgg traffic and ledger
#                    requests; the host sees only ciphertext and masked vectors.
#   CPU/memory caps  the VM's vCPUs run in a cgroup with a cpu.max quota set by
#                    the duty cycle computed in scheduler.duty_cycle().
set -euo pipefail
IMG=${1:?image dir from build_guest_image.sh}
KERNEL=${2:?guest kernel Image}
MEM=${3:-3072}
CPUS=${4:-4}
CID=${CID:-42}
CGROUP=${CGROUP:-/sys/fs/cgroup/lunashard}
DUTY=${DUTY:-0.6}   # fraction of CPU time, from the thermal model

mkdir -p "$CGROUP"
PERIOD=100000
QUOTA=$(python3 -c "print(int($DUTY * $CPUS * $PERIOD))")
echo "$QUOTA $PERIOD" > "$CGROUP/cpu.max"
echo "$(( MEM * 1024 * 1024 + 256 * 1024 * 1024 ))" > "$CGROUP/memory.max"
echo $$ > "$CGROUP/cgroup.procs"

# Lowest scheduling priority: the device owner always wins.
exec nice -n 19 ionice -c 3 crosvm run \
  --protected-vm \
  --mem "$MEM" \
  --cpus "$CPUS" \
  --block "path=$IMG/rootfs.img,ro=true" \
  --block "path=$IMG/rootfs.hash,ro=true" \
  --block "path=$IMG/scratch.img" \
  --vsock "cid=$CID" \
  --params "$(cat "$IMG/cmdline.txt")" \
  --serial type=stdout,hardware=virtio-console,console=true \
  "$KERNEL"

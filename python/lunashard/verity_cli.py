"""Command-line dm-verity tool (a dependency-free subset of ``veritysetup``).

    python -m lunashard.verity_cli format <data.img> <hash.img> [--salt HEX] [--uuid UUID]
    python -m lunashard.verity_cli verify <data.img> <hash.img> <root_hex>

``format`` writes a veritysetup-compatible hash device (superblock + tree) and
prints the root hash, salt and the dm table line. Used by vm/build_guest_image.sh
when cryptsetup is not installed, and cross-checked against veritysetup in CI.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

from .verity import SB_FMT, VerityTree, build_hash_tree, hash_device_image, kernel_table, verify_block


def _read_data(path: str, block: int) -> bytes:
    data = open(path, "rb").read()
    if len(data) % block:
        sys.exit(f"{path}: size {len(data)} is not a multiple of {block}")
    return data


def cmd_format(a) -> None:
    data = _read_data(a.data, a.block_size)
    salt = bytes.fromhex(a.salt) if a.salt else os.urandom(32)
    tree = build_hash_tree(data, salt, a.block_size, a.block_size)
    with open(a.hash, "wb") as f:
        f.write(hash_device_image(tree, with_superblock=True, dev_uuid=a.uuid))
    print(f"Root hash:\t{tree.root_hash.hex()}")
    print(f"Salt:\t\t{salt.hex()}")
    print(f"Data blocks:\t{tree.data_blocks}")
    print(f"Levels:\t\t{tree.levels}")
    print(f"Table:\t\t{kernel_table(tree, '/dev/vda', '/dev/vdb', hash_start_block=1)}")


def cmd_verify(a) -> None:
    hdev = open(a.hash, "rb").read()
    magic, ver, htype, _uuid, alg, dbs, hbs, nblk, slen, _p1, salt, _p2 = struct.unpack(SB_FMT, hdev[:512])
    if magic != b"verity\0\0" or ver != 1 or htype != 1:
        sys.exit("not a version-1 verity superblock")
    algorithm = alg.rstrip(b"\0").decode()
    data = _read_data(a.data, dbs)
    rebuilt = build_hash_tree(data[: nblk * dbs], salt[:slen], dbs, hbs, algorithm)
    area = hdev[hbs:]
    tree = VerityTree(bytes.fromhex(a.root), salt[:slen], nblk, dbs, hbs, algorithm, rebuilt.level_blocks,
                      rebuilt.level_start, area)
    bad = [i for i in range(nblk) if not verify_block(tree, i, data[i * dbs:(i + 1) * dbs])]
    if bad:
        sys.exit(f"verification FAILED for {len(bad)} block(s), first: {bad[:8]}")
    print(f"OK: {nblk} blocks verified against root {a.root}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("format")
    f.add_argument("data")
    f.add_argument("hash")
    f.add_argument("--salt")
    f.add_argument("--uuid")
    f.add_argument("--block-size", type=int, default=4096)
    f.set_defaults(fn=cmd_format)
    v = sub.add_parser("verify")
    v.add_argument("data")
    v.add_argument("hash")
    v.add_argument("root")
    v.set_defaults(fn=cmd_verify)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()

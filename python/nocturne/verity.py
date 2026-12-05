"""dm-verity (format version 1) hash tree: build, verify, kernel table  (§10).

Format (Linux Documentation/admin-guide/device-mapper/verity.rst, version 1):
  * every data block i is hashed as  h_i = H(salt || block_i);
  * digests are padded to a power of two (32 B for SHA-256) and packed
    F = hash_block_size / 32 = 128 per hash block, last block zero-padded;
  * each upper level hashes the hash blocks of the level below the same way;
  * the number of levels is the smallest L with F^L >= N (kernel:
    while ((N-1) >> (L * log2 F)) L++), the top level is a single block, and
    root = H(salt || top block);
  * on the hash device the levels are stored *top level first*, after an
    optional 512-byte veritysetup superblock padded to one hash block.

Verifying one data block touches exactly L hash blocks, so a read costs
L + 1 hash invocations; with N = 2^20 blocks (4 GiB) and F = 128, L = 3.
"""

from __future__ import annotations

import hashlib
import math
import struct
import uuid as _uuid
from dataclasses import dataclass

SB_FMT = "<8sII16s32sIIQH6s256s168s"
assert struct.calcsize(SB_FMT) == 512


def _levels(n_blocks: int, fanout_bits: int) -> int:
    L = 0
    while fanout_bits * L < 64 and (n_blocks - 1) >> (fanout_bits * L):
        L += 1
    return L


@dataclass(frozen=True)
class VerityTree:
    root_hash: bytes
    salt: bytes
    data_blocks: int
    data_block_size: int
    hash_block_size: int
    algorithm: str
    level_blocks: tuple[int, ...]   # blocks per level, level 0 = just above data
    level_start: tuple[int, ...]    # offset (in hash blocks) of each level in hash area
    hash_area: bytes                # levels, top first (no superblock)

    @property
    def levels(self) -> int:
        return len(self.level_blocks)


def build_hash_tree(data: bytes, salt: bytes, data_block_size: int = 4096, hash_block_size: int = 4096,
                    algorithm: str = "sha256") -> VerityTree:
    if len(data) % data_block_size:
        raise ValueError("data must be a whole number of blocks (pad it first)")
    N = len(data) // data_block_size
    if N == 0:
        raise ValueError("empty device")
    dsz = hashlib.new(algorithm).digest_size
    dpad = 1 << (dsz - 1).bit_length()
    fanout = hash_block_size // dpad
    fbits = fanout.bit_length() - 1
    if 1 << fbits != fanout:
        raise ValueError("hash_block_size / padded digest must be a power of two")

    def h(block: bytes) -> bytes:
        return hashlib.new(algorithm, salt + block).digest()

    L = _levels(N, fbits)
    digests = [h(data[i * data_block_size:(i + 1) * data_block_size]) for i in range(N)]
    levels: list[bytes] = []
    for _ in range(L):
        packed = b"".join(d.ljust(dpad, b"\0") for d in digests)
        nblk = math.ceil(len(digests) / fanout)
        packed = packed.ljust(nblk * hash_block_size, b"\0")
        levels.append(packed)
        digests = [h(packed[j * hash_block_size:(j + 1) * hash_block_size]) for j in range(nblk)]
    root = digests[0]
    level_blocks = tuple(len(lv) // hash_block_size for lv in levels)
    starts = [0] * L
    pos = 0
    for j in range(L - 1, -1, -1):
        starts[j] = pos
        pos += level_blocks[j]
    hash_area = b"".join(levels[j] for j in range(L - 1, -1, -1))
    return VerityTree(root, salt, N, data_block_size, hash_block_size, algorithm, level_blocks, tuple(starts), hash_area)


def verify_block(tree: VerityTree, index: int, block: bytes, hash_area: bytes | None = None,
                 root_hash: bytes | None = None) -> bool:
    """Walk root -> leaf exactly as dm-verity does; False on any mismatch."""
    area = tree.hash_area if hash_area is None else hash_area
    want = tree.root_hash if root_hash is None else root_hash
    hb = tree.hash_block_size
    dsz = hashlib.new(tree.algorithm).digest_size
    dpad = 1 << (dsz - 1).bit_length()
    fbits = (hb // dpad).bit_length() - 1

    def h(b: bytes) -> bytes:
        return hashlib.new(tree.algorithm, tree.salt + b).digest()

    for j in range(tree.levels - 1, -1, -1):
        blk_idx = index >> (fbits * (j + 1))
        off = (index >> (fbits * j)) & ((1 << fbits) - 1)
        pos = (tree.level_start[j] + blk_idx) * hb
        hblock = area[pos:pos + hb]
        if h(hblock) != want:
            return False
        want = hblock[off * dpad: off * dpad + dsz]
    return h(block) == want


def superblock(tree: VerityTree, dev_uuid: str | None = None) -> bytes:
    """veritysetup-compatible superblock (struct verity_sb), padded to one hash block."""
    u = _uuid.UUID(dev_uuid) if dev_uuid else _uuid.uuid4()
    sb = struct.pack(SB_FMT, b"verity\0\0", 1, 1, u.bytes, tree.algorithm.encode(), tree.data_block_size,
                     tree.hash_block_size, tree.data_blocks, len(tree.salt), b"", tree.salt.ljust(256, b"\0"), b"")
    return sb.ljust(tree.hash_block_size, b"\0")


def hash_device_image(tree: VerityTree, with_superblock: bool = True, dev_uuid: str | None = None) -> bytes:
    return (superblock(tree, dev_uuid) if with_superblock else b"") + tree.hash_area


def kernel_table(tree: VerityTree, data_dev: str, hash_dev: str, hash_start_block: int = 1,
                 opt: tuple[str, ...] = ("panic_on_corruption",)) -> str:
    """dm table line, e.g. for  dmsetup create --table  or  dm-mod.create=."""
    sectors = tree.data_blocks * tree.data_block_size // 512
    line = (f"0 {sectors} verity 1 {data_dev} {hash_dev} {tree.data_block_size} {tree.hash_block_size} "
            f"{tree.data_blocks} {hash_start_block} {tree.algorithm} {tree.root_hash.hex()} {tree.salt.hex()}")
    if opt:
        line += f" {len(opt)} " + " ".join(opt)
    return line


def tree_overhead(n_blocks: int, fanout: int = 128) -> tuple[int, int]:
    """(levels, total hash blocks) for N data blocks: sum_j ceil(N / F^(j+1))."""
    L = _levels(n_blocks, fanout.bit_length() - 1)
    return L, sum(math.ceil(n_blocks / fanout ** (j + 1)) for j in range(L))

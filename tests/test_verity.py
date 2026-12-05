import os
import re
import shutil
import subprocess

import pytest

from lunashard import verity as v


def rand_blocks(n, seed=0):
    import random
    r = random.Random(seed)
    return bytes(r.getrandbits(8) for _ in range(4096 * n))


@pytest.mark.parametrize("n,levels", [(1, 0), (2, 1), (128, 1), (129, 2), (300, 2), (128 * 128 + 1, 3)])
def test_levels_match_kernel_formula(n, levels):
    assert v._levels(n, 7) == levels
    assert v.tree_overhead(n)[0] == levels


@pytest.mark.parametrize("n", [1, 5, 128, 129, 300])
def test_build_and_verify_all_blocks(n):
    data = rand_blocks(n, n)
    t = v.build_hash_tree(data, b"\x01" * 32)
    assert t.data_blocks == n
    for i in range(n):
        assert v.verify_block(t, i, data[i * 4096:(i + 1) * 4096])


def test_detects_data_and_hash_corruption():
    n = 300
    data = bytearray(rand_blocks(n, 9))
    t = v.build_hash_tree(bytes(data), b"\x02" * 32)
    data[4096 * 77 + 5] ^= 0x80
    assert not v.verify_block(t, 77, bytes(data[4096 * 77:4096 * 78]))
    assert v.verify_block(t, 78, bytes(data[4096 * 78:4096 * 79]))
    area = bytearray(t.hash_area)
    area[-10] ^= 1  # last level-0 block covers blocks 256..299
    assert not v.verify_block(t, 299, bytes(data[4096 * 299:4096 * 300]), hash_area=bytes(area))
    assert not v.verify_block(t, 0, bytes(data[:4096]), root_hash=b"\x00" * 32)


def test_salt_changes_root():
    data = rand_blocks(10)
    assert v.build_hash_tree(data, b"a").root_hash != v.build_hash_tree(data, b"b").root_hash


def test_superblock_and_table():
    t = v.build_hash_tree(rand_blocks(300), bytes(range(32)))
    sb = v.superblock(t, "12345678-1234-1234-1234-123456789abc")
    assert len(sb) == 4096 and sb[:8] == b"verity\0\0"
    assert len(v.hash_device_image(t)) == 4096 * (1 + 1 + 3)
    line = v.kernel_table(t, "/dev/vda", "/dev/vdb")
    assert re.match(r"0 2400 verity 1 /dev/vda /dev/vdb 4096 4096 300 1 sha256 [0-9a-f]{64} [0-9a-f]{64} 1 panic_on_corruption$", line)


@pytest.mark.skipif(shutil.which("veritysetup") is None, reason="cryptsetup's veritysetup not installed")
def test_root_hash_matches_veritysetup(tmp_path):
    data = rand_blocks(1000, 3)
    salt = bytes(range(32))
    (tmp_path / "data.img").write_bytes(data)
    out = subprocess.run(["veritysetup", "format", "--salt", salt.hex(), str(tmp_path / "data.img"),
                          str(tmp_path / "hash.img")], check=True, capture_output=True, text=True).stdout
    root = re.search(r"Root hash:\s+([0-9a-f]+)", out).group(1)
    t = v.build_hash_tree(data, salt)
    assert t.root_hash.hex() == root
    # our hash device (superblock excluded) is byte-identical to veritysetup's
    theirs = (tmp_path / "hash.img").read_bytes()
    assert theirs[4096:4096 + len(t.hash_area)] == t.hash_area
    # and veritysetup accepts the image we produce
    (tmp_path / "ours.img").write_bytes(v.hash_device_image(t))
    subprocess.run(["veritysetup", "verify", str(tmp_path / "data.img"), str(tmp_path / "ours.img"), root], check=True)

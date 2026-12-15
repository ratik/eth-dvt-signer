#!/usr/bin/env python3
"""The VRF tree functions of the consensus-specs `pq` branch (validator.md and beacon-chain.md at
4aa9b2e5d), copied with the depth as a parameter: `vrf_reference.py SEED_HEX DEPTH SLOT` prints the
root, then the proof of SLOT, one 40-byte value in hex per line. Standard library only. The
values in tests/unit/pq/vrf.rs come from it."""
import hashlib
import sys

VRF_SECRET_DOMAIN = b"VRF_SECRET"
VRF_LEAF_DOMAIN = b"VRF_LEAF"
VRF_SECRET_BATCH_SIZE = 2**10


def shake256(data):
    return hashlib.shake_256(data).digest(40)


def uint_to_bytes(n):
    return n.to_bytes(8, "little")


def compute_vrf_secret(vrf_seed, index):
    batch = index // VRF_SECRET_BATCH_SIZE
    offset = 40 * (index % VRF_SECRET_BATCH_SIZE)
    data = VRF_SECRET_DOMAIN + vrf_seed + uint_to_bytes(batch)
    secrets = hashlib.shake_256(data).digest(offset + 40)
    return secrets[offset:]


def compute_vrf_leaf(secret, index):
    return shake256(VRF_LEAF_DOMAIN + secret + uint_to_bytes(index))


def compute_vrf_node(vrf_seed, height, index):
    if height == 0:
        return compute_vrf_leaf(compute_vrf_secret(vrf_seed, index), index)
    left = compute_vrf_node(vrf_seed, height - 1, 2 * index)
    right = compute_vrf_node(vrf_seed, height - 1, 2 * index + 1)
    return shake256(left + right)


def compute_vrf_proof(vrf_seed, slot, depth):
    branch = [compute_vrf_node(vrf_seed, height, (slot // 2**height) ^ 1) for height in range(depth)]
    return [compute_vrf_secret(vrf_seed, slot)] + branch


if __name__ == "__main__":
    seed, depth, slot = bytes.fromhex(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    print(compute_vrf_node(seed, depth, 0).hex())
    for value in compute_vrf_proof(seed, slot, depth):
        print(value.hex())

"""The reference leanXMSS, `py-lean-pq 0.25.0` (leanVM 0.25, which Lodestar's `pq-devnet-5` uses).

    pip install py-lean-pq==0.25.0
    reference.py make > lean_xmss.hex   # the fixture of tests/unit/pq/xmss.rs
    reference.py check FILE             # verify a signature of ours (PQ_VECTOR, tests/unit/pq/threshold.rs)

A file is three hex lines: public key, message, signature. The known-answer test of the
consensus-specs `pq` branch (`utils/xmss_kat.json` at 4aa9b2e5d) is of 0.24.0b1, whose context, key
order and leaf encoding differ.
"""

import sys

import py_lean_pq as lpq

LEAF = 2_781_052_441  # its bytes differ in either order

if sys.argv[1] == "make":
    message = bytes((7 * i + 3) % 256 for i in range(40))
    key = lpq.XmssSecretKey.from_seed_pruned(bytes(range(32)), LEAF - 512, LEAF + 511)
    print(key.public_key.hex(), message.hex(), key.sign(message, LEAF).hex(), sep="\n")
else:
    public_key, message, signature = map(bytes.fromhex, open(sys.argv[2]).read().split())
    lpq.xmss_verify(public_key, message, signature)  # raises if invalid
    print("the reference accepts the signature at leaf", int.from_bytes(signature[:4], "big"))

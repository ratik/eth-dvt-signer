"""The reference leanXMSS, `py-lean-pq` at the version the consensus-specs `pq` branch pins.

    pip install py-lean-pq==0.23.0b3
    reference.py make > lean_xmss.hex   # the fixture of tests/unit/pq/xmss.rs
    reference.py check FILE             # verify a signature of ours (PQ_VECTOR, tests/unit/pq/threshold.rs)

A file is three hex lines: public key, message, signature.
"""

import sys

import py_lean_pq as lpq

if sys.argv[1] == "make":
    message = bytes((7 * i + 3) % 256 for i in range(36))
    key = lpq.XmssSecretKey.from_seed_pruned(bytes(range(32)), 0, 1023)
    print(key.public_key.hex(), message.hex(), key.sign(message, 7).hex(), sep="\n")
else:
    public_key, message, signature = map(bytes.fromhex, open(sys.argv[2]).read().split())
    lpq.xmss_verify(public_key, message, signature)  # raises if invalid
    print("the reference accepts the signature at leaf", int.from_bytes(signature[:4], "little"))

"""The reference leanXMSS, `py-lean-pq` at the version the consensus-specs `pq` branch pins.

    pip install py-lean-pq==0.24.0b1
    reference.py make > a.hex           # a vector of the reference's own
    reference.py check FILE             # verify a signature of ours (PQ_VECTOR, tests/unit/pq/threshold.rs)

A file is three hex lines: public key, message, signature. The fixture of tests/unit/pq/xmss.rs,
lean_xmss.hex, is not made here: it is the known-answer test of the consensus-specs `pq` branch
(`utils/xmss_kat.json` at 4aa9b2e5d), in this form.
"""

import sys

import py_lean_pq as lpq

if sys.argv[1] == "make":
    message = bytes((7 * i + 3) % 256 for i in range(40))
    key = lpq.XmssSecretKey.from_seed_pruned(bytes(range(32)), 0, 1023)
    print(key.public_key.hex(), message.hex(), key.sign(message, 7).hex(), sep="\n")
else:
    public_key, message, signature = map(bytes.fromhex, open(sys.argv[2]).read().split())
    lpq.xmss_verify(public_key, message, signature)  # raises if invalid
    print("the reference accepts the signature at leaf", int.from_bytes(signature[:4], "little"))

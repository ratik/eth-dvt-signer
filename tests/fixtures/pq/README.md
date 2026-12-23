leanXMSS fixtures (research, cargo feature `pq`).

- `lean_xmss.hex`: the known-answer test of the consensus-specs `pq` branch
  (`utils/xmss_kat.json` at `4aa9b2e5d`): public key, message and signature, one hex line each.
  Checked by `tests/unit/pq/xmss.rs`.
- `vrf_depth12_slot2500.hex`: the root, then the proof of slot 2500, of the VRF tree of depth 12
  of the seed `07..07`, made by `vrf_reference.py 0707..07 12 2500`. Checked by
  `tests/unit/pq/vrf.rs`.
- `reference.py`: the reference leanXMSS (`py-lean-pq 0.24.0b1`, the version the `pq` branch
  pins): makes a vector of its own, or verifies a signature of ours (`PQ_VECTOR`,
  `tests/unit/pq/threshold.rs`).
- `vrf_reference.py`: the `pq` branch's VRF tree functions (`validator.md`, `beacon-chain.md` at
  `4aa9b2e5d`), with the depth as a parameter. Standard library only.

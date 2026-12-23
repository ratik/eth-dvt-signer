Ethereum consensus `ssz_static` test vectors (mainnet preset), unchanged.

- Source: https://github.com/ethereum/consensus-spec-tests at the commit in `SOURCE_COMMIT`.
- Licence: CC0-1.0.
- Vendored: the 45 cases (`roots.yaml`, `value.yaml`) of the containers the signer hashes, from
  `phase0`, `altair` and `electra`.
- Run by `tests/eth_vectors.rs` (`hash_tree_root` of each value against its root).

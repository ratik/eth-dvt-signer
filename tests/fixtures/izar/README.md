Izar fixtures (research, cargo feature `pq`): Izar is the post-quantum fork, with PQ Orbit.

- `ExecutionPayloadEnvelope.json`: three envelopes in the JSON a validator client sends, and their
  `hash_tree_root`, by the SSZ types of Lodestar `b3eb359` (`orb-devnet-1`, consensus-specs
  v1.7.3). Written by
  `docker run --rm -v "$PWD:/fx:ro" --entrypoint node ethpandaops/lodestar:orb-devnet-1 /fx/generate.mjs`
  and checked by `tests/unit/eth/izar.rs`.

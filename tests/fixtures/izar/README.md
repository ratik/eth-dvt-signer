Izar fixtures (research, cargo feature `pq`): Izar is Lodestar's name for the post-quantum fork.

- `ExecutionPayloadEnvelope.json`: three envelopes in the JSON a validator client sends, and their
  `hash_tree_root`, by the SSZ types of Lodestar `df260d7` (`pq-devnet-5`). Written by
  `docker run --rm -v "$PWD:/fx:ro" --entrypoint node ethpandaops/lodestar:pq-devnet-5 /fx/generate.mjs`
  and checked by `tests/unit/eth/izar.rs`. The consensus-specs `pq` branch publishes no vectors
  of it.

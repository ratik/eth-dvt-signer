# A leanXMSS key behind Lodestar

Research, cargo feature `pq`. A devnet where a real validator client signs with a threshold
leanXMSS key of the cluster: Lodestar's `pq-devnet-5` (image pinned in `run.sh`), one beacon node,
63 local validators and the cluster's. The network starts at Heze and forks into Izar, Lodestar's
post-quantum fork, at epoch 1; slots are 6 seconds, the execution layer is Lodestar's mock.

```sh
integration/lodestar/run.sh tools DIR      # the genesis generator and the patched image
LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e lodestar -- --ignored --nocapture
```

The test (`tests/e2e/lodestar.rs`, about 17 minutes) makes the key by a dealer ceremony of four
nodes, puts it into the genesis, activates it and starts the devnet. It passes when the chain
pays the validator for its attestation of epoch 3: a block included the vote, with a proof of its
signature. `LODESTAR_KEEP=1` leaves the containers (`pql-bn`, `pql-local`, `pql-signer`) running
after the test; `run.sh down` removes them. Port 9596 must be free.

- `lodestar.patch`: what Lodestar needs, on `df260d7`. Stock Lodestar signs with local leanXMSS
  keys only. With the patch a remote signer signs from Izar on, and `--externalSigner.pubkeys`
  takes the 48-byte form of a leanXMSS key.
- `patch.py`: the same changes for the compiled files of the image, which has no compiler.
- `config.yaml.in`, `genesis.json.in`: the network.

Not covered: the validator's block proposals fail (Lodestar takes the VRF proof from a local key
only, and the ceremony's VRF tree has a test depth), and so does an aggregator's header, which the
Web3Signer API has no type for. The genesis generator is of a later specification than this
Lodestar, whose Izar state has one more field: hence the start at Heze.

# A leanXMSS key behind Lodestar

Research, cargo feature `pq`. A devnet where a real validator client signs with a threshold
leanXMSS key of the cluster: Lodestar's `orb-devnet-1` (image pinned in `run.sh`; consensus-specs
v1.7.3), one beacon node, 63 local validators and the cluster's. The network starts at Heze and
forks into Izar, the post-quantum fork with PQ Orbit, at epoch 1; slots are 6 seconds. The
execution layer is Lodestar's mock, or with `LODESTAR_EL=geth` a real client (below).

```sh
integration/lodestar/run.sh tools DIR      # the genesis generator and the patched image
LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e lodestar -- --ignored --nocapture
```

The test (`tests/e2e/lodestar.rs`, about 17 minutes) makes the key by a dealer ceremony of four
nodes, puts it into the genesis, activates it and starts the devnet, with `mpc-gateway` between
Lodestar and the nodes. It passes when:

- the chain pays the validator for its attestation of epoch 3: a block included the vote, with
  its signature;
- the chain has blocks of the validator, and the block after each builds on its payload: the VRF
  proof, the block and the envelope were all valid;
- the gateway answered a request of each kind with a signature: an attestation, a PTC vote,
  proposer preferences, a block and the envelope of its payload.

`LODESTAR_KEEP=1` leaves the containers (`pql-bn`, `pql-local`, `pql-signer`) running
after the test; `run.sh down` removes them. Ports 9000, 9100, 9101 and 9596 must be free.

Run on 2026-12-30 (`b3eb359`): passed in 17 minutes. The validator proposed from epoch 1 and
attested from epoch 2, when the client had found it under its new key; the chain paid its votes of
epochs 2 and 3, and has 20 of its blocks, each with a payload that the next block builds on. A
block's attestation carries the attesters' leanXMSS signatures, 2,264 bytes each. With 64
validators every one is in the core (`CORE_SIZE` is 7,168), so nobody is drawn into the orbit.
Run again on 2026-12-31 with the gateway's count of its answers: 17 blocks, 17 envelopes, 17
proposer preferences, 3 attestations and 3 PTC votes, each with a signature, and no other answer.

`LODESTAR_VRF_DEPTH=full` gives the key the validator's whole VRF tree, 2^32 slots, in place of
the test's 2^10 (a start without `vrf_depth`). Every node builds the tree, so the genesis comes
later: `LODESTAR_GENESIS_DELAY` seconds after the test's start, 5400 by default then. Run on
2026-12-31 (`b3eb359`), four nodes on one machine of 12 threads:

- the key was installed on every node 63 minutes after the start. In the run of 2026-12-29
  (Lodestar's `pq-devnet-5`, 62.5 minutes) the dealer's tree took 15 minutes, and the three
  other nodes built theirs at the same time in 47 minutes. On machines of their own each takes
  about 15;
- the devnet then passed as with the small tree: the chain paid the validator for its
  attestations of epochs 2 and 3, and it has 15 blocks of the validator, each with a payload
  that the next block builds on. The gateway answered 15 blocks, 15 envelopes, 16 proposer
  preferences, 3 attestations and 3 PTC votes, each with a signature. So Lodestar takes the
  root of a whole tree and its proofs, which have no zero nodes above the tree;
- the whole test took 1 hour 46 minutes, 27 of them waiting for the genesis.

`LODESTAR_EL=geth` runs go-ethereum (1.17.12, pinned in `run.sh`) as the execution client, in
place of Lodestar's mock: one more container, `pql-el`, with ports 8545, 8551 and 30399. The
beacon node drives it over the engine API of Amsterdam (`engine_newPayloadV5`,
`engine_getPayloadV6`, `engine_forkchoiceUpdatedV4`). The test then also checks that each
payload of the validator's blocks is a block of the execution chain, and that its fee recipient
is the registration policy's: the mock would take any payload. Run on 2026-12-31 (`b3eb359`):
passed in 17 minutes, the votes of epochs 2 and 3 paid, 17 blocks of the validator, the
execution chain at block 155; the gateway answered 17 blocks, 17 envelopes, 21 proposer
preferences, 3 attestations and 3 PTC votes, each with a signature.

`LODESTAR_ORBIT=1` puts the validator outside the core, where most validators of a real network
are: on `orb-devnet-1` the core starts at 1,838 ETH. The devnet then has `CORE_SIZE` 16 and
`ORBIT_SIZE` 24. The core is the 16 local validators with the most stake, and every epoch the
orbit is drawn from the 48 others, the cluster's validator among them: it attests about every
second epoch, and proposes as before, about once an epoch, since proposers are drawn from every
validator. The test goes on until it has the rewards of an epoch with an attester duty and of
one without, and a block of the validator with another after it; up to an hour. It also checks
that:

- an epoch with a duty is paid, and an epoch without one brings no reward and no penalty;
- the gateway was asked for no more attestations and PTC votes than there were epochs with a
  duty.

Run on 2026-12-31 (`b3eb359`): passed in 17 minutes. A duty in epochs 1, 3 and 4 and none in
epoch 2; epoch 3 paid, epoch 2 without an entry; 3 blocks of the validator, each built on; the
gateway answered 2 attestations and 2 PTC votes (the client serves no duty of epoch 1, as in the
core).

With `LODESTAR_EL=geth` too, the core validators have 2,048 ETH each: what they earn is swept,
so every payload carries withdrawals, and the test requires one in the validator's own payloads.
Run on 2026-12-31: passed in 18 minutes, a duty in epochs 1, 2 and 5 and none in 3 and 4, epoch
2 paid, one block of the validator, built on, with a withdrawal in its payload. Not with the
mock: its payloads have no withdrawals, and the node then refuses the envelope of every proposer
(`WITHDRAWALS_MISMATCH`). So with the mock the core has 1,024 ETH each and nothing is swept.

- `lodestar.patch`: what Lodestar needs, on `b3eb359`. Stock Lodestar signs with local leanXMSS
  keys only. With the patch a remote signer signs from Izar on and gives the VRF proof of a
  block (`GET /pq/vrf/{key}/{slot}`), and `--externalSigner.pubkeys` takes the 48-byte form of a
  leanXMSS key.
- `patch.py`: the same changes for the compiled files of the image, which has no compiler.
- `config.yaml.in`, `genesis.json.in`: the network. The execution genesis is at Amsterdam, the
  execution fork that Gloas goes with, and has the system contracts of the public post-quantum
  devnet's genesis (`ethpandaops/pq-devnets`, devnet-4): a real client needs both, the mock
  neither.

The same network against sealed nodes on SEV-SNP, by hand:
[docs/pq-quickstart.md](../../docs/pq-quickstart.md).

Not covered: transactions (the execution blocks have none; with `LODESTAR_ORBIT=1` and
go-ethereum they have withdrawals); another execution client than go-ethereum.
Without `LODESTAR_VRF_DEPTH=full` the VRF tree has 2^10 slots, filled up with zero nodes. The
devnet starts at Heze because the nodes pin the genesis before the key exists: a Heze genesis
has the validators root of the BLS keys, and the leanXMSS key is a registration in it, which the
upgrade to Izar applies.

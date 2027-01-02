# A leanXMSS key behind Lodestar

Research, cargo feature `pq`. A devnet where a real validator client signs with a threshold
leanXMSS key of the cluster: Lodestar's `orb-devnet-1` (image pinned in `run.sh`; consensus-specs
v1.7.3), one beacon node, 63 local validators and the cluster's. The network starts at Heze and
forks into Izar, the post-quantum fork with PQ Orbit, at epoch 1; slots are 6 seconds. The
execution layer is Lodestar's mock, or with `LODESTAR_EL=geth` a real client (below).
The validator's key is a registration in the genesis, or with `LODESTAR_REGISTER=1` one made
through the EIP-8483 contract on the running chain, by a validator that the cluster signs for
before the fork too (below).

```sh
integration/lodestar/run.sh tools DIR      # the genesis generator and the patched image
LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e lodestar_validates -- --ignored --nocapture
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
preferences, 3 attestations and 3 PTC votes, each with a signature. With
`LODESTAR_VRF_DEPTH=full` too, on the same day: passed in 1 hour 46 minutes, the key on every
node after 63, the votes of epochs 2 and 3 paid, 17 blocks of the validator, each built on, the
execution chain at block 156; 17 blocks, 17 envelopes, 16 proposer preferences, 3 attestations
and 3 PTC votes signed.

`LODESTAR_ORBIT=1` puts the validator outside the core, where most validators of a real network
are: on `orb-devnet-1` the core starts at 1,838 ETH. The devnet then has `CORE_SIZE` 16 and
`ORBIT_SIZE` 24. The core is the 16 local validators with the most stake, and every epoch the
orbit is drawn from the 48 others, the cluster's validator among them: it attests about every
second epoch, and proposes as before, about once an epoch, since proposers are drawn from every
validator. The test goes on until it has the rewards of an epoch with an attester duty and of
one without, and a block of the validator with another after it; up to an hour. It also checks
that:

- an epoch with a duty is paid, and an epoch without one brings no reward and no penalty;
- the gateway signed no attestation and no PTC vote of an epoch without a duty, and no more of
  each than there were epochs with one (its request log has the slot of each).

Run on 2026-12-31 (`b3eb359`): passed in 17 minutes. A duty in epochs 1, 3 and 4 and none in
epoch 2; epoch 3 paid, epoch 2 without an entry; 3 blocks of the validator, each built on; the
gateway answered 2 attestations and 2 PTC votes (the client serves no duty of epoch 1, as in the
core).

With `LODESTAR_EL=geth` too, the core validators have 2,048 ETH each: what they earn is swept,
so every payload carries withdrawals, and the test requires one in the validator's own payloads.
Run on 2026-12-31: passed in 18 minutes, a duty in epochs 1, 2 and 5 and none in 3 and 4, epoch
2 paid, one block of the validator, built on, with a withdrawal in its payload. Again on
2027-01-01, with each signed vote checked against the duty of its epoch: passed in 17 minutes, a
duty in epochs 1, 3 and 4 and none in 2, votes signed in epochs 3 and 4. Not with the mock: its
payloads have no withdrawals, and the node then refuses the envelope of every proposer
(`WITHDRAWALS_MISMATCH`). So with the mock the core has 1,024 ETH each and nothing is swept.

`LODESTAR_REGISTER=1` is the migration of a validator that exists. The genesis has the
validator with its BLS key only, and Izar comes at epoch 4. The cluster has that BLS key as an
imported key ([key-import.md](../../docs/key-import.md); here the EIP-2335 test vector) and
signs with it until the fork: every duty of Heze, through the same gateway. It is activated a
second after the genesis, since a node takes a key's history only on a chain that has started;
the client's first requests get `404`. Meanwhile the leanXMSS key is registered through the
EIP-8483 contract, as a validator of a network that already runs does, in place of a
registration in the genesis. The execution client is the
go-ethereum of the post-quantum devnets (`ethpandaops/geth:hegota-devnet-1`), or with
`LODESTAR_EL=reth` their Reth; both are pinned in `run.sh`. They have Bogota, the execution fork
whose blocks carry the contract's requests to the beacon chain. The execution genesis then has
the contracts of `orb-devnet-1`'s genesis (`bogota.json`: `sys-asm@38c6ece0`, with the leanXMSS
verifier of `lean-xmss@627950c`). About 27 minutes. The test:

- has the approvers approve the registration (`pq-register`), takes the calldata from a node,
  with a sweep threshold of 1,024 ETH, and sends it from the validator's withdrawal address with
  the contract's fee of 0.0005 ETH (`cast`, from a pinned foundry image);
- requires the transaction to succeed: the contract has the cluster's proof of possession
  checked by the verifier, in the EVM. The same call with one bit of the proof changed must
  revert;
- requires the beacon state to have the registration, with the key, the VRF root and the
  threshold, and after the fork the validator to have the key: the upgrade takes the
  registrations of finalized slots only, and epoch 2 is final at the end of epoch 3;
- then checks the duties as above, from the fork on, and that the validator's payloads carry
  transactions: from the fork on it sends a transfer every block or two;
- requires of the epochs before the fork: the chain paid the validator's votes of epochs 1 and
  2, it has blocks of the validator with the next block built on each payload, and the gateway
  answered an attestation, a RANDAO reveal, a block and an envelope of Heze with a signature of
  the BLS key. The blocks in the validator's slots are counted and printed.

Run on 2026-12-31 (`b3eb359`), each passed in 27 minutes:

- go-ethereum (`137e737c`): the registration cost 746,762 gas and was in the beacon state at
  slot 4, with the threshold of 1,024; the call with a changed proof reverted. After the fork
  the chain paid the validator's votes of epochs 5 and 6, and has 14 of its blocks, each built
  on, with 8 transactions in their payloads; the gateway answered 14 blocks, 14 envelopes, 16
  proposer preferences, 3 attestations and 3 PTC votes.
- Reth (`84dbb92c`), before the test had the call with a changed proof: 746,660 gas, in the
  state at slot 3 with the threshold; epochs 5 and 6 paid; 16 blocks, each built on, with 10
  transactions; 16 blocks, 16 envelopes, 18 proposer preferences, 3 attestations and 3 PTC
  votes signed.

Run on 2027-01-02 with the BLS key before the fork (`b3eb359`, go-ethereum `137e737c`): passed
in 27 minutes. Until the fork the chain paid the votes of epochs 1 and 2 and has 14 blocks of
the validator, each built on, one in each of its slots of those epochs. The gateway signed with
the BLS key 3 attestations, 3 aggregates, 14 blocks, 14 envelopes, 14 RANDAO reveals, 4 PTC
votes, 14 proposer preferences, 127 sync committee messages, 67 contributions and 508 selection
proofs, and answered `404` to 7 requests of the second before the activation. The registration
cost 746,751 gas. From the fork on: epochs 5 and 6 paid, 12 blocks, each built on, 7
transactions. With Reth (`84dbb92c`) on the same day: passed in 27 minutes, the registration for
746,697 gas, 13 blocks before the fork and 11 after it, each built on.

Found on the way: the request parser refused Heze's envelope and Heze's aggregate for a BLS key
(`src/eth/web3signer.rs` read an envelope as Gloas's or Izar's only), so a validator on its way
to a leanXMSS key could not reveal its payloads before the fork. Heze's envelope is Izar's
form, its aggregate Gloas's.

`LODESTAR_FAULTS=1` takes nodes from the cluster while the client signs. The cluster has a fifth
node, which follows the committee. Each step is at the start of an epoch after the fork:
keyholder D stops for an epoch, and comes back; then D is lost for good, and the approvers give
its share to the fifth node, E (`pq-replace`, [resharing.md](../../docs/resharing.md#replacing-a-lost-keyholder-of-a-leanxmss-key-research-pq)),
whose helpers' operators approve it; then keyholder C answers no signing step, so that E's part
is needed for every signature. With `LODESTAR_REGISTER=1` D also stops for an epoch before the
fork, while the cluster signs with the BLS key. The nodes run with their restart floor, as in
production. The test requires the chain to pay the validator's vote of every epoch of the
faults, and allows one block lost for each of the three faults: a slot of the validator without
a block, or a block that the next one does not build on. About 24 minutes.

Run on 2027-01-02 (`b3eb359`, the mock engine), five times; the last two passed, in 23 minutes
each:

- Each time D was back 2 to 3 s after its start, and the share was in E's hands 5 to 6 s after
  D was lost, while the client signed; the chain paid the vote of each of the four epochs.
- First run: one block of two was left out in the epoch with D's place empty and C silent. Its
  signature took 1.26 s, and a block of a 6-second slot is due 1.5 s into it. A keyholder that
  had not applied the block with the leaf when the coordinator asked, as a follower often has
  not, was asked again only 500 ms later. It is asked again after 100 ms now
  (`src/pq/signing.rs`, `SOON`).
- Second run, with that change: every block in its slot; one of 20 not built on. Its envelope
  was signed 12 s after D was killed, in the first view of the cluster's consensus that D led: a
  view waits 2 s for a leader that has just stopped, once, and the envelope came 3.2 s into its
  slot. That timer is not changed.
- Third and fourth run: nothing lost. A block in each slot of the validator in the four epochs:
  2 of 2, 4 of 4, 2 of 2 and 8 of 8, then 5 of 5, 4 of 4, 2 of 2 and 4 of 4, the last of each
  with D's place empty and C silent; 24 and 21 blocks, each built on. In the third the gateway
  signed 24 blocks, 24 envelopes, 23 proposer preferences, 5 attestations and 5 PTC votes; a
  signature took 336 to 648 ms at the median of an epoch, 1.19 s at the most. (The third
  stopped at the test's last line, which asked E for a VRF proof of a slot far ahead.)
- Fifth run, as the fourth: 5 of 5, 2 of 2, 2 of 2 and 3 of 3; 22 blocks, each built on.

With `LODESTAR_REGISTER=1` too (go-ethereum `137e737c`), on the same day: passed in 33
minutes. D stopped in epoch 1 and was back in epoch 2, while the cluster signed with the BLS
key; stopped in epoch 5 and back in 6; lost in epoch 7, its share in E's hands after 5.2 s; C
silent from epoch 8. The chain paid the vote of each of these six epochs and has a block in
every slot of the validator in them (2 of 2, 7 of 7, 8 of 8, 5 of 5, 2 of 2, 2 of 2); 18 blocks
before the fork and 25 after it, each built on; nothing lost.

Not in it: E taking D's place in the committee too (`replace-node`). That restarts every node,
and the restart floor then costs the validator the vote of the epoch.

`LODESTAR_ROTATE=1`, with `LODESTAR_REGISTER=1`, is the end of a key and the next one. After
Izar the chain takes no registration (consensus-specs v1.7.3 drops
`process_validator_pq_registration_request`): a validator has its key for life, and the next
key is another validator's. The first key has 128 leaves here. The cluster makes a second key
before the genesis, and the client has both from its start. After the fork the withdrawal
address deposits 128 ETH for the second key, which makes a second validator: the deposit's
public key is eight zero bytes and the key, and the first 40 bytes of its signature field are
the VRF root; nothing signs a deposit after Izar. When the first key has no leaf left, the
withdrawal address sends the withdrawal request of EIP-7002 with an amount of zero, which no
key of the validator signs either. The test ends when the chain has paid a vote of the second
validator, has a block of it that the next one builds on, and has paid the first validator out.
About 70 minutes. The `contract` genesis lets a validator exit after one epoch and be paid out
one epoch after its exit (256 each on mainnet).

Run on 2027-01-02 (`b3eb359`, go-ethereum `137e737c`): passed in 68 minutes.

- The second validator: the deposit in epoch 4, in the state in epoch 7 (`pending_initialized`),
  queued in 8, active in 14, with the second key. The chain paid its vote of epoch 14; the
  cluster signed 7 attestations, 8 blocks, 8 envelopes, 5 PTC votes and 9 proposer preferences
  with the second key, and 986 of its 1,024 leaves were left.
- The first key: 128 leaves, one for the ceremony, one for the proof of possession, and 126
  signatures after the fork (35 blocks, 34 envelopes, 37 proposer preferences, 10 attestations,
  10 PTC votes). In epoch 14 it had none left. From then on the node answered `412`
  (`no_leaf_left`) and the validator signed nothing: 27 blocks, 6 attestations and 5 PTC votes
  refused, and 704 proposer preferences, which Lodestar asks for again and again. The last
  block it signed took the last leaf: its envelope was refused, and its payload never came.
- The first validator: `active_exiting` in epoch 14, right after the withdrawal request (1 wei
  of fee), `exited_unslashed` in epoch 20, and paid out in epoch 21 (`withdrawal_done`, balance
  0).

- `lodestar.patch`: what Lodestar needs, on `b3eb359`. Stock Lodestar signs with local leanXMSS
  keys only. With the patch a remote signer signs from Izar on and gives the VRF proof of a
  block (`GET /pq/vrf/{key}/{slot}`), and `--externalSigner.pubkeys` takes the 48-byte form of a
  leanXMSS key.
- `patch.py`: the same changes for the compiled files of the image, which has no compiler.
- `bogota.json`: the accounts that `LODESTAR_REGISTER=1` adds to the execution genesis: the
  contracts of EIP-8483 for validators and builders, the leanXMSS verifier they call, and the
  default code of EIP-8141, as `orb-devnet-1`'s genesis has them; and from the same genesis the
  contracts of the withdrawal and consolidation requests (EIP-7002, EIP-7251: `genesis.json.in`
  has a stop there) and the deposit contract (the one of `genesis.json.in` takes a deposit only
  from a holder of its tokens).
- `config.yaml.in`, `genesis.json.in`: the network. The execution genesis is at Amsterdam, the
  execution fork that Gloas goes with, and has the system contracts of the public post-quantum
  devnet's genesis (`ethpandaops/pq-devnets`, devnet-4): a real client needs both, the mock
  neither.

The same network against sealed nodes on SEV-SNP, by hand:
[docs/pq-quickstart.md](../../docs/pq-quickstart.md). The same test with Prysm's node and
validator clients, and with Teku: [../prysm](../prysm/README.md), [../teku](../teku/README.md),
whose devnets take their genesis and their execution client from this `run.sh`.

Not covered: the second key made while the first one signs under the client (it is made before
the genesis); a consolidation through the contract; the committee's change after a lost node,
under the client; an execution client other than go-ethereum and Reth.
Transactions are in the payloads only with `LODESTAR_REGISTER=1`, withdrawals only with
`LODESTAR_ORBIT=1` and go-ethereum.
Without `LODESTAR_VRF_DEPTH=full` the VRF tree has 2^10 slots, filled up with zero nodes. The
devnet starts at Heze because the nodes pin the genesis before the key exists: a Heze genesis
has the validators root of the BLS keys, and the leanXMSS key is a registration in it, which the
upgrade to Izar applies.

# A leanXMSS key behind Prysm

Research, cargo feature `pq`. The devnet of [../lodestar](../lodestar/README.md) with Prysm in
place of Lodestar: Prysm's `orb-devnet-1` beacon node (`dd5846af`, consensus-specs v1.7.3; the
images are pinned in `run.sh`), its validator client for the 63 local validators, and a validator
client with `prysm.patch` for the cluster's validator, which signs through `mpc-gateway`. The
execution client is go-ethereum: Prysm has no mock engine.

```sh
integration/prysm/run.sh tools DIR      # the genesis generator, and the patched client built from source
LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e prysm_validates -- --ignored --nocapture
```

The test is Lodestar's (`tests/e2e/lodestar.rs`), with the same checks and the same options; the
genesis is made by `../lodestar/run.sh`. About 17 minutes. Ports 4000, 8545, 8551, 9100, 9101,
9596, 12000, 13000 and 30399 must be free.

Run on 2026-12-31: passed in 17 minutes. The chain paid the validator's votes of epochs 1, 2 and
3, and has 8 of its blocks, each with a payload that the next block builds on, each payload a
block of the execution chain. The gateway answered 8 blocks, 8 envelopes, 13 proposer
preferences, 4 attestations and 4 PTC votes, each with a signature; 986 leaves were left of
1,024, one for the ceremony and 37 signed.

- `prysm.patch`: what Prysm needs, on `dd5846af`: 223 lines in ten files. Stock Prysm signs with
  local leanXMSS keys only. With the patch, `--pq-external-signer-url` and
  `--pq-external-signer-public-keys` name a remote signer with Web3Signer's API and its keys.
  From Izar on the client sends it each duty as a signing request (the attestation data, the
  block's header, the envelope of the payload, the payload attestation data, the proposer
  preferences) and takes the VRF proof of a block from `GET /pq/vrf/{key}/{slot}`. For such a
  key the client has no secret, no leaf record and no slashing record: the signer keeps them.
- `Dockerfile`: Prysm's validator image with the patched client, which `run.sh tools` builds
  with a plain `go build`.

What the run showed of Prysm:

- A client finds its validators by their BLS keys and changes to the XMSS keys at the fork. One
  that has no BLS key waits for keys and never changes. So the patched client also gets the
  validator's BLS key, as a key of the same remote signer
  (`--validators-external-signer-url`). Without `LODESTAR_REGISTER=1` the cluster does not have
  that key: until the fork the gateway answers 404 to the client's BLS requests, and the
  validator does no duty. With it the cluster has the key and signs (below).
- Unlike Lodestar's, the client serves the validator in the epoch of the fork too.
- `validator wallet recover` takes the last newline of the mnemonic file as a part of the
  mnemonic: `run.sh` gives it a file without one.

With `LODESTAR_REGISTER=1` (the key registered through the EIP-8483 contract, Izar at epoch 4,
the go-ethereum of `hegota-devnet-1`), run on 2026-12-31: passed in 27 minutes. The contract
refused a changed proof and took the right one (746,683 gas); Prysm's node had the registration
in its state at slot 3, with the threshold of 1,024, and the upgrade gave the validator the key.
The chain penalized the validator in epochs 1 and 2, before the fork, paid its votes of epochs 4,
5 and 6, and has 21 blocks of it, one for each of its 21 slots, each built on, with 14
transactions in their payloads. The gateway answered 21 blocks, 21 envelopes, 23 proposer
preferences, 4 attestations and 4 PTC votes. In epochs 5 and 6 the vote was paid for source and
target and not for the head: the block after the first vote was missing, and the block of the
second vote's slot came late, both of local validators.

With `LODESTAR_ORBIT=1 LODESTAR_EL=geth` (the validator outside the core, and withdrawals in the
payloads), run on 2026-12-31: passed in 23 minutes. A duty in epochs 1, 5 and 6 and none in 2, 3,
4 and 7; epochs 1 and 5 paid, epochs 2, 3 and 4 with zeros; 4 blocks of the validator, each built
on, with 3 withdrawals in their payloads; the gateway signed 3 attestations and 3 PTC votes.
Again on 2027-01-01, with each signed vote checked against the duty of its epoch: passed in 18
minutes, a duty in epochs 2, 4 and 5 and none in 1 and 3, votes signed in epochs 2 and 4.

With `LODESTAR_VRF_DEPTH=full` (the validator's whole VRF tree, 2^32 slots), run
on 2026-12-31: passed in 1 hour 46 minutes, the key on every node after 62. The chain paid the
validator's votes of epochs 1, 2 and 3, and has 12 of its blocks; 11 have a block after them,
which builds on their payload. The gateway answered 12 blocks, 12 envelopes, 16 proposer
preferences, 4 attestations and 4 PTC votes; 975 leaves were left, one for the ceremony and 48
signed.

With Reth (`LODESTAR_REGISTER=1 LODESTAR_EL=reth`), two runs. The second, on 2027-01-01, passed
in 27 minutes: the contract on Reth refused a changed proof and took the right one (746,818 gas),
Prysm's state had the registration at slot 4, the chain paid the validator's votes of epochs 4, 5
and 6 and has 12 blocks of it, each built on, with 9 transactions in their payloads; the gateway
answered 12 blocks, 12 envelopes, 13 proposer preferences, 4 attestations and 4 PTC votes. The
first, on 2026-12-31, did not get to the fork. The registration was in Prysm's state; then, from
the start of epoch 3, Prysm's client of the local validators got no answer in time from Prysm's
node and proposed no more blocks. The cluster's key has no part in the chain until the fork. The
cause is not found out, and the second run did not show it again.

With `LODESTAR_REGISTER=1` the cluster also has the validator's BLS key, imported, and signs
with it until the fork: the migration of a validator that exists
([../lodestar](../lodestar/README.md)). Run on 2027-01-02 (go-ethereum `137e737c`): passed in 27
minutes. With the BLS key the chain paid the votes of epochs 1 and 2, and the gateway signed 4
attestations, 4 aggregates, 13 blocks, 13 RANDAO reveals, 4 PTC votes, 13 proposer preferences,
126 sync committee messages, 190 contributions and 2,064 selection proofs. With the leanXMSS
key it paid the votes of epochs 4, 5 and 6 and has 11 blocks, each built on. Two things of
Prysm before the fork:

- Its blocks have no payloads. The client cannot make the request for Heze's envelope to a
  remote signer: "could not map execution requests: execution requests is nil"
  (`MapExecutionPayloadEnvelope` reads Gloas's requests, and a Heze envelope has another field).
  No request reaches the gateway. It is so for any Web3Signer, and it is not patched here. The
  test does not require the envelope or the payloads of Prysm before the fork.
- Of its 13 blocks 10 are in the chain, in 5 of the 7 slots of epochs 1 and 2. A block takes
  two signatures of the cluster there, the RANDAO reveal and then the block, about 320 ms each,
  and Prysm's node had the blocks 1.9 to 2.2 s into their slots, where a block of the devnet's
  6-second slots is due at 1.5 s. After the fork the reveal is a VRF proof that one node gives,
  and every block was in time.

# A leanXMSS key behind Teku

Research, cargo feature `pq`. The devnet of [../lodestar](../lodestar/README.md) with Teku in
place of Lodestar: one Teku of `orb-devnet-1` (`b559d316`, consensus-specs v1.7.3; the image is
pinned in `run.sh`) is the beacon node, the validator client of the 63 local validators and, with
`teku.patch`, the client of the cluster's validator, which signs through `mpc-gateway`. On a
network with the post-quantum fork Teku's validator client runs only in the node's process. The
execution client is go-ethereum.

```sh
integration/teku/run.sh tools DIR      # the genesis generator, and Teku's image with the patched client
LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e teku_validates -- --ignored --nocapture
```

The test is Lodestar's (`tests/e2e/lodestar.rs`), with the same checks and the same options; the
genesis is made by `../lodestar/run.sh`. About 17 minutes. Ports 8545, 8551, 9000, 9100, 9101,
9596 and 30399 must be free.

Run on 2026-12-31: passed in 17 minutes. The chain paid the validator's votes of epochs 1, 2 and
3 for head, source and target, and has 19 of its blocks, each with a payload that the next block
builds on, each payload a block of the execution chain. The gateway answered 19 blocks, 19
envelopes, 14 proposer preferences, 4 attestations and 4 PTC votes, each with a signature; 963
leaves were left of 1,024, one for the ceremony and 60 signed.

With `LODESTAR_ORBIT=1 LODESTAR_EL=geth` (the validator outside the core, and withdrawals in the
payloads), run on 2026-12-31: passed in 23 minutes. A duty in epochs 2, 3 and 4 and none in 1, 5
and 6; epochs 2, 3 and 4 paid, epoch 5 without an entry; 5 blocks of the validator, each built
on, with 5 withdrawals in their payloads; the gateway signed 3 attestations and 3 PTC votes.
Again on 2027-01-01, with each signed vote checked against the duty of its epoch: passed in 17
minutes, a duty in epochs 1 and 2 and none in 3 and 4, votes signed in epochs 1 and 2.

With `LODESTAR_REGISTER=1` (the key registered through the EIP-8483 contract, Izar at epoch 4,
the go-ethereum of `hegota-devnet-1`), run on 2026-12-31: passed in 27 minutes. The contract
refused a changed proof and took the right one (746,761 gas); Teku had the registration in its
state at slot 4, with the threshold of 1,024, and the upgrade gave the validator the key. The
chain paid its votes of epochs 5 and 6 for head, source and target, and has 12 blocks of it, each
built on, with 6 transactions in their payloads. The gateway answered 12 blocks, 12 envelopes, 13
proposer preferences, 4 attestations and 4 PTC votes.

With `LODESTAR_VRF_DEPTH=full` (the validator's whole VRF tree, 2^32 slots),
ended on 2027-01-01: passed in 1 hour 46 minutes, the key on every node after 62. The chain paid
the validator's votes of epochs 1, 2 and 3 for head, source and target, and has 17 of its blocks,
each built on. The gateway answered 17 blocks, 17 envelopes, 19 proposer preferences, 4
attestations and 4 PTC votes; 962 leaves were left, one for the ceremony and 61 signed.

- `teku.patch`: what Teku needs, on `b559d316`: 284 lines in seven files of its validator client.
  Stock Teku signs with local leanXMSS keys only and refuses an external signer on a network
  with the post-quantum fork. With the patch it refuses one with BLS keys only: a BLS key of an
  external signer signs until the fork, beside the validator's leanXMSS key. With the patch, a key of `--validators-external-signer-public-keys`
  in the 48-byte form (eight zero bytes, then the XMSS key) is a leanXMSS key of the signer at
  `--validators-external-signer-url`: the new `ExternalXmssSigner` sends each duty as the request
  Teku sends for a BLS key, with the 32-byte signing root, and takes the VRF proof of a block
  from `GET /pq/vrf/{key}/{slot}`. For such a key Teku has no secret, no leaf counter and no
  slashing record: the signer keeps them.
- `Dockerfile`: the image of `orb-devnet-1` with the patched validator client's jar, which
  `run.sh tools` builds from the same commit with JDK 25.

What the runs showed of Teku:

- It takes a whole network config and no part of one: `run.sh` gives it Teku's own mainnet
  values with the devnet's in their place.
- It derives no key from a mnemonic: the local validators have keystores from `eth2-val-tools`,
  one with the BLS key for the time before the fork and one with the leanXMSS key (ERC-8519).
  A build of that tool from 2026-12-28 on writes a keystore checksum this Teku does not read:
  `run.sh` pins the one before.
- It starts from a genesis of Heze and goes into Izar, which its own tests do not do.
- Without `LODESTAR_REGISTER=1` the validator of the remote key has no BLS key in Teku, and
  does nothing before the fork.

With `LODESTAR_REGISTER=1` the cluster also has the validator's BLS key, imported, and signs
with it until the fork: the migration of a validator that exists
([../lodestar](../lodestar/README.md)). Teku gets both keys as keys of the external signer. Run
on 2027-01-02 (go-ethereum `137e737c`): passed in 27 minutes. With the BLS key the chain paid
the votes of epochs 1 and 2 and has 12 blocks of the validator, each built on, one in each of
its slots of those epochs; the gateway signed 4 attestations, 12 blocks, 12 envelopes, 12 RANDAO
reveals, 4 PTC votes, 12 proposer preferences, 127 sync committee messages, 67 contributions and
508 selection proofs, and refused nothing. With the leanXMSS key the chain paid the votes of
epochs 5 and 6 and has 13 blocks, each built on. The test without options passed again with
this patch on the same day, in 17 minutes.

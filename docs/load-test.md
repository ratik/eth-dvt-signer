# Load test

**Status:** of the BLS load (sections 2 to 10), only the key-setup test (section 4.1) is implemented and run; the rest is a proposal. The leanXMSS load (research, `pq`) is implemented and run: [section 11](#11-leanxmss-research-pq-measured).

The RFP's capacity requirement: report the signatures per slot that the signer completes within
the attestation deadline, with proposals, aggregation and sync committee duties running at the
same time. Its target is about 100 attestations per slot. Today we have only latency numbers of
sequential or light traffic ([tee.md](tee.md), [ethereum-devnet.md](ethereum-devnet.md)).

## 1. What the test answers

1. The largest number of attestations per slot `A_max` that the network signs with no error and
   with p99 latency under the budget `B`, for 3 epochs in a row, with the other duties running.
2. The number of validators that one network can serve: `N_max = 32 * A_max` (each validator
   attests once per epoch).
3. Where the time goes at `A_max`: consensus (`authorization_ms`), apply, partial signatures
   (`collect_ms`), the gateway, the network.
4. The same with one node stopped (the 2 s leader timeout falls inside the burst).

`B` is 1 000 ms by default: an attestation is sent 4 s into the slot, and it still has to reach
the beacon node and the network in time for inclusion.

## 2. Why a synthetic load generator, not a validator client

- One key attests once per epoch. A validator client makes 100 attestations per slot only with
  3 200 keys that are active on a chain. A devnet with 3 200 genesis keys is heavy, and Hoodi stake
  of that size is not available now.
- The signer does not read the chain. It checks the request, the fork schedule of `ETH_NETWORK`,
  its clock (the time horizon) and the slashing history. A generator that follows the Hoodi clock
  and makes well-formed, non-slashable requests puts the same load on the signer.
- A real Lighthouse run stays the check of realism (section 7).

## 3. Topology on GCP

```
loadgen VM (e2-standard-8, europe-west4, not confidential)
  mpc-loadgen ──HTTP loopback──> mpc-gateway ──mTLS──> 4 sealed nodes (c3-standard-4, TDX, europe-west4)
```

- The nodes: the sealed image as in `gcp.sh up`, `ETH_NETWORK=hoodi`, `--roughtime` when the
  image passes it.
- The generator and the gateway run on one VM in the same region. The Internet round trip of
  `run-validator.sh` (about 13 ms to the test host) does not belong in a capacity number. A second
  run from the test host gives the number with the Internet path.
- The nodes admit the loadgen VM's internal address only.
- The VMs exist only during the run; `gcp.sh down` on any exit, as in `run-validator.sh`.

## 4. Keys

`N` keys, with `N = 32 * max(A)` of the ramp (6 400 for a ramp to 200 per slot).

- **Recommended: imported keys.** The script makes `N` random BLS keys and EIP-2335 keystores on
  the loadgen VM, splits each with `mpc-keytool split` (offline, in parallel), then
  `POST /keys/import`, `POST /keys/import/share` on each node and `POST /validators/activate`
  with test approver signatures (`mpc-admin`), for Hoodi's genesis validators root. No key is on
  any chain, so no real stake is at risk.
- Alternative: `N` DKG ceremonies. Every ceremony needs every node and runs through consensus;
  its rate is not measured yet. The setup time is itself a useful number (section 6).
- The setup rate and the state size were measured on the test host (section 4.1).

### 4.1 Key setup on the test host (measured)

`integration/load/run-keys.sh run NAME --dkg 3200 --import 3200 --batch 100`: 4 release signers
in one container with no network, `--eth-network hoodi`, test approvers (2 of 3). The driver is
`integration/load/keys.py`, the keystores come from `examples/load-keystores.rs`. Two runs on
2026-11-17/18 with the same arguments: `k6400` while a neighbour's Rust build used about 9 of
12 cores, `k6400-idle` with no build (two devnets used about 1.7 cores; CPU PSI "some" 0–2 %).

| Step | k6400 | k6400-idle | Per key |
| --- | --- | --- | --- |
| 3 200 DKG ceremonies (4 at a time) | 1 380 s | 1 301 s | ceremony p50 1.6 s, p99 2.4–3.0 s |
| 3 200 DKG activations (one at a time) | 1 671 s | 1 593 s | submit p50 450–460 ms, p99 780–970 ms |
| 3 200 `mpc-keytool split` (parallel) | 41 s | 45 s | |
| 3 200 registrations and 12 800 share installs | 1 918 s | 1 895 s | 1.7/s; submit p50 500 ms; share install p50 107 ms |
| Slashing history, 32 batches of 100 | 17 s | 16 s | batch submit p50 425–460 ms |
| 3 200 import activations (one at a time) | 2 575 s | 2 448 s | 1.3/s; submit p50 720–745 ms, p99 1.0–1.1 s |
| **Total, 6 400 validators** | **7 606 s** | **7 301 s** | about 0.9 s per DKG key, 1.4 s per imported key |

- No request failed in either run. The load of the neighbour cost about 4 % of the total time.
- `mpc-admin draft` and the two approvals take 15–35 ms per operation. The time is in consensus.
- **The limit is the admin nonce.** Each protected operation (activation, registration) carries
  the next nonce, so they go one at a time, about 0.3 s per block plus the round trip. The
  batched activation (`POST /validators/activate/batch`, up to 1 024 keys per approved
  operation) and the batched registration (`POST /keys/import/batch`, up to 128 manifests)
  remove them from the setup time (section 4.3).
- **DKG:** at most 4 ceremonies at a time (`dkg::MAX_ACTIVE`). The rate of ceremonies fell from
  3.1/s to 2.0/s while the completed ceremonies grew from 0 to 3 000, in both runs and with low
  CPU pressure, so it is not the neighbour. Section 4.2 has the cause and the fix. The rates of
  registrations and activations did not fall from 3 200 to 6 400 keys.
- **State on disk per node:** 0.23 MB empty, 34.7 MB after 3 200 DKG keys, 52.9 MB with
  6 400 validators: about 10.8 KB per DKG key and 5.7 KB per imported key, block history
  included (the activations add about 5 MB of blocks).
- **Memory:** RSS 280 MB at the start, 510–550 MB per node at 6 400 validators.
- For 6 400 imported keys on GCP the setup is expected to take about 2.5 h with one activation
  per key; with batched registrations and activations (section 4.3) about 5 minutes on the test
  host.

### 4.2 Why DKG slowed down with the number of keys (found and fixed)

Runs of 3 200 DKG ceremonies only (`keys.py --dkg 3200 --no-activate`), on the test host, branch
`perf/dkg-slowdown`. `run-keys.sh` with `TMPFS=1|secrets|state|stores` keeps all storage or one
partition of each node in memory, to separate the disk from the rest. Times per ceremony are
node 0's, from its log (start applied → completed); the rate is the driver's.

| Run | Total | Rate, first → last 3 min | Ceremony on the node, first → last 400 | Block interval p50 |
| --- | --- | --- | --- | --- |
| on disk (before) | 1 288 s | 2.96 → 2.13 /s | 780 → 1 182 ms | 238 → 265 ms |
| secret store in memory | 927 s | 4.07 → 2.88 /s | 520 → 824 ms | |
| state in memory | 1 121 s | 3.33 → 2.43 /s | 646 → 1 047 ms | 200 → 230 ms |
| both in memory | 850 s | 4.30 → 3.36 /s | 487 → 725 ms | 145 → 202 ms |
| **on disk, fixed** | **1 021 s** | **3.35 → 2.96 /s** | **642 → 708 ms** | 228 → 240 ms |

The cause:

- The replicated state (`registry-state`) and the secret store (`registry-secrets`) are
  `commonware-storage` `Metadata` stores. A `sync` that adds a key or changes the size of a value
  writes a new copy of the whole store with fsync, and encodes every value for it. The state is
  synced once a block and adds keys in most blocks. The secret store was synced 6 times a
  ceremony on every node (the seed, 4 acknowledged dealings, the share), one after the other in
  the DKG actor.
- Encoding a BLS12-381 point that the node computed (a DKG output) costs a field inversion: 3.8 µs,
  against 0.11 µs for a point decoded from bytes (`encoded::tests::point_encode_cost`). So each
  rewrite cost about 9 µs per stored share: with the stores in memory, one secret-store `sync`
  took 0.9 ms with 33 shares and 28 ms with 3 075, and the DKG actor was busy 6 % and then 56 % of
  the time (temporary timing in the actor). A test that read a store back from disk saw cheap
  rewrites: decoded points are already affine.
- The fsync of the rewritten copy (about 8 ms plus 1.8 ms per MB on the test host,
  `examples/metadata-sync.rs`) is about a third of the total time, but grows less.

The fixes:

1. Values held encoded (`crate::encoded::Encoded`): a value is encoded once, when it is put, and a
   rewrite copies its bytes. The bytes are the same as before: the stores are unchanged on disk.
   Used for the state and for the plain secret store (a sealed store already held bytes).
2. The seeds and acknowledged dealings in a partition of their own (`registry-secrets-pending`):
   5 of the 6 writes of a ceremony now rewrite only the material of the ceremonies in progress
   (about 4 KB a copy after 3 200 ceremonies), not every share (2 MB a copy). The share is
   written first, then the seed and dealings are dropped; a node stopped in between drops them
   at its next start. An older store's seeds and dealings move there at start. The recovery procedure keeps both
   partitions ([recovery.md](recovery.md), §6).

What is left: each block still rewrites the whole state with fsync (7.8 MB a copy after 3 200
DKG keys here), and each share still rewrites the share partition once. Both grow with the number of keys
(block interval 228 → 240 ms in the fixed run). A store that does not rewrite everything on each
commit is the change for much larger key counts.

Found on the way:

- **The DKG deadline is in blocks.** `DEADLINE_BLOCKS` = 32. With all storage in memory, empty
  blocks came every ~5 ms, and a ceremony failed 36 ms after its start, before the dealers had
  exchanged their dealings (`dkg3200-tmpfs`, ceremony 640). On the test host's disk, 32 blocks
  are about 7 s. Fast disks and short round trips (GCP nodes in one region) make blocks faster:
  the deadline needs a lower bound in time.
- **Restart time grows with the keys.** At 6 400 keys a node decodes its state in 5.7 s and its
  secret store in 2 s at start (point checks).

### 4.3 Batched activation and registration (measured)

On 2026-11-18, branch `feat/batch-activate` on top of the fixes of section 4.2, idle test host:

- `k6400-batch`: `run-keys.sh run k6400-batch --dkg 3200 --import 3200 --batch 100
  --activate-batch 1024`, up to 1 024 keys per activation (4 requests per phase);
- `k6400-batch2`: the same with `--register-batch 128`, up to 128 manifests per registration
  (`POST /keys/import/batch`, 25 requests).

| Step | k6400-idle | k6400-batch | k6400-batch2 |
| --- | --- | --- | --- |
| 3 200 DKG ceremonies (4 at a time) | 1 301 s | 1 021 s | 1 026 s |
| 3 200 DKG activations | 1 593 s (3 200 ops) | **1.7 s** (4 ops) | 1.8 s |
| 3 200 `mpc-keytool split` | 45 s | 43 s | 43 s |
| 3 200 registrations and 12 800 share installs | 1 895 s (3 200 ops) | 1 646 s (3 200 ops) | **104 s** (25 ops) |
| Slashing history, 32 batches of 100 | 16 s | 14 s | 13 s |
| 3 200 import activations | 2 448 s (3 200 ops) | **2.5 s** (4 ops) | 2.4 s |
| **Total, 6 400 validators** | **7 301 s** | **2 732 s** | **1 194 s** |

- A batch takes about as long as one key: one block, one admin nonce. A batch activation of
  1 024 keys: submit p50 408–538 ms. A batch registration of 128 manifests: submit p50 799 ms,
  draft p50 343 ms (`mpc-admin` reads and describes 128 manifests). The 3 200 registrations took
  48 s; the share installs, 4 at a time per key, ran behind them and ended 56 s later (install
  p50 60 ms).
- **The DKG is now the limit:** 86 % of the time, 4 ceremonies at a time (`dkg::MAX_ACTIVE`).
  The setup of 3 200 imported keys takes about 2.7 minutes.
- **State on disk per node:** 42.5 MB with 6 400 validators (52.9 MB one key per operation,
  45.9 MB with batch activations): fewer blocks and finalizations; the replicated state and the
  secret store have the same size.
- **Memory:** RSS 440–480 MB per node at 6 400 validators (510–550 MB before).
- No request failed.

## 5. Duty mix per slot

The generator follows Hoodi's slot clock (from the node's `GET /eth/network`). Validators are
assigned to slots by `index mod 32`, so each slot has `A = N / 32` attesters.

| Time in the slot | Duty | Count per slot | Notes |
| --- | --- | --- | --- |
| 0 s | `RANDAO_REVEAL`, then `BLOCK_V2` (header) | 1 each | forced every slot: the worst case for an operator; a fresh slot each time |
| 0 s | `SYNC_COMMITTEE_MESSAGE` | `S` (default 16) | `S` validators held in the sync committee for the run |
| 0 s | `SYNC_COMMITTEE_SELECTION_PROOF` | `4 * S` | one per subnet |
| 4 s | `ATTESTATION` | `A` | source = previous justified epoch, target = current epoch: never slashable |
| 4 s | `AGGREGATION_SLOT` (selection proof) | `A` | Lighthouse makes them ahead; here at the same time as the worst case |
| 8 s | `AGGREGATE_AND_PROOF_V2` | `ceil(A / 16)` | about the share of aggregators on mainnet |
| 8 s | `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF` | `S / 4` | |
| epoch start | `VALIDATOR_REGISTRATION` | `N` (optional, `--registrations`) | the limits are 16 per block and 1 024 waiting per node: a run with this switched on shows where `503` starts |

- All requests of one time point go at once. They are a burst, not a steady rate, as with a real
  validator client.
- The data is synthetic but well formed: block roots and committee indices from a seeded RNG,
  `fork_info` from Hoodi's schedule. The gateway computes and checks every signing root and
  signature, so a wrong signature fails the run.

## 6. Run plan

1. **Own server first** (the test host, 4 nodes in containers, development keys, Hoodi clock):
   the generator, the key setup and the report are checked there before any GCP time.
2. **GCP, ramp:** `A` = 25, 50, 100, 200 (then 400 if 200 passes), 3 epochs per step (about
   19 min). A step fails at the first error or when p99 > `B`. The run stops after the first
   failed step.
3. **GCP, one node stopped:** `A` = 100 for 3 epochs, the last node in the gateway's
   `--nodes` order stopped (a new `gcp.sh` command; `gcloud compute instances stop` of that VM).
4. **GCP, registrations:** `A` = 100 with `--registrations`.

Duration: about 1.5 to 2 h of VM time without the key setup (section 4.1: 6 400 imported keys
take about 2.5 h today). Cost: 4 × `c3-standard-4` and one
`e2-standard-8` for 2 h; a few US dollars at list prices (to be confirmed before the run).

## 7. Realism check (not a capacity number)

The devnet run with Lighthouse (`run-validator.sh`) with more keys: the Kurtosis genesis has
`num_validator_keys_per_node` keys per node; raise it to 256 and import 128 genesis keys into the
network with the migration scenario's flow. That gives 4 real attestations per slot and real
aggregation and sync committee duties. Its latency distribution must match the generator's at
`A` = 4.

## 8. Report

`load.json` and a table in this document, per step:

- requests per duty type, errors per status code;
- latency p50 / p95 / p99 / max per duty type, from the planned send time (so that a late send by
  the generator also counts);
- the share of attestations signed within `B`, and within 1 s, 2 s, 4 s;
- from node logs: `authorization_ms`, `apply_ms`, `collect_ms` p50 / p99; the block size in
  transactions;
- the gateway's own time;
- the generator's own lag (planned versus actual send time), to show that it is not the bottleneck;
- `A_max`, `N_max`, and the VM types.

## 9. Expected limits (to check)

- **One coordinator.** The gateway sends every request to the first usable node in `--nodes`
  ([gateway.md](gateway.md)). That node has at most 256 signing requests in flight; above that it
  answers `503`. A burst of `2 * A` (attestations and selection proofs) reaches 256 at `A` = 128.
  If this is the limit, the fix is in the gateway (spread requests over the nodes) or a larger
  limit, not in consensus.
- **Block size.** 1 024 transactions and 512 KiB per block. A burst larger than that takes more
  than one block.
- **Consensus under load.** Runs V and W showed higher latency with concurrent duties on
  commonware 2026.10.0 ([ethereum-devnet.md](ethereum-devnet.md)). The ramp will show it.
- **Registrations.** 16 per block makes `N` registrations at epoch start take `N / 16` blocks.

## 10. What to build

| Part | Where |
| --- | --- |
| `mpc-loadgen`: the clock, the duty mix, the burst sender, the report | `src/bin/mpc-loadgen.rs` (Rust: tokio, the crate's `eth::types` for the request bodies) |
| Key setup: keystores, split, import, activation | `mpc-loadgen setup`, with `mpc-keytool` and `mpc-admin` |
| GCP orchestration: the loadgen VM, the nodes, the ramp, teardown | `integration/tee/gcp/run-load.sh`, `gcp.sh` (a non-confidential VM and the firewall rule) |
| Own-server run | `integration/ethereum/scripts/env.sh load` |

## 11. leanXMSS (research, `pq`): measured

The capacity of four sealed nodes for leanXMSS attestations, 3 of 4 to sign, against the
amendment's target of about 100 attestations a slot.

**Method.**

- 150 validators, each with its own threshold key from an approved dealer ceremony, the dealers
  in turn. The keys are small (2^5 leaves, a VRF tree of depth 10): the cost of a signature depends
  on neither. Then the validators are activated.
- Bursts at the start of an epoch: 25, 50, 100 and 150 attestations at once, three epochs in a row
  for each size. Each attestation is by another validator, sent to the Web3Signer endpoint of the
  nodes in turn, with the operator's mTLS key. The connections are opened in the 5 s before the
  burst, so a request's time is the signer's: the consensus commit under slashing protection, the
  session of three keyholders, and the binding of the leaf in the anchor.
- The nodes have the anchor in GCS: a leanXMSS key needs it.
- Within 4 s: the attestation deadline of a 12-second slot.
- Checks: every attestation of 25, 50 and 100 signed; every node wrote the anchor and none says it
  did not answer.

**Runs.**

- Intel TDX: `integration/tee/gcp/gcp.sh pq-load IMAGE [MPC-ADMIN]`, four `c3-standard-4` VMs
  (4 vCPUs, 2 cores) in `europe-west4`, the anchor in the same region.
- AMD SEV-SNP: `SNP_PQ_LOAD=150 SNP_ANCHOR=gs://BUCKET SNP_ANCHOR_KEY=KEY.json
  integration/tee/snp/cluster.sh BUILD HOSTBIN RUN`, four guests on one EPYC 9124P server (Cherry
  Servers, Chicago), the anchor in `us-central1`.
- Both write `RUN/load.tsv` (one line a request) and `RUN/load-report.txt`
  (`integration/tee/lib/pq_load.py report`).
- Nodes in different regions: `NODE_ZONES="ZONE0 ZONE1 ZONE2 ZONE3"` (node I in zone I) for
  `gcp.sh pq-load`. A slot's other duties with each burst: `PQ_LOAD_GLOAS=EPOCH` (gcp) or
  `SNP_PQ_GLOAS=EPOCH` (snp), which adds Gloas to the fork schedule at that epoch and sets a
  registration policy that allows the preferences' fee recipient.
- Since 2026-12-19 the other duties go first, the block before the attestations, as in a slot.
- Keys of 2^18 leaves: `SNP_PQ_LOG_LEAVES=18`, with `SNP_DATA_SIZE=200G` (each guest keeps about
  1.3 GB of `cpk` per key; the default disk is 2 GB) and `SNP_PQ_KEY_WAIT=10800`. 5 of 7: `cluster.sh BUILD HOSTBIN RUN 7`. The
  machine type on GCP: `MACHINE=c3-standard-8`.

**Results (2026-12-17).** Milliseconds until the answer; every attestation of every burst was
signed on both.

| Burst | TDX: within 4 s | TDX: p50 | TDX: max | SEV-SNP: within 4 s | SEV-SNP: p50 | SEV-SNP: max |
| --- | --- | --- | --- | --- | --- | --- |
| 25 (1) | 25 | 691 | 1,435 | 25 | 1,468 | 1,646 |
| 25 (2) | 25 | 1,032 | 1,917 | 25 | 914 | 1,082 |
| 25 (3) | 25 | 571 | 719 | 25 | 887 | 1,236 |
| 50 (1) | 50 | 1,267 | 1,886 | 50 | 1,577 | 2,839 |
| 50 (2) | 50 | 1,120 | 1,668 | 50 | 1,462 | 1,764 |
| 50 (3) | 50 | 1,127 | 1,466 | 50 | 1,985 | 2,409 |
| 100 (1) | 100 | 2,626 | 3,199 | 100 | 2,497 | 2,948 |
| 100 (2) | 100 | 2,046 | 2,784 | 100 | 2,590 | 3,317 |
| 100 (3) | 100 | 2,053 | 2,845 | 100 | 2,042 | 2,705 |
| 150 (1) | 51 | 4,152 | 5,108 | 109 | 3,786 | 4,642 |
| 150 (2) | 39 | 4,729 | 5,106 | 96 | 3,850 | 4,674 |
| 150 (3) | 37 | 4,195 | 4,440 | 82 | 3,869 | 4,580 |

Keys: 150 in 160 s (TDX), 179 s (SEV-SNP); activation 1 to 3 s.

**Nodes in different regions, with a slot's other duties (TDX, 2026-12-18).** The same four
`c3-standard-4` VMs and bursts, the anchor in `europe-west4`. With each burst, at once: a block
proposal, two PTC votes and proposer preferences (Gloas), each by another validator. Two layouts:

- A: two nodes in `europe-west4`, one in `us-central1` (Iowa), one in `us-east4` (Virginia).
  `pq-load-20261218T094543Z`: every check passed.
- B: two nodes in `europe-west4`, one in `us-central1`, one in `asia-southeast1` (Singapore).
  `pq-load-20261218T091100Z`: every duty signed; one check failed, see below.

| Burst | A: within 4 s | A: p50 | A: max | A: block | B: within 4 s | B: p50 | B: max | B: block |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 25 (1) | 25 | 2,597 | 3,222 | 3,024 | 22 | 3,444 | 4,144 | 3,239 |
| 25 (2) | 25 | 1,612 | 2,190 | 1,958 | 25 | 2,318 | 2,956 | 2,354 |
| 25 (3) | 25 | 1,871 | 2,285 | 2,185 | 25 | 2,825 | 3,235 | 2,822 |
| 50 (1) | 50 | 2,280 | 2,931 | 2,631 | 50 | 2,675 | 3,530 | 3,427 |
| 50 (2) | 50 | 2,008 | 2,855 | 2,521 | 50 | 2,661 | 3,884 | 3,929 |
| 50 (3) | 50 | 2,227 | 2,890 | 2,346 | 50 | 2,508 | 3,244 | 3,027 |
| 100 (1) | 90 | 3,243 | 4,343 | 3,831 | 7 | 4,808 | 5,792 | 4,984 |
| 100 (2) | 94 | 3,564 | 4,575 | 3,897 | 33 | 4,325 | 5,771 | 4,945 |
| 100 (3) | 46 | 4,344 | 5,287 | 5,087 | 17 | 4,479 | 5,477 | 4,430 |
| 150 (1) | 9 | 4,548 | 5,678 | 5,197 | 7 | 5,941 | 6,689 | 6,651 |
| 150 (2) | 0 | 5,399 | 5,941 | 5,288 | 5 | 6,847 | 7,753 | 7,628 |
| 150 (3) | 1 | 4,762 | 5,431 | 5,708 | 11 | 4,422 | 6,097 | 5,976 |

The PTC votes and preferences of A: 1.2 to 4.2 s. Keys: 150 in 422 s (A), 502 s (B); activation
5 to 9 s.

**SEV-SNP on Scaleway: keys of 2^18 leaves, a slot's other duties, 5 of 7 (2026-12-19 and 21).**
100 validators, bursts of 25, 50 and 100 with a block, two PTC votes and preferences each; the
anchor in `europe-west4`. Each guest has 4 vCPUs.

- 8 cores: four guests on one EPYC 8024P server (`EM-I120E`, `fr-par-1`), 16 vCPUs on 8 cores.
  Keys of 2^18 leaves (`pq-load-20261219T000621Z`) and, as a control, of 2^5
  (`pq-load-20261219T072033Z`).
- 48 cores: four guests on one EPYC 8434P server (`EM-I520E`, `nl-ams-1`), each vCPU on a core of
  its own; keys of 2^18 leaves (`pq-load-20261221T193350Z`). Only this run had the change of who
  opens (§4.4 of the research note, "Who opens").

Every check passed in all three; every duty signed.

| Burst | 8 cores, 2^18: within 4 s | p50 | max | 8 cores, 2^5: within 4 s | p50 | max | 48 cores, 2^18: within 4 s | p50 | max |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 25 (1) | 25 | 3,580 | 3,832 | 25 | 1,589 | 2,258 | 25 | 1,880 | 2,209 |
| 25 (2) | 25 | 1,300 | 1,847 | 25 | 1,109 | 1,697 | 25 | 552 | 944 |
| 25 (3) | 25 | 1,372 | 1,710 | 25 | 1,232 | 1,574 | 25 | 726 | 919 |
| 50 (1) | 50 | 3,361 | 3,849 | 50 | 2,572 | 2,735 | 50 | 2,260 | 2,427 |
| 50 (2) | 50 | 2,675 | 3,203 | 50 | 1,922 | 2,341 | 50 | 944 | 1,141 |
| 50 (3) | 50 | 2,355 | 2,970 | 50 | 1,913 | 2,467 | 50 | 1,042 | 1,288 |
| 100 (1) | 0 | 6,891 | 7,469 | 66 | 3,790 | 4,356 | 100 | 3,443 | 3,773 |
| 100 (2) | 41 | 4,120 | 4,550 | 58 | 3,897 | 4,623 | 100 | 1,682 | 1,922 |
| 100 (3) | 33 | 4,486 | 5,932 | 18 | 4,331 | 4,825 | 100 | 1,778 | 1,978 |

The other duties at 100 at once: up to 7.3 s on 8 cores, up to 3.5 s on 48. Keys: 100 of 2^18 in
8,445 s on 8 cores and 5,768 s on 48; 100 of 2^5 in 137 s.

5 of 7, seven guests, keys of 2^5, with the other duties; every check passed in both:

- 8 cores (`pq-load-20261219T073038Z`): 25 validators, bursts of 25: all within 4 s, p50 1.8 to
  2.2 s, slowest 2.8 s. Keys: 25 in 94 s.
- 48 cores (`pq-load-20261221T214543Z`, with the change of who opens): 100 validators, bursts of
  25, 50 and 100: all within 4 s. p50 0.7 to 1.0 s (25), 1.2 to 1.4 s (50), 2.6 to 2.7 s (100),
  slowest 3.7 s; the other duties up to 3.3 s. Keys: 100 in 177 s.

**Who opens, and the machine size (TDX, 2026-12-20 and 21).** Four VMs in `europe-west4`, 200
validators with keys of 2^5, bursts of 100, 150 and 200 with the other duties. The images: from
the tree before the change of who opens (§4.4 of the research note: every keyholder of the session
opened, and the coordinator searched for the randomizer too), after it with the spare keyholders
asked after 1 s (two runs) and after 2.5 s, on `c3-standard-4`; and the last on `c3-standard-8`
(8 vCPUs, 4 cores).

| Burst | Before: within 4 s | p50 | 1 s, run 1: within 4 s | p50 | 1 s, run 2: within 4 s | p50 | 2.5 s: within 4 s | p50 | 2.5 s, `c3-standard-8`: within 4 s | p50 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 (1) | 100 | 2,927 | 100 | 2,423 | 100 | 2,677 | 100 | 2,778 | 100 | 1,425 |
| 100 (2) | 100 | 2,710 | 100 | 2,426 | 100 | 2,629 | 100 | 2,293 | 100 | 1,469 |
| 100 (3) | 97 | 3,314 | 100 | 2,695 | 100 | 2,675 | 100 | 2,376 | 100 | 1,497 |
| 150 (1) | 91 | 2,854 | 59 | 4,231 | 109 | 3,937 | 150 | 3,722 | 150 | 2,046 |
| 150 (2) | 45 | 4,359 | 122 | 3,924 | 146 | 3,374 | 147 | 3,833 | 150 | 2,035 |
| 150 (3) | 49 | 4,158 | 51 | 4,040 | 60 | 4,041 | 29 | 4,336 | 150 | 2,082 |
| 200 (1) | 5 | 5,474 | 18 | 5,000 | 73 | 4,603 | 1 | 4,881 | 200 | 2,436 |
| 200 (2) | 4 | 5,397 | 147 | 3,580 | 1 | 5,027 | 1 | 5,151 | 200 | 2,641 |
| 200 (3) | 24 | 6,024 | 0 | 5,151 | 24 | 4,963 | 19 | 5,161 | 200 | 2,732 |

Signed of 200, by epoch: before 191, 200, 199; 1 s 199, 200, 5 and 199, 180, 184; 2.5 s 188, 100,
175; `c3-standard-8` all. Every attestation of 100 and 150 signed in all. Runs:
`pq-load-20261220T201436Z` (before), `…T203234Z`, `…T215314Z` (1 s), `pq-load-20261221T130001Z`
(2.5 s), `…T142739Z` (`c3-standard-8`); every check passed in the last.

**What it shows.**

- 100 at once are all signed within 4 s on both platforms. 150 are all signed, in under 5.2 s.
- Time grows with the burst: the sessions' commits and reveals go through each keyholder's actor
  one after another.
- Across an ocean the capacity halves: 50 at once are all signed within 4 s, 100 mostly not.
  Every quorum of three has a node in another continent, and a signature crosses to it several
  times: the consensus commit, the commit, reveal and open of the session.
- In those runs the block came after the attestations and took about as long as the slowest
  of them. A block waits for its keyholder's anchor record to cover its slot, so a block that
  arrives after a record was started waits for the next. The PTC votes and preferences wait for
  no record and were faster. Sent first since, the block takes about as long as the attestations.
- The limit is the CPU of each node, not the key size: on 8 cores 100 at once were as late with
  keys of 2^5 as with 2^18. With each vCPU on a core of its own (48 cores), 100 at once were all
  within 4 s with keys of 2^18. Twice the cores on GCP (`c3-standard-8`) halved the time: 200 at
  once all within 4 s, p50 2.4 to 2.7 s.
- The first burst of each size is the slowest: the first signature of each key.
- Asking only the first quorum to open signs 150 at once sooner on `c3-standard-4`. Past the
  capacity (200 at once there) it leaves more unsigned: a session now gives up 5 s into the
  openings, where before it waited twice the coordinator's own search more. Not one of them is
  within 4 s either way.
- 5 of 7 signs 100 at once within 4 s (48 cores), p50 2.6 to 2.7 s against 1.7 to 3.4 s for
  3 of 4 there (keys of 2^18). Why the later epochs are slower with seven: not looked into.
- Not measured: the transfer of a key of 2^18 leaves (`cpk`) between nodes in different
  regions.

**Found by it.** The first TDX runs failed the first burst of every size: a new key's first leaf
waited for its anchor record on the signing actor, about three a second (0 of 100 signed). The
checks before a session now run beside the sessions, and one record covers the leaves of every
session waiting (`ae83f56`). On Scaleway's servers a guest wrote no anchor record: QEMU's user
network asks only the host's first nameserver, there `127.0.0.1` ([tee.md](tee.md)). With a node
in Singapore and the anchor in `europe-west4` (layout B), that node's anchor records got no answer
within 2 s twelve times, all during the bursts. A node without its record signs under its restart
floor alone (degraded) until the next is written. Not fixed: the record writes may wait behind the
burst's leaf bindings, which go through the same client. The first run with keys of 2^18 leaves
(2026-12-18) signed 2 of 9 bursts: a dealer's ceremony actor fell behind the committed state while
it made its keys and submitted committed commands again, about 280,000 through consensus where
1,300 were needed; the logging of them held two nodes back during the bursts. The actor now reads
every queued event before each step (research note, §6.4).

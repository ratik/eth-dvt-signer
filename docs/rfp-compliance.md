# Lido RFP compliance

How eth-dvt-signer meets the appendix of the Lido RFP
[open Ethereum validator signers for on-prem and isolated hardware](https://research.lido.fi/t/rfp-open-ethereum-validator-signers-for-on-prem-and-isolated-hardware/12209).
State as of 2027-01-02. Amendment 1 (2026-12-14, [post 21](https://research.lido.fi/t/12209/21)) makes leanXMSS required: [below](#amendment-1-leanxmss).

Status: **Met** (done and tested), **Gap** (met, with a limit named in the row), **Partial**, **Planned**.

## Conditions

| Condition | Status | Evidence |
| --- | --- | --- |
| On-prem support (cloud TEE optional) | Met | AMD SEV-SNP guest on the operator's EPYC server: image, configuration attestation and launch measurement done; a four-node cluster tested on one and on two bare-metal SNP servers (EPYC 8124P), each node's chip pinned ([tee.md](tee.md)). GCP Confidential VMs (Intel TDX) run as the cloud option. |
| Not tied to one consensus client: 3+ CL clients, stock validator clients, standard remote-signing API | Met | Lighthouse, Teku, Nimbus, Prysm and Lodestar on a Kurtosis devnet ([ethereum-devnet.md](ethereum-devnet.md)); Lighthouse against sealed TDX nodes on GCP. Prysm's blocks came late on the devnet's 4 s slots once its keys included a sync committee member ([ethereum-devnet.md](ethereum-devnet.md#prysm-and-lodestar-runs-aa-to-ac)). |
| No tee-signer code | Met | Independent Rust codebase on commonware. Some safety rules follow ideas from tee-signer's design; they are credited in [research/tee-signer-comparison.md](research/tee-signer-comparison.md). |
| Threshold signing (appreciated) | Met | Threshold n − f of n nodes, n ≥ 3f + 1, n is a setting (up to 64); tested with 4 nodes, 3 to sign ([architecture.md](architecture.md)). |

## Requirements

| Requirement | Status | Evidence |
| --- | --- | --- |
| Code open source; closed platforms listed | Met | MIT ([LICENSE](../LICENSE)). Closed parts: AMD SEV-SNP firmware, microcode and root keys; on GCP the Intel TDX module, Google firmware and vTPM, Cloud Attestation, KMS and IAM; optional S3/GCS Object Lock for the anchor. |
| Remote-signing API v1.4+ | Met | v1.4.0 spec vendored in `tests/vectors/remote-signing-api/v1.4.0`, checked by `tests/eth_remote_signing_api.rs` ([remote-signing-api.md](remote-signing-api.md)). |
| Key never leaves the boundary in plaintext; generated inside or imported encrypted; recovery by encrypted copy or new key | Met | Dealerless DKG; offline split of an EIP-2335 keystore into HPKE-encrypted shares ([key-import.md](key-import.md)); resharing and replacement keep the key ([resharing.md](resharing.md), [reconfiguration.md](reconfiguration.md), [recovery.md](recovery.md)). DKG and resharing need every node online. |
| Signer parses each request and computes the signing root itself | Met | `Protection::authorize` computes the root from the parsed duty (`src/slashing.rs`); a client root that differs is refused (`SignError::RootMismatch`, `src/signer/coordinator.rs`); the gateway recomputes it too (`src/gateway/route.rs`). |
| No slashable message without access to the TEE signing infrastructure | Gap | A signature needs n − f nodes. Without the WORM anchor, a rollback of every node at once can still sign a crafted surround vote ([threat-model.md](threat-model.md#not-covered)); with it, the protocol model signs no slashable message, proved by induction ([formal.md](formal.md#the-anchor-by-induction)). |
| EIP-3076 inside the boundary, record written before the signature goes out | Met | The record is committed by consensus before keyholders receive the authorization ([slashing-protection.md](slashing-protection.md#atomicity-and-the-signing-gate)); interchange import and export ([slashing-protection.md](slashing-protection.md#imported-history-eip-3076)). |
| Survives host clock travel, restarts, rollback of stored state | Gap | Roughtime quorum, 5 of 9 operators by default ([ethereum-signing.md](ethereum-signing.md)); restart floor ([slashing-protection.md](slashing-protection.md#the-restart-floor)); optional WORM anchor ([anchor.md](anchor.md)). Sealed images do not pass `--roughtime` yet. No hardware monotonic counter. |
| Fee recipient, exit permissions changeable only with explicit confirmation; non-matching registrations and exits refused | Gap | m-of-n offline Ed25519 approvers ([administration.md](administration.md)); builder registrations and, from Gloas, proposer preferences checked against the policy. The fee recipient of locally built blocks before Gloas is not covered. |
| Signed releases | Planned | No tags or release signatures yet. |
| Reproducible builds | Met | The TEE image is built twice and the digests compared ([integration/tee/README.md](../integration/tee/README.md)). |
| Crypto dependencies pinned to exact versions | Met | commonware, blst, aws-lc, rustls, hpke, sha2 and the other crypto crates pinned with `=` in [Cargo.toml](../Cargo.toml); Rust 1.99.1 in [rust-toolchain.toml](../rust-toolchain.toml); Cargo.lock for the rest. |
| Short threat model and list of what the design trusts | Met | [threat-model.md](threat-model.md). |

## Amendment 1: leanXMSS

leanXMSS is in the cargo feature `pq`, not in the default build. The design and every measurement
are in [research/pq-validator-signatures.md](research/pq-validator-signatures.md).

| Requirement | Status | Evidence |
| --- | --- | --- |
| leanXMSS signing of validator duties; BLS until the fork | Partial | BLS: the rows above. leanXMSS: one threshold key per validator, 3 of 4 (or 5 of 7), made by a dealer ceremony that the approvers start; duties signed under slashing protection. Tested on four sealed TDX nodes on GCP, on SEV-SNP guests, and in one cluster of two TDX VMs and two SEV-SNP guests on two EPYC Siena servers (65 checks passed, 2026-12-17, [tee.md](tee.md#the-sev-snp-platform)). A validator client's duties on a local devnet: the row of the validator clients below. Not yet: duties on a public PQ network. |
| Keys per EIP-8483; the design Ethereum picks (PQ Gasper or PQ Orbit) | Partial | The registration with its proof of possession, approved by the approvers (`mpc-admin draft pq-register`), in the layout of the contract the devnets deploy (`sys-asm@38c6ece0`: 40-byte keys, calldata of 2,394 bytes). Checked against that contract on a local devnet (2026-12-31, [integration/lodestar](../integration/lodestar/README.md)): its leanXMSS verifier accepted the cluster's proof and refused the same with one bit changed, the beacon chain took the registration, and the upgrade to Izar gave the validator the key, which then did its duties. Not on a public network. Ethereum picked PQ Orbit for Izar (ACDC #194, 2026-12-22; in consensus-specs since v1.7.2). The signer follows it: the duties and the envelope of v1.7.3, run with Lodestar's `orb-devnet-1` on a local devnet, with the validator in the core and outside it. Outside the core it attested only in the epochs it was drawn into the orbit, was paid for them and for no other, and proposed as before. Until 2026-12-30 the signer followed PQ Gasper with aggregation (the `pq` branch), which is no fork's plan now. |
| No leaf used twice across restarts, clock changes and rollbacks, even with root on the host | Met (research) | The leaf comes from a counter in the replicated state, not from the clock. Each keyholder keeps a record of its openings, and the leaf marks are in the anchor, so a rollback of every node does not give a leaf back. Before it opens a leaf, each keyholder binds it in the anchor, create-only, to the message: two faulty nodes of four (f + 1) cannot open a leaf twice, which without the binding they could ([threat-model.md](threat-model.md#adversaries), [anchor.md](anchor.md#leanxmss-leaves-research-pq)). The anchor is required, and its retention must outlast the key. In the mixed run a leaf was bound for every duty signed. A model of the keyholder's side, checked in every reachable state, has a node open at most one message per leaf through restarts, an older copy of its disk and a clone; and when a share changes hands, the old and the new holder open no leaf in common, while consensus is safe and the state is not rolled back ([formal.md](formal.md#leanxmss-leaves-research-pq)). The model's scope is small: up to 5 leaves. |
| Key made inside the boundary or imported encrypted; proof of possession spends a leaf; VRF secrets stay inside; a test-network key not used on mainnet | Partial | The dealer runs in a sealed node, and every keyholder checks its attestation of the manifest. Shares go sealed to each keyholder (HPKE, the PSK from ML-KEM-768). The proof of possession takes the key's next leaf. The VRF seed goes only to the keyholders, sealed. The proof names the chain id. A key is activated for one chain, once: a duty of another chain is refused, and so is an activation for another chain, with no leaf taken (`tests/e2e/pq.rs`). The dealer sees the whole key while it makes it. No import of an existing leanXMSS key. |
| PQ builds of three CL clients' validator clients; patches public | Met (research) | The `orb-devnet-1` validator clients of Lodestar, Prysm and Teku (consensus-specs v1.7.3, Izar with PQ Orbit), each with a patch that is in the repository (`integration/lodestar/lodestar.patch`, `integration/prysm/prysm.patch`, `integration/teku/teku.patch`): no validator client asks a remote signer for a leanXMSS signature yet. Each signs through the gateway with a 3-of-4 key of the cluster on a local devnet of its own beacon node: attestations, PTC votes, proposer preferences, blocks and the envelopes of their payloads. The chain pays the validator's votes and builds on its blocks. Lodestar: with its mock execution engine, with go-ethereum and with Reth, with the validator's whole VRF tree, with the validator outside the core, and with the key registered through the EIP-8483 contract (2026-12-31, [integration/lodestar](../integration/lodestar/README.md)); and against four sealed SEV-SNP guests, by the quick start as it is written, also with a key of 2^18 leaves and the whole VRF tree (2026-12-31, [pq-quickstart.md](pq-quickstart.md)). Prysm and Teku: with go-ethereum, with the validator's whole VRF tree, with the validator outside the core, and with the key registered through the contract (2026-12-31 and 2027-01-01, [integration/prysm](../integration/prysm/README.md), [integration/teku](../integration/teku/README.md)). A validator that exists moves to its leanXMSS key under the same cluster: with each of the three clients the cluster signed the validator's duties of Heze with its BLS key, imported, until the fork, and with the leanXMSS key from it, and the chain paid its votes on both sides (2027-01-02; with Prysm the blocks before the fork have no payloads: Prysm's request for Heze's envelope to a remote signer fails in Prysm). Under Lodestar also, on 2027-01-02: a keyholder stopped for an epoch, and a lost keyholder replaced while the client signed, with every vote paid and at most one block lost in a run; and the end of a key: with its leaves used the nodes answer `412`, a deposit makes a second validator with the cluster's next key, and the first one leaves by a withdrawal request that no key signs. Not upstream: the patches are for the devnet's branches. Not on a public network. |
| Threshold optional; if done, shown | Met (research) | 3 of 4 on TDX, SEV-SNP and both in one cluster; 5 of 7 on TDX and on SEV-SNP. A lost keyholder is replaced by a new sealed node, whose attestation the other keyholders check before they seal their parts of the share to it; the key does not change, and its shares are not refreshed ([resharing.md](resharing.md#replacing-a-lost-keyholder-of-a-leanxmss-key-research-pq)). Run on TDX VMs and on SEV-SNP guests, 3 of 4 and 5 of 7 with two keyholders lost ([tee.md](tee.md#results)). The forgery threshold of leanXMSS is f + 1 nodes without the anchor's binding (BLS: 2f + 1); the binding closes it. |
| Capacity: hundreds of milliseconds a signature, about 100 attestations a slot on servers; signing time, first signature after a restart, key generation | Met (research) | See the table below. |
| Storage of the combiner's public data (`cpk`) | Gap | 4,800 bytes a leaf: 1.26 GB per validator per node for 2^18 leaves (about 3 years). Every node keeps the whole `cpk` on its own disk, so 3,200 validators take about 4 TB a node. Accepted: no new service in the signing path, and a node repairs a bad chunk from any peer. |
| 30 days of leanXMSS duties on a public PQ network, no leaf twice, no slashable signature | Planned | Needs a public PQ network. |

Capacity, 150 validators, bursts of attestations at the start of an epoch, three per size:

| | Four sealed TDX nodes on GCP (`c3-standard-4`), anchor in GCS in the same region | Four SEV-SNP guests on one EPYC 9124P server, anchor in GCS in a nearby region (server in Chicago, bucket in `us-central1`) |
| --- | --- | --- |
| 100 at once | all within 4 s, p50 2.0 to 2.6 s | all within 4 s, p50 2.0 to 2.6 s, slowest 3.3 s |
| 150 at once | all signed, under 5.2 s | all signed; 82 to 109 within 4 s, slowest 4.7 s |

- One at a time (four processes on one server, no TEE): p50 about 0.4 s, most of it the consensus
  commit's disk sync. The first signature through a node that just restarted: 0.4 to 0.5 s.
- Key generation, 2^18 leaves, 3 of 4: 93 s on 5 threads on a 6-core server. A whole ceremony on
  four TDX VMs of 2 cores, with the VRF tree of 2^32 leaves: 2 h 9 min. BLS signing does not
  slow down meanwhile (p50 139 ms).
- A lost keyholder's replacement, such a key and tree: 63 minutes on a TDX VM of 2 cores, 75 to
  77 on an SEV-SNP guest of 4 vCPUs; nearly all of it is the new keyholder building its tree.
- Nodes in two continents (two in `europe-west4`, one each in Iowa and Virginia, TDX), with a
  block proposal, two PTC votes and proposer preferences in each burst: 50 at once all within 4 s,
  100 at once 46 to 94 within 4 s (p50 3.2 to 4.3 s). Every duty signed. With a node in Singapore
  instead of Virginia, its anchor records got no answer within 2 s during the bursts.
- Keys of 2^18 leaves on SEV-SNP (Scaleway), with a block, two PTC votes and preferences in each
  burst: 100 at once all within 4 s (p50 1.7 to 3.4 s) on a 48-core EPYC 8434P server, where each
  guest's vCPU has a core of its own; on 8 cores shared by the four guests 0 to 41 within 4 s, as
  with keys of 2^5. The limit is the CPU, not the key size. 100 keys of 2^18: 1.6 h on 48 cores.
- More cores on TDX: on four `c3-standard-8` (4 cores each) 200 at once all within 4 s, p50 2.4
  to 2.7 s, twice as fast as on `c3-standard-4`.
- 5 of 7 (seven SEV-SNP guests, keys of 2^5): 100 at once all within 4 s, p50 2.6 to 2.7 s, on
  the 48-core server; 25 at once all within 4 s on 8 cores.
- Method, runs and every burst: [load-test.md](load-test.md#11-leanxmss-research-pq-measured).

## Nice to have

| Item | Status | Evidence |
| --- | --- | --- |
| Threshold signing | Met | See Conditions. |
| Formal model of the slashing-safety logic | Gap | Kani proves that the slashing rules (`slashing::rules`) decide exactly the specification (K-1 to K-5, all pass); TLC proves the protocol model safe under the fault model (one Byzantine node, crashes, one-node restores: 36.6 M states, exhaustive). Under whole-network rollbacks with the restart floor, TLC proves that no double proposal or vote is signed (1.008 G states, exhaustive); with the WORM anchor, no slashable message is signed: proved by induction (Apalache) for any two slashable duties, any slots and epochs and logs of any length ([formal.md](formal.md#the-anchor-by-induction)). The limit: four nodes with one faulty, and the checks without the anchor are bounded (short logs, 6 duties). The model found BUG-10 (the restart floor exempted what a rollback authorized) and BUG-11 (the anchor exempted it too), both fixed. |
| Remote attestation a third party can verify | Met | `mpc-admin attest`, `mpc-gateway` and `mpc-keytool split --attestation-policy` verify SNP reports (VCEK chained to pinned AMD ARK/ASK; measurement, TCB, configuration, chip_id) and TDX evidence ([tee.md](tee.md), [gateway.md](gateway.md)). |
| Protection against cloned devices | Partial | The anchor detects a clone ([anchor.md](anchor.md)); shares are sealed to the measured image ([tee.md](tee.md)). |

## What is checked

| Check | Status | Evidence |
| --- | --- | --- |
| BLS signatures and signing roots: consensus-spec-tests | Met | `ssz_static` vectors (`tests/eth_vectors.rs`); Ethereum BLS vectors (`tests/eth_bls_vectors.rs`). |
| Slashing protection, with restarts: EIP-3076 interchange tests | Met | Interchange tests v5.3.0 (`tests/vectors/eip3076`, `tests/unit/eth/interchange.rs`); restart floor tests ([slashing-protection.md](slashing-protection.md#tests)). |
| API: remote-signing API spec | Met | See Requirements. |
| Capacity: load test, signatures per slot within the attestation deadline | Planned | Plan in [load-test.md](load-test.md). Measured so far: latency p50 50 ms / p95 95 ms on GCP TDX; p50 330 ms / p95 669 ms on the devnet; 6,400 validators set up in 1,194 s. |
| Live duties: 7 days on Hoodi, 30 days on Hoodi or mainnet, no slashable signature | Planned | Next: the on-prem launch is done. |

Also: fuzzing of all decoders (`fuzz/`).

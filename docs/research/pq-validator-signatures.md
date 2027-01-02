# Post-quantum validator signatures: threshold leanXMSS in eth-mpc-signer

Research note, 2026-12-14, merged to `main` on 2026-12-22. Behind the research feature `pq`, which
no deployment enables. What is built, and how, is said in each section.

Sources:

- [ethresear.ch/t/26391](https://ethresear.ch/t/distributed-validator-middlewares-and-post-quantum-signatures/26391),
  "Distributed validator middlewares and post-quantum signatures" (Obol, 2026-12-10).
- [ObolNetwork/pqdv](https://github.com/ObolNetwork/pqdv): `docs/prawns.md`, `docs/leansig.md`,
  `docs/dv-architecture.md`.
- consensus-specs, branch `pq` at `b4e9a9b` (2026-12-12), and again at `4aa9b2e5d` (2026-12-15,
  the 160-bit sizes, §2.3): `specs/_features/pq/validator.md`,
  `beacon-chain.md`.
- `py-lean-pq 0.23.0b3`, the library that branch pinned until 2026-12-15 (now `0.24.0b1`): `crates/lean_xmss` (`lib.rs`, `hash.rs`,
  `wots.rs` in full, `scheme.rs` and `tree.rs` in part). The leanXMSS specification
  ([leanXMSS.pdf](https://github.com/leanEthereum/leanVM/releases/download/doc-latest/leanXMSS.pdf),
  as of 2026-12-14), steps 4 to 9 and the costs. See §2.3.

- PRAWNS: Boneh, Bünz, D., Litchev, Nazirkhanova, "Threshold Hash-Based Signatures from Threshold
  PRFs", ePrint 2026/2142, version of 2026-09-21. Read in full except the lattice proofs (§4.1, App. A).
- Kondi, Kumar, ePrint 2026/2194 (see §2.1).

Statements marked **[ours]** are our reasoning, not a source.

## 1. What changes

Ethereum's planned post-quantum validator signature is leanXMSS: a stateful hash-based signature.

- A key is a Merkle tree of one-time keys (leaves). The validator chooses the leaf for each
  signature. The spec says it MUST NOT sign two different messages at the same leaf. The record of
  used leaves must survive restarts and move with the key. A key has a limited number of leaves and
  must rotate when they are used up.
- If one leaf signs two different messages, anyone can forge a third (Obol estimates about 2^62
  hashes for a typical pair). This is worse than BLS: reuse gives a forgery, not only a slashing.
- Partial signatures cannot be added, so BLS threshold signing does not carry over. Kondi-Kumar show
  that black-box threshold signing of hash-based signatures is insecure. PRAWNS avoids this result
  by doing the work at key generation.
- The parameter set moves. The `pq` branch now has one tree of height 32 over Keccak-256 with a
  2,264 B signature (§2.3; 1,894 B until 2026-12-15). Earlier sets in the last three months: 2,404 B (EIP-8450, two layers),
  1,556 B, and the Poseidon set of the leanSig crate (2,536 B), which the `pq` branch does not use.

## 2. PRAWNS: what the paper says

- **Context-aware threshold PRF (§2).** `Eval(sk_i, x, ec)` takes an evaluation context. Shares
  for the same `x` under different contexts cannot be combined. The message is the context. Without
  it the scheme is insecure (Remark 3: about 1.5t shares over three messages give a signature).
- **Keygen is a dealer (§3.1).** The dealer runs the threshold PRF keygen, sets the chain starts
  `x_i = F(msk, (i, 0))`, builds the chains, sets `pk` from the top row, and publishes the
  combiner's key `cpk[i,j] = y[i,j] XOR F(msk, (i,j))` (top row in the clear). `cpk` holds no
  secret: the combiner is untrusted. Size: ℓ x (d-1) values per one-time key (Remark 2).
- **Signing (§3.1).** Party k computes the cut `P(m)` and sends `Eval(sk_k, (i, j_i), m)` for each
  chain. The combiner unmasks `cpk` and outputs a standard Winternitz signature. Verification does
  not change. For XMSS (§3.4) the same is done per leaf, `cpk` is linear in the number of leaves,
  and the combiner builds the Merkle paths from `cpk`.
- **Honest rule and threshold (§1, Fig. 3).** The only guarantee: an honest party gives shares for
  at most one message per one-time key. Without coordination between signers, security needs
  t > (n+f)/2. With n = 3f+1 and t = 2f+1 (our `n - f`) this holds. If signers coordinate so that a
  key signs only one message, the condition is not needed (§1, end).
- **Theorem 3.1:** adaptive security of the one-time scheme, if the threshold PRF is adaptively
  secure, P is collision resistant and cover-free, f is second-preimage resistant on (d-1)-iterates,
  and H is target collision resistant. XMSS, XMSS-MT and the rest are argued in prose (§3.4), not
  proven.
- **Randomizer (Remark 4, §3.4).** With a keyed message hash `P(k', m)` (needed when P is only eTCR,
  to halve its output), the randomizer must not be chosen by one party or by the combiner: they could
  bias it. Two ways: a threshold VRF with a proof of correct evaluation (2 rounds), or commit-reveal
  among the t signers (3 rounds).
- **Two threshold PRFs:**
  - `F_hash` (§5): replicated keys. Party i holds `k_S` for every (t-1)-set S without i:
    C(n-1, t-1) keys (3 for 3-of-4, 15 for 5-of-7, 84 for 7-of-10). Plus pairwise mask keys for
    context awareness. Adaptively secure in the ROM (Thm. 5.1). Hash only.
  - `F_lat` (§4): Shamir shares over an LWR PRF. Scales (30-of-40 given as practical). Statically
    secure only (Poly-LWR). Being Shamir-based, it allows resharing, changing n and t, and proactive
    refresh with standard protocols (§6).
- **Eval takes the quorum J** in both constructions (§4). The quorum must be fixed before shares are
  requested. A share for one quorum does not combine with shares for another.
- **No robustness (§4).** A party that sends a bad share is not detected. The paper points to
  leveled homomorphic signatures or a NIZK per share as fixes.
- **DKG is open (§6).** It needs the one-way function f inside MPC to build `cpk`. "Not impractical
  for small n" per their ref. [35].
- **XMSS-MT (§3.4):** a hybrid. When the signers move to the next XMSS tree, an MPC builds that
  tree's `cpk`, and the used tree's `cpk` is erased. `cpk` is then kept for one tree only.

### 2.1 Kondi-Kumar

"A Black-Box Impossibility Result for Threshold Signing Standard Hash-Based Signatures",
2026-09-23. Read: §1-2, §5-6. Not read: §3-4 (extractability proofs).

- **Model (Def. 5.1–5.2):** a key generation protocol where every party uses the hash only as a
  black box, and the output is a public key plus shared signing state. The corrupted set is random
  and passive. Schemes: W-OTS, W-OTS+ (with checksum), XMSS, SPHINCS+.
- **Theorem 5.1:** with n = m + k parties (k constant) and m the extraction size (ℓ for W-OTS+,
  ℓ + h for XMSS), m corruptions forge. Hence no black-box DKG for n > 67 (W-OTS+, w=16) or about
  n > 87 (XMSS).
- **Small n (Thm. 6.1, Table 1):** m-1 of m corrupted parties forge with probability > 2^-22 for
  m = 4 (about 2^32 work), > 2^-28 for m = 3, > 2^-45 for m = 2 (W-OTS+ with w = 16, ℓ1 = 64).
  This is the number Obol quotes.
- **Not covered:** a trusted dealer (PRAWNS is named as such a scheme, p. 3, and set aside), MPC
  that evaluates the hash inside the circuit, leaf reuse. There are no positive constructions.
- **Target-sum encodings** (leanXMSS) are not treated: the analysis is for W-OTS+ with checksum
  chains. **[ours]** The argument probably carries over. Unproven.

What it means for us **[ours]**:
- The attacks need all but one (or all but a constant number) of the parties corrupted, far above
  our f. The result rules out "cheap" dealerless keygen where each party hashes its own chain parts;
  it does not threaten a 3-of-4 cluster with one faulty node.
- A dealer in a TEE is outside the theorem. Its security is the enclave's: the dealer must not leak
  its hash inputs (chain starts).
- A dealerless keygen, if we ever build one, must hash inside MPC (the expensive path Obol took).

### 2.2 From Obol (not in the papers)

- Dealerless keygen measured at about 1.11 MB per leaf per operator for 3-of-4. A 3-year key
  (about 312k leaves) is about 347 GB per operator.
- In a 3f+1 cluster, f+1 corrupt operators can forge (2 of 4, 3 of 7), not 2f+1 as with BLS
  (`dv-architecture.md`). **[ours]** Check: with c corrupt parties, two quorums of t with disjoint
  honest parts exist when 2(t - c) <= n - c, that is c >= 2t - n. For t = 2f+1, n = 3f+1 this is
  c >= f+1. Our consensus does not help here: f+1 faults also break consensus safety, so two roots
  can be committed for one leaf. With BLS, f+1 faults give a slashable double vote; with XMSS they
  give a forgery.

### 2.3 leanXMSS as the `pq` branch has it (read 2026-12-14, sizes of 2026-12-15)

The parameters changed on 2026-12-15 (consensus-specs `4aa9b2e5d`, `py-lean-pq 0.24.0b1`, leanVM
`f8e8dad18`): hash values of 20 bytes in place of 18, so 80 chains in place of 72, target sum 160
in place of 147, 40-byte keys and messages in place of 36, a signature of 2,264 B in place of
1,894, the context string `leanXMSS:h32w4T160`, and 40-byte VRF nodes. Nothing else in the
verifier changed. `src/pq` follows since the same day: it verifies the branch's known-answer
test, and `py-lean-pq 0.24.0b1` accepts a threshold signature of ours. The table below has the
new values. The measurements of §6.3 were taken with the old ones: `cpk` is now 4,800 B per leaf
(1.26 GB for 2^18 leaves) and each hash step works on values 11% longer; not measured again.

leanVM 0.25 (2026-12-17, leanVM `17e7af99c`) changed the encoding only: the context string is
`leanXMSS:160-v1` and three zero bytes, the public key is `P`, then the root, and the leaf index
of a signature is big endian. The scheme verifies the same in 0.26 (2026-12-20). Lodestar's
`pq-devnet-5` uses 0.25; the `pq` branch still pins `0.24.0b1`, and so does ethlambda's
`pq-devnet-5` (leanVM `8b49ee6b7`). `src/pq` follows 0.25 since 2026-12-25: a key or a signature
of one encoding is not valid in the other. A key made before cannot be used after. The reference
vector is now one of `py-lean-pq 0.25.0`, which also accepts a threshold signature of ours.

From the code and the specification named in Sources, not from Obol.

| | |
|---|---|
| Tree | one tree of height 32, 2^32 leaf indices, one signature each |
| Hash value | 20 bytes |
| Hash | `Th(P, A, x)` = first 20 bytes of Keccak-256(`P | A | x`). `P` is a 20-byte public parameter, `A` the 22-byte compressed address of FIPS 205 |
| One-time key | WOTS+C: 80 chains, positions 0 to 3, target sum 160 |
| Public key | 40 B: `P`, then the root |
| Message | 40 B: the signing root, then 8 zero bytes |
| Signature | 2,264 B: leaf index (4 B, big endian), randomizer `R` (20 B), 80 chain values, 32 path nodes |
| Verification | 114 Keccak-256 calls, 126 permutations |

- Chain `i` of leaf `e`: `C[i][m+1] = Th(A(CHAIN, e, i, m), C[i][m])`. The leaf is `Th` over the 80
  chain ends. Tree nodes are `Th` over two children.
- Digest: `D = Keccak-256(R | P | root | FRAME | M | BE32(e))`. Its first 20 bytes give 80 two-bit
  digits. `D` is a codeword when the digits sum to 160. The signature opens chain `i` at the
  position of digit `i`.
- A digest is a codeword with probability about 2^-16.4 (2^-17 with the old set). The reference
  signer tries `R = R0 + c` for c = 0, 1, ... and takes the least c that works: about 84,000
  trials, one permutation each (84,352 on average; 129,958 with the old set).
  `R0` is a secret PRF of the message and the leaf. The verifier accepts any `R` that gives a
  codeword.
- A single signer derives every secret from one 32-byte seed with SHAKE256. The verifier sees none
  of this.
- Pruning (specification, step 8): a key may cover a range of leaves a..b only. A node above no
  leaf of the range is a surrogate node, a pseudo-random value. Verification does not change. The
  specification names distributed validators as a user of this: they "compute a key in MPC at a
  cost per one-time key".
- Leaf choice (`validator.md`): the validator chooses `leaf_index` and must never sign at one leaf
  twice. `XMSSLeafCounter`, a plain counter, is "a minimal example". `beacon-chain.md` at this
  commit has no rule on which leaf a message may use. When the 2^32 leaves are used, "the
  validator must rotate its key".
- The text of EIP-8530 at the commit the branch links still says that a leaf is derived from the
  slot and the message type and that verifiers reject other leaves. The branch code does not do
  this (Obol: changed 2026-12-05). This can move again.
- Deposits are not signed. The deposit carries the XMSS public key and a VRF root. Before the
  deposit the validator preregisters: it signs the binding of its public key to the withdrawal
  credentials and the VRF root "at a new leaf".
- VRF tree: depth 32, one leaf per slot, SHAKE256, derived from a 32-byte `vrf_seed` that is
  independent of the XMSS key. The RANDAO reveal is the slot's secret and its Merkle branch. The
  VRF root cannot be changed.
- No selection proofs (aggregators are assigned). No sync committees (EIP-8390).
- Reference verifier: `lean_xmss::verify` in
  [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) `crates/lean_xmss`. It works
  without std, is MIT or Apache-2.0, and is not on crates.io.
- Devnets: [ethpandaops/pq-devnets](https://github.com/ethpandaops/pq-devnets) has devnet-0 to
  devnet-4; the pq-devnet-4 configuration was added 2026-12-12. Which spec commit it runs: not
  checked. All were archived by 2026-12-14, and pq-devnet-5 is a draft without a date. The
  devnets of PQ Orbit (§2.4) came after: orb-devnet-0 (2026-12-17 to 26), and orb-devnet-1, live
  since 2026-12-28 with Izar at genesis, consensus-specs v1.7.3 and leanVM bindings 0.25.0
  ([its specification](https://notes.ethereum.org/@ethpandaops/orb-devnet-1), read 2026-12-30).

What it means for us **[ours]**:

- `cpk` per leaf: positions 1 and 2 masked and the ends in clear, 80 x 3 x 20 = 4,800 B.
- One attestation per epoch is about 82,000 leaves a year at 12-second slots; the other duties add
  little. 2^18 leaves are about 3 years, and their `cpk` is about 1.26 GB per validator per node.
- The dealer makes a pruned key over leaves 0 to 2^18 - 1. It has no seed, so the surrogate nodes
  are random values. The key cannot be extended later: when the leaves are used, the validator needs
  a new key. After Izar the chain takes no registration, so that is a new validator by a deposit,
  and the old one leaves by a withdrawal request, which no key signs. Run on a devnet on
  2027-01-02 with a key of 128 leaves: `412` from the node once they were used, the second
  validator active ten epochs after its deposit, the first one paid out
  ([integration/lodestar](../../integration/lodestar/README.md)).
- A dense counter in the replicated state (§4.3) is the spec's own example, kept in consensus.
- Grinding is public work: about 84,000 permutations per signature, made by each keyholder
  that opens (§4.4, "Who opens").
- Keygen work per leaf: 320 PRF points, each one hash per `F_hash` key (6 keys for 3-of-4, 35 for
  5-of-7), plus 240 chain steps and the leaf. That is about 2,200 hashes per leaf for 3-of-4 and
  11,500 for 5-of-7: 5.7 x 10^8 and 3 x 10^9 hashes for 2^18 leaves. Estimate; the measured times
  are in §6.3 and in [load-test.md](../load-test.md#11-leanxmss-research-pq-measured).

### 2.4 EIP-8483 and PQ Orbit (read 2026-12-16)

**EIP-8483, "Post-Quantum Material Registration"** (EIPs master, draft). Before the fork, the
execution address of a validator's withdrawal credentials registers post-quantum material for
its BLS key through a system contract.

- The material of a validator is 72 bytes: a leanXMSS public key, then 36 bytes the EIP gives
  no meaning, meant for the VRF root. Our ceremony makes both. The text still has the sizes of
  before 2026-12-15 (36-byte key, 1,894-byte signature).
- The contract takes a registration only with a proof of possession: a leanXMSS signature at
  any leaf over `keccak256(POP_DOMAIN ++ chain_id (32 bytes, big endian) ++ validator's BLS
  key ++ XMSS key)`, padded with zero bytes to the message length. `POP_DOMAIN` is
  `keccak256("leanXMSS registration proof of possession v1")`.
- Calldata: the BLS key (48), `pq_data` (72), a consolidation target BLS key (48), a sweep
  threshold (2), the signature. The proof does not sign the last two.
- So the bytes a registration signs are fixed today, which they are not for the
  preregistration of the `pq` branch (§6.4).
- Built (2026-12-16): the approvers approve a registration with `mpc-admin draft pq-register`
  (`ceremony_id`, `chain_id`, `validator_pubkey`, the BLS key), then `sign` and `submit`. They
  approve a chain and a validator, not a hash: the state makes the message from the key it
  holds and gives it the key's next leaf. `GET
  /pq/registration/{ceremony_id}/{chain_id}/{validator_pubkey}` on any node then gives the
  proof of possession, `pq_data` (the key, then the VRF root) and the contract's calldata;
  `sweep_threshold`, which the proof does not sign, is a query parameter, zero if absent.
  Asked again, the proof is the same.
- The contract the devnets deploy (`sys-asm@38c6ece0`, on `hegota-devnet-1` and
  `orb-devnet-1`; read 2026-12-31) has the sizes of the `pq` branch since 2026-12-15, not the
  EIP's older text: a 40-byte key, eight zero bytes after the hash, `pq_data` of 80 bytes. Its
  calldata is 2,394 bytes: the BLS key (48), `pq_data` (80), the sweep threshold (2, little
  endian, in ETH), the signature (2,264), sent by the withdrawal address with a fee of 0.0005
  ETH. A consolidation is a request of its own: 128 bytes, the BLS key, 32 zero bytes and the
  target's BLS key, with no proof, so nothing of it is made by a node. Until 2026-12-31 the
  node gave 2,442 bytes, with the target of the older text before the threshold: this contract
  reverts on that length.
- Checked against the contract on 2026-12-31, on a local devnet with the go-ethereum of
  `hegota-devnet-1` and Lodestar's `orb-devnet-1`
  ([integration/lodestar](../../integration/lodestar/README.md), `LODESTAR_REGISTER=1`). The
  withdrawal address sent the node's calldata; the contract's leanXMSS verifier
  (`lean-xmss@627950c`, EVM code) accepted the cluster's proof for about 747,000 gas, and refused
  the same call with one bit of the proof changed; the beacon state had the registration a
  slot later, with the sweep threshold as the query named it; and the upgrade to Izar gave
  the validator the key. The unit test still makes the hash a second time from the EIP's formula
  (`tests/unit/pq/state.rs`). Not on a public network.
- Its leaf rule is ours: one signature at a leaf, the chain id in the message, and a key that
  signed on a test network never used on mainnet.

**PQ Orbit** (EIPs pull request 12904, in the tree as draft EIP-8558). The other path of the
fork, beside PQ Gasper (EIP-8530, what the `pq` branch has).

- No proof aggregation and no aggregation committees: validators broadcast single
  attestations and the proposer groups them. A validator signs the duties of §4.5 that we
  have, and no aggregate.
- Only an attesting set attests in an epoch: a core of the largest validators and an orbit
  sampled from the rest. A validator outside the core attests about once in 98 epochs, so it
  uses far fewer leaves than one attestation an epoch.
- A signature is accepted at any leaf, with no leaf derived from the slot; the draft names the
  signer's record of used leaves, written before a signature is released, as the main
  protection. This is what §4.3 and the anchor do.
- Preregistrations and exits are signed with the XMSS key for a system contract, as in the
  `pq` branch. Their bytes are not in the draft.

**Orbit is the choice** (read 2026-12-30). All Core Devs Consensus #194 scheduled PQ Orbit as the
lead change of Izar on 2026-12-22, and consensus-specs has it in Izar since v1.7.2. Key
registration (EIP-8483) goes into Heze and an execution fork of its own, before Izar (All Core
Devs Execution #252, 2026-12-29). No fork has a mainnet date. What v1.7.3 changed for a signer,
against the `pq` branch:

- No aggregate at all: an attestation in a block carries the attesters' signatures, and "a
  validator is never selected as an aggregator".
- No preregistration (EIP-8205, removed in v1.7.2) and no voluntary exit signed with the XMSS
  key (its request was removed in v1.7.3): a validator exits by a withdrawal request of its
  execution address. So the key signs the duties of §4.5 and the EIP-8483 registration, and
  nothing else.
- The envelope's execution requests are Heze's seven lists, not eleven.
- A key has 2^32 leaves in the validator guide (`XMSS_KEY_LEAVES`); a signature is at any leaf,
  and the guide asks for a record of the leaf before the signature is released, which survives
  restarts and moves with the key. The VRF tree is unchanged (`VRF_SECRET`, `VRF_LEAF`,
  secrets in batches of 1,024, SHAKE256), as `src/pq/vrf.rs` has it.
- Sizes: 7,168 core seats and 1,024 orbit seats an epoch (`CORE_SIZE`, `ORBIT_SIZE`). On
  orb-devnet-1 the core starts at 1,838 ETH, so a validator of 32 ETH is outside it: it attests
  only when it is drawn into the orbit, from 38,048 candidates, and still proposes in the slots
  the lookahead gives it.

## 3. Mode: per-key scheme, not a node mode

Proposal: a signing scheme per validator key, not a separate PQ mode of the node.

- The fork will have a period where BLS and XMSS validators exist together. One cluster must sign
  for both. A node-wide mode would need two clusters.
- `CeremonyConfig` gets a scheme field: `Bls12381` (today) or `LeanXmss { params }`. The keyholder,
  storage and slashing code branch on the key's scheme.
- All PQ code is behind a cargo feature `pq`, off by default, until the spec and the parameters are
  fixed. With the feature off, the build and the wire format stay as they are.
- PQ transport and PQ consensus identities (ML-KEM, ML-DSA from commonware) are a separate,
  cluster-wide change. They do not depend on this work and wait for a commonware release.

## 4. New work, by area

### 4.1 Crypto library (`src/pq/`)

- Threshold leanXMSS with `F_hash`, dealer keygen, partial evaluation, combine.
- One parameter set (§2.3) behind a version tag in `params`. No generic hash: a changed set in the
  spec is a new tag.
- Our own `verify` (the coordinator needs it to reject a bad combination). Tests: it accepts a
  signature made by the reference library (a fixture: the branch's known-answer test), and `py-lean-pq` accepts ours (a script).
  `lean_xmss` is not a dependency: it is not on crates.io, and a git dependency would enter the
  `Cargo.lock` of the measured image.
- Cluster size: `F_hash` limits us to small clusters. Proposal: support 3-of-4 and 5-of-7, and
  refuse larger PQ ceremonies. BLS keys keep `MAX_PARTICIPANTS = 64`.

### 4.2 Key generation: dealer in the TEE **[ours]**

PRAWNS keygen is a dealer by design (§2); a DKG is an open problem in the paper. Dealerless MPC
keygen costs hours and hundreds of GB per key. We already trust the TEE with shares. Proposal: run
the paper's dealer inside an attested enclave.

- One keyholder enclave is the dealer for a key (chosen by consensus). It draws `msk`, builds the
  tree and `cpk`, sends each keyholder its PRF keys over an attested channel, publishes the public
  key and `cpk` hash through consensus, and deletes `msk`.
- Other keyholders accept their keys only from an enclave whose measurement is the expected one.
- Cost: local hashing only, seconds to minutes per key (estimate, not measured).
- What we lose: during keygen one enclave holds the whole key. This is the trust model of a trusted
  dealer, limited by the TEE. The same applies to Obol's dealer option.
- Our DKG decision for BLS (Feldman-Desmedt, no dealer) does not change.
- Decision (2026-12-14): the TEE dealer is the first step, a dealerless keygen (hash inside MPC) is
  the next one. What keeps that step small:
  - Both produce the same output: `pk`, `cpk`, and each party's `F_hash` keys. Signing, leaf state
    and storage do not see how the key was made.
  - `LeanXmss` parameters carry `keygen: TeeDealer`, shown with the key (as `origin` is today), so an
    operator always sees which trust model a key has.
  - A key made by a dealer stays a dealer key. Moving to DKG means a new validator key. The natural
    moment is the rotation when the leaves run out.
- What needs a TEE: only the dealer, and only during keygen. Sealing stays optional per node for
  signing, as with BLS: a plain keyholder holds one party's PRF keys, as it holds one BLS share
  today. A keyholder checks the dealer's attestation; it need not be sealed itself. A dealer on a
  plain node is allowed for tests only and is marked `keygen: PlainDealer`: its operator saw the
  whole key, and its commitments (§4.4, option 3) prove nothing.
- **[ours]** Optional hardening of the dealer: every keyholder sends a random contribution, and the
  dealer derives each `k_S` from all of them. A weak RNG in the dealer enclave then does not give
  weak keys. The dealer still sees `msk`.
- Size of `cpk`: ℓ x (d-1) masked hash values per leaf (Remark 2), plus the chain ends. With the
  parameters of §2.3 that is 4,800 B per leaf, about 1.26 GB for 2^18 leaves, per validator
  **[ours, arithmetic only]**. Options for keeping and moving it: §6.2.
- The paper's XMSS-MT hybrid (build the next tree's `cpk` when needed) does not apply: the `pq`
  branch has one tree (§2.3). The dealer makes the whole leaf range at keygen and forgets `msk`.

### 4.3 Leaf allocation in the replicated state **[ours]**

This is where our design is stronger than a middleware.

- The state machine assigns the leaf. The same block that applies the slashing rules to a duty also
  assigns `(validator, leaf)` from one counter per validator. The spec does not tie a leaf to a duty
  (§2.3), so there are no regions. All nodes agree on the leaf through consensus.
- The authorization that a keyholder signs becomes `(validator, root, leaf)`. Two different roots at
  one leaf cannot be committed.
- The anchor's marks get the leaf counters. A whole-network rollback is stopped as today.
- A node restored from a backup syncs the leaf state from consensus. It does not need Obol's
  two-epoch wait.
- The VC needs no leaf state. It sends a duty and gets a signature, as with BLS.

### 4.4 Signing

Decision (2026-12-14): ρ comes from commit-reveal now. A threshold VRF can replace it later, when an
audited post-quantum library exists.

The steps below are the design of 2026-12-14. The code differs: every keyholder of the session
commits, the first t to commit open, and the others only if those do not sign ("What is built"
below).

1. Coordinator fixes a quorum J of t keyholders (Eval depends on J, §2).
2. Commit: each keyholder in J draws `r_i` and sends `c_i = H(r_i, validator, leaf, root, J)`.
3. Reveal: the coordinator sends all t commitments. Each keyholder then sends `r_i`.
4. Open: the coordinator sends all t reveals. Each keyholder checks them against the commitments,
   sets the seed `H(r_1..r_t)`, takes the first counter whose encoding is valid (the target sum),
   which gives ρ, writes `(leaf, root, ρ)`, and sends `Eval(sk, J, (i, j_i), ec)` for the cut.
5. Coordinator combines, verifies the signature, returns it.

That is three round trips after the consensus commit. ρ must not be chosen by the coordinator or by
the consensus leader (Remark 4): a chosen ρ lets it bias the message hash. So ρ cannot simply be
proposed in a block. With one honest keyholder in J, ρ is unbiased, except by aborts (below).

Keyholder rule: before it sends opening shares, the keyholder writes `(leaf, root, ρ)` durably and
refuses any other `(root, ρ)` at that leaf. This is the paper's honest rule (one message per
one-time key), where the message includes ρ: two values of ρ for one root give two cuts, which is
the same as two messages **[ours]**. A retry with the same `(root, ρ)` and another quorum is
allowed. With t = 2f+1 > (n+f)/2 this is enough while at most f keyholders are faulty. The rule does
not depend on how ρ was made.

Built (`src/pq/keyholder.rs`): the record is one file per key with a fixed-size record per leaf,
synced before the opening is returned. The keyholder takes the seed, not ρ, and searches for ρ
itself, so ρ is never the coordinator's choice. A record that is neither empty nor the requested
pair refuses: an interrupted write costs the leaf. Known limit **[ours]**: the record is local. If
the disks of more than f keyholders are rolled back, they can open a second ρ for a root that
consensus already assigned to the leaf. Since 2026-12-15 the anchor covers this ("Leaves under the
anchor" below), and the state machine gives each duty its leaf (`src/pq/leaves.rs`).

Failures **[ours]**:
- A session that stops before any keyholder opens (step 4) leaves the leaf unused. A new session
  gives a new ρ. A party that sees the reveals and then stops the session gets one more draw of ρ,
  so each stopped session costs about one bit of the randomizer's security. The keyholder limits the
  commit sessions per leaf (a small constant) and then refuses the leaf.
- A bad opening share does not lose the leaf. The coordinator asks another quorum J' to open the
  same `(root, ρ)`, which the keyholder rule allows. With at most f faulty keyholders, a quorum of
  t = n - f honest ones exists. A keyholder outside J did not see the commit-reveal, so it needs
  proof that ρ is honest: commitments and reveals are signed by the keyholders, and a reveal's
  signature covers the set of t commitments. The signed transcript goes with the open request.
- The leaf is lost only if more than f keyholders fail after the first opening. The coordinator
  then asks consensus for a new leaf for the same root. The slashing rules see the same root, so
  this is a retry, not a second vote.

#### What is built (2026-12-15)

`src/pq/signing.rs`, `state::Command::Sign`. What it does, and where it differs from the steps
above (the session and the openings):

- **The leaf.** A protected command gives a 40-byte message (a signing root and eight zero
  bytes) the next leaf of an installed key: `mpc-admin draft pq-sign` with `ceremony_id` and
  `signing_root`, then `sign` and `submit`. A message that has a leaf keeps it. No rule of a
  validator's duties checks the message, so the approvers do. The state keeps the leaf of
  every message (`(ceremony number, leaf)` in the store).
- **The session.** `GET /pq/signature/{ceremony_id}/{signing_root}` on any node makes that node
  the coordinator. It asks every keyholder for a commitment. Once t have answered it waits
  200 ms for the others, and the session is all that answered, not a quorum fixed in advance.
  So a commitment does not name J: it is `SHA-256(tag, key, leaf, message, share index,
  value)`, and the base of the search is a hash of every value of the session by share index.
  A keyholder reveals for one set of commitments per session, its own among them, and opens
  only with a value for each of them.
- **The openings.** A keyholder answers with its opening for every quorum it is in (3 or 15),
  as in the check of the ceremony. The coordinator combines the first quorum whose keyholders
  all answered and tries the next if the signature does not verify.
- **Who opens** (since 2026-12-19). Each keyholder that opens searches for the randomizer first,
  about 84,000 hashes: most of a signature's work. So only the first t to commit are asked to
  open. The others of the session, revealed already, are asked too once one of the t refuses, the
  openings do not combine, two randomizers come back, or 2.5 s after the open requests pass without a signature. They open
  under the same randomizer, so with four keyholders in the session one wrong opening still costs
  no signature, only a second round of openings. The coordinator does not search: the randomizer
  the keyholders give is checked by the signature. Before, every keyholder of the session opened
  and the coordinator searched too: 5 searches per signature for 3-of-4 and 8 for 5-of-7, now t.
  In the SNP runs of 2026-12-19 on 8 cores a burst of 100 at once was late with keys of 2^5 as
  with 2^18: the CPU, not the key size. On GCP TDX (4 x c3-standard-4, keys of 2^5) the change
  signed more of 150 at once within 4 s, and past capacity, 200 at once, it left more unsigned: a
  session gives up 5 s into the openings, where before it waited twice the coordinator's own
  search more. The spares are asked after 2.5 s since 2026-12-21 (1 s before), so that a burst
  that is only slow does not ask them too. Twice the cores (c3-standard-8) signed 200 at once all
  within 4 s; on SEV-SNP with a core for each vCPU, 100 at once with keys of 2^18 all within 4 s
  ([load-test.md](../load-test.md#11-leanxmss-research-pq-measured)).
- A keyholder checks the leaf in its own committed state before it commits. One that has
  not applied the block yet says so and is asked again after 100 ms, then 200, 400, and every
  500 ms from then on. Until 2027-01-02 it was asked at the next round, 500 ms later. A follower
  applies a block after the voters, so a keyholder that took a share by a replacement answered
  so often, and with another keyholder down the signature then took 0.5 s longer (found on the
  devnet with Lodestar: a block's signature of 1.26 s, too late for a 6-second slot).
- A keyholder that has opened a leaf answers the commit with the same openings. So a signature
  that was made is made again by any node, with no new session: nothing stores signatures.
  Since only t open, that needs every one of them to answer; before, any t of the session.
- The limit: a keyholder reveals 4 times for one leaf, then refuses the leaf. The count is in
  memory, so a restart of the node gives 4 more.
- Each step waits 5 s. A keyholder
  forgets a session it did not open after 30 s.

Not built:
- The signed transcript. A keyholder outside the session cannot open the session's randomizer.
  If the session had only t keyholders and one of them gives a wrong opening or stops after
  another has opened, the leaf is lost: the keyholders that opened refuse a new randomizer.
  A second session of t keyholders that have not opened can still sign at the leaf with a
  new randomizer (the keyholder rule allows it: no keyholder opens two). Otherwise the message
  needs a new leaf, and today the state gives a message one leaf only.
- Duties. The key signs nothing by itself: no duty types, no slashing rules for them, no
  Web3Signer endpoint (§4.5). Each signature needs the approvers.
- Done since (below): the leaves under the anchor.
- Done since: a keyholder's search for the randomizer runs beside its sessions (§6.3). It
  still records and syncs one leaf at a time.

Tests: the keyholder's rules and a coordinator against four keyholders with real files
(`tests/unit/pq/signing.rs`: a silent keyholder, a spare that opens for a silent one of the
quorum, a wrong opening, the limit, a second randomizer at a leaf; five of seven with two silent and with a wrong opening); the simulated
network (`tests/pq.rs`); real processes with the approvers (`tests/e2e/pq.rs`).

#### Leaves under the anchor (2026-12-15, per key since 2026-12-16)

A used leaf must never open for a second message or a second randomizer, whatever is put back:
a keyholder's record of openings, a node's whole disk, or the state of the whole network. The
WORM anchor (docs/anchor.md) is outside all of them, so the rule is written there.

- An anchor record has the leaf marks of its writer: for each leanXMSS key, by the number of
  its ceremony, the highest leaf the writer may open. Before a keyholder commits in a session
  that would open a leaf, its record covers the leaf. A record that raises a key's mark raises
  it 64 further (`LEAF_RESERVE`), so one write serves the key's next 64 leaves. A record costs
  12 bytes more for each key.
- At start a node reads its own latest record. In a new session it opens no leaf of a key at
  or below the key's mark there: it may have opened that leaf before its record of openings
  or its state was put back. A leaf it did open it still gives again from its record of
  openings, with the same randomizer.
- The other nodes' marks are not a floor (they were until 2026-12-16; **[ours]**). A leaf that
  signed was opened by at least t - f honest keyholders, and each of them is held by its own
  record. The other honest keyholders are at most n - t, and with the f faulty ones that is
  fewer than t: they cannot open the leaf for another message. A floor from the others' marks
  added nothing to this, and it made every restart cost what the others had reserved.
- A node's records carry its marks from one anchor generation to the next: an acknowledged
  rollback (`mpc-admin anchor acknowledge`) gives no leaf back.
- A node that stops in good order (SIGTERM or SIGINT) takes back what it reserved: its last
  record has, for each key, the highest leaf it asked to open, and from then on it opens
  none. After its restart it opens the key's next leaf. A node that is killed starts under
  what it reserved.
- There is no degraded mode for leaves. If the anchor does not answer a write, the keyholder
  opens what its last record covers and nothing above. If the anchor did not answer at start,
  it opens no leaf in a new session until it is restarted with the anchor reachable. The BLS
  partials keep their own rule (the restart floor).
- A node also keeps in memory the leaves it opened since it started, so a record of openings
  put back under a running node does not open one again.
- After a rollback of the state a key's counter is behind its marks, and its duties get
  leaves that no keyholder opens. The approvers pass over them: `mpc-admin draft pq-skip`
  with `ceremony_id` and `leaf`, the first leaf to give (`POST /pq/skip`, protected, since it
  spends leaves). `GET /status` shows each key's mark at the node's start
  (`anchor.leaves_at_start`), and `mpc-admin anchor check` each node's marks in its latest
  record; the leaf to give is one above the highest of the nodes'.
  `GET /pq/status/{ceremony_id}` shows the key's `next_leaf`.

The first version (2026-12-15) had one mark for all keys: the number of the leaf assignment,
counted over every key. With one key it was right. With two it was not, found on 2026-12-16
before any run with two keys: after a rollback the duties of one key take the numbers up to
the mark, and the other key's next duty then has a number above the mark and a leaf that was
used. The marks are per key since.

What it costs:
- A keyholder that was killed opens none of a key's leaves between its last opening and its
  mark: at most 64 for each key. The other three sign. Two nodes of four killed together miss
  those duties, about 64 epochs of a validator's votes, unless the approvers pass the keys
  over the marks. A stop in good order costs nothing.
- The reserve is also how long a key signs while the anchor does not answer: 64 leaves.
- A build with `pq` writes records of its own version (2): it does not share an anchor with a
  build without it.
- A node without `--anchor` has none of this, as it has no anchor for BLS.

Tests: the keeper's rules, two keys with marks of their own, a stop in good order
(`tests/unit/anchor.rs`); a node stopped in good order opens the next leaf after its restart
and a killed one does not (`tests/e2e/anchor.rs`, an_8); the
command (`tests/unit/pq/state.rs`); on real processes with a `file://` anchor, two leanXMSS
validators vote, the whole network is put back to before the votes, the approvers
acknowledge, the state gives the same leaves to other duties and no keyholder opens either
key's; the approvers pass over the leaves, and both keys sign again (`tests/e2e/anchor.rs`,
an_7).

#### Finding the keyholder that sent a bad share

How serious it is **[ours]**: a bad opening share is a liveness fault only. It gives the attacker no
key material: the honest shares are for the recorded cut, which becomes public anyway. The key is
not compromised, so a bad share is no reason to generate a new key. A new key means a new validator
key on chain, and a rule "bad share, new key" would let one faulty node force a rotation. The
response is the one for a faulty node: mark it, leave it out of quorums, replace it (§4.6). A new key
is needed only when the key itself is in doubt: more than f keyholders faulty, or two cuts opened
at one leaf.

The cost can also be removed for small clusters: a keyholder may send, in one message, its shares
for every quorum it belongs to (3 for 3-of-4, 15 for 5-of-7, each ℓ hash values). The paper's
security game counts shares per point and context, whatever the quorum (§4), and the value at that
point is public after signing. The combiner then tries the quorums locally: no second round, and
the quorums that fail name the faulty keyholder at once.

The paper's PRFs are not robust (§2): the combiner sees only that the signature fails. Options,
cheapest first. All except the NIZK are **[ours]** and unproven.

1. **Exclusion.** The retry above already narrows it: if J fails and J' succeeds, the fault is in
   J \ J'. For 3-of-4 that is one keyholder. This is a suspicion (the coordinator may also lie), kept
   as a per-keyholder counter and a metric. No new cryptography. First version.
2. **Signed shares.** Every share is signed by the keyholder's identity key (the Ed25519 key every
   node has, sealed or plain). This needs no TEE. A
   share then is evidence that can be shown to others. Needed by options 3 and 4.
3. **Dispute opening against dealer commitments.** At keygen the dealer also publishes, per leaf, a
   Merkle root over `H(F(k_S, x))` for every key `k_S` and position x. This costs one root per leaf
   and is free for a TEE dealer (inside MPC it would mean more hashing). When a combination fails,
   each keyholder of J opens its share into the per-key values `F(k_S, x)` for the cut. Each value
   is checked against the commitment. A value that does not match, under the keyholder's signature,
   proves the fault of that keyholder to anyone. The valid values also give the signature without
   the masks, so the dispute completes the signing. The values are opened only for the recorded
   `(leaf, root, ρ)`, so the context masks are not needed for them (to prove).
4. **Dispute opening without commitments.** The same opening, checked by the other holders of each
   key (`k_S` has n-t+1 holders, a pairwise mask key has two). A mismatch blames a pair, not one
   keyholder. Weaker than 3; useful only for a key without dealer commitments.
5. **NIZK per share** (the paper's suggestion, §4): a hash-based proof that the share is computed
   from committed keys. Individual blame with no dispute round, but it needs a STARK prover inside
   the signing path and an audited library. Not planned.
6. **Leveled homomorphic signatures** (paper, §4): only for `F_lat`.

Decision (2026-12-14): we do not identify the keyholder for now. The first version only signs past
a bad share (another quorum, or shares for all quorums). Options 1-6 stay here for later. Known
cost: the commitments of option 3 cannot be added to an existing key, so a key made now can only
get options 1, 2 and 4.

Room for a threshold VRF, without building it now:
- ρ is in the signature and the verifier does not care how it was made. The change does not touch
  the validator public key, `cpk`, the PRF keys, the keyholder rule, or the leaf state.
- `LeanXmss` parameters carry `randomizer: CommitReveal`, and the signing messages carry the same
  tag. A VRF is a new value of this enum, changed per key through consensus (as a share generation
  is today), plus a ceremony that deals VRF key shares. No trait or plug-in layer until a second
  variant exists.
- With a VRF, steps 2-3 become one round, and a bad ρ share is caught by its proof.

### 4.5 Duties and API

- Types from the consensus-specs `pq` branch. That branch removes selection proofs. VRF outputs
  (RANDAO) come from a separate shake256 tree whose secrets every keyholder can compute: not a
  threshold operation.
- The Web3Signer API has no PQ types yet. We add them behind `pq` and follow any upstream proposal.
- Unlike Obol's design, the VC needs no new endpoint: leaf choice is ours (§4.3).

What a validator signs with its XMSS key (`validator.md` at `4aa9b2e5d`, read 2026-12-15). Each is
`xmss_sign(leaf, compute_signing_root(object, domain))`, and the signing root is the 32-byte one
of today with eight zero bytes after it:

| Duty | Object | Domain | Same object as our Gloas duty |
|---|---|---|---|
| Block proposal | `BeaconBlock` | `DOMAIN_BEACON_PROPOSER` | yes (the header's root) |
| Attestation | `AttestationData`, sent as a `SingleAttestation` | `DOMAIN_BEACON_ATTESTER` | yes |
| PTC vote | `PayloadAttestationData` | `DOMAIN_PTC_ATTESTER` | yes |
| Proposer preferences | `ProposerPreferences` | `DOMAIN_PROPOSER_PREFERENCES` | yes |
| Payload of a self-built block | `ExecutionPayloadEnvelope` | `DOMAIN_BEACON_BUILDER` | with Heze's two lists of key registrations among the execution requests (v1.7.3; the `pq` branch had six more lists) |
| Aggregate (the `pq` branch only; none with PQ Orbit) | `AggregateAndProof`: no selection proof, an `Attestation` without a signature, a STARK `proof` of up to 2^20 bytes | `DOMAIN_AGGREGATE_AND_PROOF` | no: a new container |

- Not signed any more: the RANDAO reveal (a VRF proof), selection proofs (aggregators are
  assigned), sync committee messages (removed), deposits. A self-built payload's bid carries a
  zero signature.
- Signed outside the duties, for a system contract, with no format in the specs yet: the
  preregistration (§6.4) and the voluntary exit (EIP-8531). Both are gone from Izar since
  v1.7.3 (§2.4).
- The branch does not redefine `AttestationData`, `BeaconBlockHeader`, `PayloadAttestationData`
  or `ProposerPreferences`, and it builds on Heze, which does not either: `src/eth` has them.
  The slashing conditions of proposals and attestations are the old ones.
- A deposit names an XMSS key as 48 bytes: eight zero bytes, then the 40-byte key
  (`XMSS_DEPOSIT_PREFIX`). A compressed BLS key never starts with a zero byte, so the 48-byte
  form can stand for a leanXMSS validator wherever a validator key stands today.

Built: `GET /pq/vrf/{validator}/{slot}` gives the RANDAO reveal of a slot, the VRF proof,
which a node makes alone from its copy of the seed. Since 2026-12-25 the validator may be its
48-byte key, which is what a validator client knows, and a slot more than 2 epochs ahead is
refused: before, whoever reached the API could take every future reveal at once.

Built (2026-12-15, decided the same day: one slashing database for both schemes): the first
four duties of the table; the envelope since 2026-12-25.

- The key of an installed ceremony is registered as a validator in the slashing database of
  the BLS keys (`slashing::Protection`), under its 48-byte form. Its `round` names the leanXMSS
  ceremony (the top bit set, then the ceremony's number). It signs nothing until the approvers
  activate it for a chain (`mpc-admin draft activate`), as any validator key.
- A validator client asks at the Web3Signer endpoint, `POST /api/v1/eth2/sign/0x{48 bytes}`,
  with the request types it has today. The node checks and authorizes the duty exactly as a
  BLS duty: the pinned network's fork, the horizon, the registration policy, the `Duty` command
  through consensus and the slashing rules.
- The block that authorizes a duty gives its message (the signing root and eight zero bytes)
  the key's next leaf. A retry has the same leaf. A duty the rules refuse takes none. With no
  leaf left the duty is refused before anything is recorded.
- The key's keyholders then sign at that leaf by the protocol of §4.4, and the answer is the
  2,264-byte signature.
- Before a keyholder commits in a session that opens the leaf of a duty, it checks the duty
  itself, with the code that checks one before a BLS partial (2026-12-16): the duty's period
  against its own clock, its restart floor, the anchored marks of blocks and attestations, the
  registration policy in force. Its anchor record then covers the duty's slot or epochs and
  the key's leaf in one write. A leaf it has opened it gives again without these checks:
  that is the same signature. A message the approvers approved (`pq-sign`) is not a duty and
  has only the leaf's check.
- Refused for a leanXMSS key: every other duty kind (`not_a_lean_xmss_duty`).
- The changes to the BLS path are behind the `pq` feature: the store's block application and
  its checks at start, the executor's validator lookup, the endpoint. In the coordinator the
  authorization step of a duty became a function of its own, with the same code.

Not built:
- `AggregateAndProof` in its new form, the exit and the preregistration: none of them is in
  Izar with PQ Orbit (§2.4).
- The post-quantum fork is in neither network of `eth::network`; a devnet's schedule may name it
  (`heze`, then `izar`, as Lodestar has them; 2026-12-25).
- EIP-3076 import and export for a leanXMSS key are not tried.

A validator client, 2026-12-25 (`integration/lodestar`, `tests/e2e/lodestar.rs`): Lodestar's
`pq-devnet-5` signs with a 3-of-4 key of the cluster, on a devnet of
one beacon node and 64 validators: attestations, PTC votes, proposer preferences, blocks and the
envelopes of their payloads. The chain pays the validator's votes for source, target
and head in epochs 1 to 3: a block included them with a STARK proof over their signatures. Its
blocks are in the chain, each with the VRF proof of a node, and the next block builds on their
payloads. Lodestar needed a patch: no validator client asks a remote signer for a leanXMSS signature yet (read in
Lodestar, Lighthouse, Prysm, Nimbus, Grandine and ethlambda; Teku's plan is to refuse too). Not
tried: an aggregator's header, for which the Web3Signer API has no type. The validator's VRF tree
has 2^10 slots there and is filled up to the depth of 32 with zero nodes (`Tree::validator_root`).

The same devnet, 2026-12-29, in two more runs
([integration/lodestar](../../integration/lodestar/README.md)):
- With the validator's whole VRF tree, 2^32 slots (`LODESTAR_VRF_DEPTH=full`, a start without
  `vrf_depth`). The key was installed on every node 62.5 minutes after the start: the dealer's
  tree took 15 minutes, and the three other nodes built theirs at the same time, on the one
  machine of 12 threads, in 47. The chain then paid the validator's votes of epochs 2 and 3 and
  has 14 of its blocks, each built on by the next. So Lodestar takes the root of a whole tree
  and its proofs. The run took 1 hour 46 minutes.
- With go-ethereum 1.17.12 as the execution client in place of Lodestar's mock
  (`LODESTAR_EL=geth`), driven over the engine API of Amsterdam. The run took 17 minutes and
  has 20 blocks of the validator; the payload of each is a block of the execution chain, and
  its fee recipient is the registration policy's. The mock would take any payload.

With PQ Orbit, 2026-12-30: the same test with Lodestar's `orb-devnet-1` (`b3eb359`,
consensus-specs v1.7.3) in place of `pq-devnet-5`. On our side the envelope's execution requests
changed (§2.4), and one line of context in the patch; the node's duties did not. The devnet
starts at Heze with the key registered and forks into Izar at epoch 1. The validator proposed
from epoch 1 and attested from epoch 2, when the client had found it under its new key. The
chain paid its votes of epochs 2 and 3 for source, target and head, and has 20 of its blocks,
each built on by the next; a block's attestation carries the attesters' signatures, 2,264 bytes
each, and no proof. 17 minutes. With go-ethereum 1.17.12 as the execution client: passed too,
12 blocks of the validator, each payload a block of the execution chain that pays the policy's
recipient. All 64 validators are in the core (`CORE_SIZE` 7,168), so no duty of a validator
drawn into the orbit was signed in these runs.

2026-12-31, with the same Lodestar, what the runs above had left open
([integration/lodestar](../../integration/lodestar/README.md) has the counts):

- The test now reads the gateway's count of answers: every run below has an answer with a
  signature for each of the five kinds of request, and the leaves left are the key's leaves
  less one for the ceremony and one for each answer.
- The validator's whole VRF tree, with the mock and with go-ethereum: 1 hour 46 minutes each,
  63 of them to the key on four processes of one machine.
- A validator outside the core (`LODESTAR_ORBIT=1`: `CORE_SIZE` 16, `ORBIT_SIZE` 24, the
  cluster's validator among the 48 others). It had an attester duty in about every second
  epoch, was paid for an epoch with a duty, had no entry in the rewards of an epoch without
  one, was asked for no vote then, and proposed as before. With go-ethereum the core's
  earnings are swept, and the validator's payloads carry withdrawals. Lodestar's mock engine
  builds none, and the node then refuses every proposer's envelope: with the mock the core
  stays under the sweep threshold.
- The key registered through the EIP-8483 contract on the running chain
  (`LODESTAR_REGISTER=1`, §2.4), with the go-ethereum and the Reth of `hegota-devnet-1`: the
  upgrade at epoch 4 gave the validator the key, and it did its duties from then on, with
  transactions in its payloads.
- Sealed nodes: the quick start as it is written, on four SEV-SNP guests, with the test key and
  with a key of 2^18 leaves and the whole VRF tree ([pq-quickstart.md](../pq-quickstart.md),
  [tee.md](../tee.md#results)).

- A second validator client, Prysm's `orb-devnet-1` (`dd5846af`), with its own beacon node
  ([integration/prysm](../../integration/prysm/README.md)): the same test and checks, in the
  core, outside it, with the whole VRF tree, and with the registration through the contract. Its patch is 223 lines:
  Prysm makes the signatures in six places of one file, and has JSON forms of the five
  objects already. Its client finds a validator by its BLS key and changes to the XMSS key at
  the fork by itself, which Lodestar's does not: it serves the fork's epoch too.
- A third, Teku's `orb-devnet-1` (`b559d316`), where one process is the node and the validator
  client ([integration/teku](../../integration/teku/README.md)). Its patch is 284 lines: Teku
  has an interface for the five signatures, which a new class implements with the requests
  Teku already makes for a BLS key at an external signer; a validator with a remote XMSS key
  is loaded as Teku loads one from an ERC-8519 keystore, without a BLS key. The same runs as
  with Prysm passed.

Not tried: the validator's duties before the fork, signed by the same cluster with a BLS key; a
consolidation through the contract; an execution client other than go-ethereum and Reth;
Lighthouse and Nimbus.

Tests: the store (`tests/unit/storage.rs`: activation, the rules, the leaves, none left, a
restart); real processes (`tests/e2e/pq.rs`: the endpoint, the same signature from another
node, the refusals, a restarted node). A keyholder's own checks, each on real processes with
a leanXMSS key: with the restart floor on, a block of a slot from before the nodes started is
authorized and no node opens a leaf for it; a node whose clock is a minute behind opens no
leaf for a vote of the current epoch while the other three sign it (`tests/e2e/pq.rs`); after
an acknowledged rollback and past the leaf mark, a vote that surrounds the one signed before
is authorized by the rolled-back state and refused by every keyholder for the anchored marks,
and a block of the current slot is signed (`tests/e2e/anchor.rs`, an_7); a PTC vote and
proposer preferences sign on a Gloas chain, preferences the policy refuses do not, and after
a change of the policy the ones signed before are not given again (`tests/e2e/gloas.rs`,
gl_6); preferences authorized under one policy and not yet signed are asked again through a
coordinator that is held back at that policy, and the keyholders that have the new one open
no leaf (gl_7).

### 4.6 Lifecycle

- Key rotation when the leaves run out: a new keygen and a new validator key.
- Resharing (R1) and refresh: possible with `F_lat` (Shamir, §6), not with `F_hash`.
- Replacing a lost keyholder (R2) with `F_hash` **[ours]**: party i's keys are the `k_S` with
  i ∉ S, and each is held by n-t+1 parties; its pairwise mask keys are held by the other party of
  each pair. So the remaining enclaves can give the new node all of node i's keys over attested
  channels. The old node's copy cannot be revoked: the same as R2 without refresh.
  Built on 2026-12-28
  ([resharing.md](../resharing.md#replacing-a-lost-keyholder-of-a-leanxmss-key-research-pq)):
  at least t of the other keyholders, named in a command the approvers sign, each seal their
  copies of the lost node's keys to a key the new node makes. A helper with an attestation
  policy checks the new node's attestation first. The state checks every quorum of the new node
  and the helpers at leaf 0, and the new node signs from the key's next leaf. Covered: 3 of 4
  with one lost, and 5 of 7 with one lost, or with two lost and replaced one after the other:
  the pair of the two new nodes then gets fresh mask keys, the only new keys. Tested on real
  processes; that no leaf is opened twice across the change is checked in a model
  ([formal.md](../formal.md#leanxmss-leaves-research-pq)). Not built: a refresh, a change of n
  or t. On TEE hardware on 2026-12-29: GCP Confidential VMs (TDX) with a trial's VRF tree, and
  SEV-SNP guests with a key of 2^18 leaves and the whole tree, 3 of 4 with one lost and 5 of 7
  with two lost: a replacement took 75 to 77 minutes, 73 of them the new node's tree
  ([tee.md](../tee.md#results)).
- Import of an existing XMSS key: the dealer path with the key given as input.

### 4.7 Transport

Keygen sends PRF keys between nodes. Today the p2p channel uses X25519. Traffic recorded now could
be decrypted later. PQ keygen needs a PQ key exchange (commonware ML-KEM, not released yet). Until
then, encrypt the key transfer inside the attested channel with ML-KEM ourselves, or wait.

## 5. Order of work

1. Done: the commit-reveal messages and the session limit per leaf (§4.4).
2. Done: `src/pq`: dealer keygen, partials, combine, tests against `py-lean-pq` (§4.1).
3. Done: `cpk` size and keygen time (§6.3).
4. Leaf allocation: done in the state machine, and under the anchor (§4.4).
5. Done: signing (commit, reveal, open) for messages the approvers approve (§4.4).
6. PQ duties: done for the block, the attestation, the PTC vote and the proposer's preferences
   and the envelope (§4.5), through a validator client too. Not done: the aggregate, the exit,
   the preregistration.
   A cluster on two platforms (2026-12-16, decided for the hardware run: two SEV-SNP hosts and
   two GCP Confidential VMs). With threshold 3 of 4 and two nodes on each, a break of one
   platform gives two shares, one fewer than a signature needs. On real processes with the
   two fake platforms (`tests/e2e/pq.rs`): nodes sealed on fake SEV-SNP chips and on fake
   `gcp-tdx` form one cluster; a `gcp-tdx` dealer attests its manifest and the SEV-SNP nodes
   check Google's attestation of it; the key signs duties through a coordinator of either
   platform; a BLS key of the same nodes signs; a node of each platform reopens its vault
   after a restart. `mpc-admin attest` with one policy verifies the nodes of its platform and
   names the others: an operator runs it once for each platform. A dealer on SEV-SNP checked
   by `gcp-tdx` nodes needs a real chip: a fake one's report is not signed by a VCEK.
7. Devnet: a local one with Lodestar is done (§4.5), since 2026-12-30 with PQ Orbit. Not done:
   a public devnet. orb-devnet-1 runs the same leanXMSS and consensus-specs v1.7.3 since
   2026-12-28, but a validator of 32 ETH there is outside the core, and the devnet is to live "a
   week or more": no validator of ours is on it. Tests run on the remote server, as for every run.
8. Measurements of §6.3 on a GCP confidential VM, after the tests on the remote server. The VM
   exists only during the run.
9. Planned on 2026-12-28, done by 2026-12-29:
   - The TEE image built from the current code with `pq`, and its nodes run under QEMU
     (`TEE_FEATURES=pq integration/ethereum/scripts/env.sh tee-qemu`): 81 of 81 checks, and the
     two release builds are equal ([tee.md](../tee.md#results)).
   - The Lodestar devnet (`integration/lodestar`) with a VRF tree of the full depth (§4.5).
   - The Lodestar devnet with a real execution client, go-ethereum, in place of Lodestar's
     mock (§4.5).

   Not done:
   - leanXMSS commands on sealed nodes under QEMU: on 2026-12-29 the harness got one scenario,
     the replacement of a lost keyholder (item 10). The ceremony alone and the load are on
     hardware only (`gcp.sh pq`, `snp/pq-load.sh`).
   - Transactions on the devnet: its execution blocks are empty.
   - An execution client other than go-ethereum.
   - The whole VRF tree and go-ethereum in one run.
10. Done on 2026-12-28: replacing a lost keyholder of a key (§4.6). On 2026-12-29 on the closed
    image under QEMU, and on five GCP Confidential VMs (TDX) with Google's attestation, no test
    hook in the nodes ([tee.md](../tee.md#results)). The same day on five SEV-SNP guests of
    one server, with a key of 2^18 leaves and the validator's whole VRF tree: the ceremony 2
    hours 30 minutes, the replacement 75 minutes. That night 5 of 7 on nine guests of one
    server, the same key size and tree: two lost keyholders replaced one after the other, the
    second with the first new node a helper. On 2026-12-30 5 of 7 on nine GCP Confidential
    VMs too, with a trial's tree, and 3 of 4 there with a key of 2^18 leaves and the whole
    tree: the ceremony 2 hours 8 minutes, the replacement 63 minutes. Not done: guests on
    two chips (a second server was not in stock).

### 5.1 The dealer ceremony, in steps

It follows the import of a key (`src/import`): a public manifest goes through consensus, each
keyholder gets a sealed share and acknowledges it.

1. Done (`src/pq/dealing.rs`): the dealer's package. The manifest; the public file (the tree and
   the hash of every 64-leaf chunk of `cpk`), which a receiver checks against the key's root; a
   share sealed to a keyholder's key of this ceremony with HPKE in PSK mode, the PSK an ML-KEM-768
   secret.
2. Done (`src/pq/state.rs`, command `Pq`, tag 19): the state machine. An approved command starts
   the ceremony (keyholders = the committee, 3 of 4 or 5 of 7, a dealer among them, the number of
   leaves). Each keyholder publishes its recipient key, signed; a first key stands. The dealer
   publishes the manifest, signed; it must name the keyholders and their keys, and the first one
   stands. Each keyholder acknowledges the manifest, signed. With all n acknowledgments the key is
   installed with its leaf counter. Not there yet: a deadline or an abort (a ceremony that stops
   stays unfinished, and its id is spent), and any use of the installed key by duties.
3. The actors, in two parts.
   - Done (`src/pq/node.rs`): what a node does when the ceremony changes in the committed state.
     A keyholder makes and publishes its key; the dealer makes the threshold key, writes the
     public file, `cpk` and the sealed shares, and publishes the manifest; a keyholder fetches the
     public file and `cpk` from a source, checks them against the manifest, opens its share,
     stores it (sealed with the vault's cipher, if there is one) and acknowledges. A test runs a
     whole ceremony of four nodes against the state machine and signs with the installed key.
   - Done (`src/pq/actor.rs`, `src/pq/wire.rs`): the link to the node. The executor sends the
     actor every ceremony of the state and each change; the actor submits the node's commands
     through consensus. Files travel over a p2p channel of their own (number 2^64 - 2, far from
     the epochs' channels): a node reads a file of a ceremony from another node in pieces of at
     most 512 KiB, and each read waits 10 s. `main` starts the actor; a test runs a ceremony over
     the simulated network of four whole nodes and signs with the installed key.
   - Done: the API. `POST /pq/start` starts a ceremony (protected), and
     `GET /pq/status/{ceremony_id}` shows one. The approvers' operation is `pq-start`:

     ```sh
     mpc-admin --nodes ... draft pq-start --output start.json --request \
       '{"ceremony_id": "approved.pq-1", "participants": ["0x..", ..], "dealer": "0x..", "log_leaves": 18,
        "withdrawal_credentials": "0x.."}'
     ```

     then `sign` and `submit`, as for every protected operation. The threshold is the
     committee's. A test starts a ceremony this way on four real processes
     (`cargo test --features test-hooks,pq --test e2e pq::`).
   - Not done: object storage as a second transport, if p2p is slow for a key of 2^18 leaves (to
     measure, §6.3).
   - Key generation runs on a thread of its own, and `cpk` goes to the disk chunk by chunk, on
     the dealer and on each keyholder: no node holds it in memory. Known limit: a node's
     leanXMSS actor does one step at a time, so a dealer serves no other ceremony while it makes
     a key.
   - A step that fails on the storage, or does not finish in time, is tried again at the next
     block. A write sets a file's size and then its bytes, so such a step can leave a file that
     is not whole, and the next try takes none for good: a share file that does not open is made
     again, and so is a VRF tree whose root is not the manifest's (the root is made of every
     node of the file) or that the seed's proof does not lead to. The keyholder's key of the
     ceremony is in memory only, so this is for a node that did not stop.
4. Done: the dealer's attestation. A sealed dealer attests each manifest it deals: its
   platform's evidence for its identity with the manifest's digest as the nonce (the token's
   nonce on `gcp-tdx`, `REPORT_DATA` on `sev-snp`: the same binding as `GET /attestation`). It
   serves the evidence as one more file of the ceremony. A node started with
   `--pq-dealer-policy FILE` (an attestation policy, as `mpc-admin attest --policy` takes;
   `--pq-dealer-jwks FILE` for the issuer's key set, else Google's is fetched) acknowledges its
   share only if the dealer shows evidence that the policy allows, for this manifest and the
   dealer's identity; it keeps the evidence. The identity alone would not do: it outlives an
   image upgrade. Both flags name files of the measured configuration
   (`attestation::config`). A node without the flag checks no dealer.
   - Tests: a node's check against a fake issuer (`tests/unit/pq/node.rs`); on real processes,
     sealed nodes on the fake `gcp-tdx` platform take a sealed dealer's shares and refuse a
     plain dealer's (`tests/e2e/pq.rs`). On nodes sealed on a fake SEV-SNP chip, the dealer's
     report has the manifest's digest and its keys in `REPORT_DATA`, and nodes with an SEV-SNP
     policy check the report and refuse it, since a fake chip's report is not signed by a
     VCEK. That a real chip's report is accepted is for real hardware to show.
   - Not done: the evidence is not in the replicated state or in `GET /pq/status`, only in the
     files of the dealer and of the nodes that checked it. A ceremony whose dealer is refused
     stays open: there is no abort yet.
5. The check of the key by every quorum, and the preregistration.
   - Done: the check. With the manifest the dealer gives the record and the path of leaf 0,
     which the state checks against the key. With its acknowledgment each keyholder gives its
     opening of one message at leaf 0 for every quorum it is in (3 for 3-of-4, 15 for 5-of-7,
     1,600 bytes each); it finds the randomizer itself, from a base the manifest fixes. With
     all n acknowledgments the state combines the signature of every quorum (4 or 21) and
     installs the key only if all verify; otherwise the ceremony has failed for good. The
     counter of an installed key starts at leaf 1. The state does not say who was wrong: a
     keyholder or the dealer (no identification, §6.1). Each keyholder's keys are used at one
     point of each chain only, so a wrong key elsewhere still shows later as an invalid
     signature, a missed duty.
   - The message is the ceremony's own (a hash of the manifest), not the validator's
     preregistration (below). Leaf 0 is spent on it.
   - Done: the VRF tree as a library (`src/pq/vrf.rs`): the root, the proof for a slot and its
     check, after `validator.md` and `beacon-chain.md` of the `pq` branch. A node keeps the
     levels from 16 above the leaves up (4.7 MB) and makes the lower part of a proof again from
     the seed. The root and a proof of a tree of depth 12 are the same bytes as the spec's
     functions give (`tests/fixtures/pq/vrf_reference.py`, standard library only).
   - Done: the ceremony fixes what the preregistration binds. The withdrawal credentials are a
     parameter of the start, which the approvers read and sign. The dealer draws `vrf_seed`,
     builds the tree, puts its root in the manifest and seals the seed to each keyholder with
     its share. Each keyholder builds the whole tree from the seed and acknowledges only if the
     root is the manifest's (decided 2026-12-15: every node builds it; the dealer does not send
     the tree). It keeps the seed with its share, sealed at rest, and the tree's upper levels;
     `Node::vrf_proof` makes a slot's proof from them. For a tree of depth 32 that is about 16
     minutes on the dealer and 16 on every other node, at the same time. The start may name a
     smaller depth, for tests; the approvers' text then says TEST ONLY.
   - Tests: every node makes a proof under the manifest's root; a keyholder whose share comes
     with a seed of another root refuses it and keeps nothing (`tests/unit/pq/node.rs`).
   - To measure on separate machines (GCP, §6.3): a whole ceremony with a tree of depth 32, and
     BLS signing while every node builds its tree. One machine cannot show it: four nodes
     cannot each have all its cores.
   - Put off (decided 2026-12-15): the preregistration signature. See "After the
     preregistration format is fixed" in §6.4.

## 6. Open questions

### 6.1 Settled on 2026-12-14

- **Parameter set and verifier:** §2.3.
- **Leaf layout:** a dense counter in the replicated state. A key covers leaves 0 to 2^18 - 1 by
  default; the number of leaves is a parameter of the ceremony. The first leaf signs the
  preregistration.
- **Key delivery:** ML-KEM-768 together with X25519. `aws_lc_rs::kem::ML_KEM_768` is in the pinned
  `aws-lc-rs 1.19.0` (checked in its source). The recipient's KEM key is signed by its identity
  key. The attestation signatures themselves (ECDSA, RSA) are not post-quantum; we cannot fix that.
- **Cluster shapes:** 3-of-4 and 5-of-7 only, for now.
- **Review:** there is no reviewer yet. Items marked [ours] stay marked until one reads them.

### 6.2 Accepted on 2026-12-14

The proposal in each part below is accepted. The alternatives stay for the record.

#### How PRAWNS maps onto leanXMSS **[ours]**

A single signer derives everything from one seed. The verifier never sees the seed, so each
derivation can be replaced. This table is our own specification and needs the review.

| What | Reference signer | Proposal | Alternative |
|---|---|---|---|
| Chain start, position 0 | SHAKE256 of the seed | `F(msk, (e, i, 0))` | none |
| Positions 1 and 2 | recomputed from the start | `cpk[e][i][m] = C[i][m] XOR F(msk, (e, i, m))` | none |
| Position 3, the chain end | recomputed | in clear in `cpk` (the paper's top row) | masked too: same size, no gain |
| Hash inside `F_hash` | not present | SHAKE256 of `tag, k_S, e, i, m` with our own tag. The scheme keeps Keccak-256 for public values and SHAKE256 for secrets; we do the same | BLAKE3: faster, but a second hash assumption, and keygen time is minutes either way |
| Context of a share | not present | the 32-byte digest `D`: it binds `R`, `P`, root, message and leaf | the same fields unhashed |
| `P` | from the seed | 20 random bytes from the dealer | none |
| Surrogate nodes | SHAKE256 of the seed | random values from the dealer | none |
| `R0` | secret PRF of message and leaf | from commit-reveal (§4.4) | threshold VRF, later |
| `R` | `R0 + c`, least c | the same rule. Each keyholder that opens makes the search (about 84,000 hashes) and refuses an `R` that is not the least | accept any codeword: the coordinator then chooses among about 2^15 values of `R` |

Three rows carry a real choice: the hash inside `F_hash`, the context, and the least-c rule.

#### `cpk`: keeping and moving it

`cpk` is not secret: positions 1 and 2 are masked and the ends are public. No option needs
encryption.

| | How | For | Against |
|---|---|---|---|
| A (proposal) | Every node keeps the whole `cpk` in one flat file; the record of leaf `e` is at offset `e` x 4,800. The dealer serves it in chunks over plain HTTP. A Merkle root over the chunks is in the ceremony record. | No new service. Signing reads one record from the local disk. A node repairs a bad chunk from any peer. | About 1 GB per validator on every node |
| B | A bucket in object storage; nodes fetch records when they sign | Nodes keep little | A new dependency in the signing path: no bucket, no signature |
| C | Small messages over the p2p channels | No HTTP | Slow, and it loads the channels that consensus uses |

- A receiver can check: each chunk against the root, and the ends against the leaf, the tree and
  `pk`.
- A receiver cannot check the masked values. A wrong one gives an invalid signature at that leaf: a
  missed duty, not a forgery.
- End-to-end check: the ceremony ends with the preregistration signature, which the validator needs
  anyway. Every quorum opens it (the same `(root, R)` at the same leaf, which the keyholder rule
  allows): 4 quorums for 3-of-4, 21 for 5-of-7. This tests every keyholder's keys once.

#### Dealer ceremony

Proposal, the least new machinery:

1. The config is a `CeremonyConfig` with `scheme: LeanXmss`, a `dealer` (one of the participants)
   and the number of leaves. The approvers approve it as they approve a BLS ceremony today. Naming
   the dealer is a trust decision, so people make it, not consensus.
2. The dealer is that node, and it runs keygen inside its enclave. It must be a TEE node. The other
   keyholders need not be.
3. Each keyholder sends the dealer a fresh ML-KEM and X25519 public key, signed by its identity key.
4. The dealer makes the key and one record: `pk`, the VRF root, the `cpk` chunk root, the hashes of
   the recipients' keys and the ceremony id. Its attestation carries the hash of the record in
   `REPORT_DATA`.
5. Each keyholder verifies the attestation with the existing `Policy`, fetches and checks `cpk`,
   decrypts its `F_hash` keys and signs an acknowledgment.
6. The key is installed when all n acknowledgments are in the state and the preregistration
   signature verifies. Otherwise the ceremony is aborted. `msk` was never stored, so a new ceremony
   makes a new key. This is strict, as the BLS DKG is.
7. The dealer erases `msk` and the other keyholders' keys and keeps its own.

Alternative: a separate dealer VM from a dealer-only image. It has a smaller trusted base and no
long-lived state, but it needs a new image, a new measurement in the policy and its own deployment.
The output is the same, so it can come later without a change to the keys.

Known limit of both: during the ceremony the dealer's TEE is trusted fully. If it is broken then,
the whole key is lost and nobody sees it.

#### VRF seed

The deposit needs a VRF root, and the root cannot be changed (§2.3), so keygen must make it.

- Proposal: the dealer makes `vrf_seed` and sends it to every keyholder with its keys. Each node
  can then make the validator's RANDAO reveals alone. One corrupt node learns the reveals early. It
  cannot forge a signature or cause a slashing. Obol takes the same position.
- Alternative: a threshold VRF tree. It needs 2^32 leaves of the PRAWNS kind or MPC. Too large.
- The tree has 2^32 leaves. Building the root is about 2^33 SHAKE256 calls, about an hour of CPU by
  Obol's estimate. Which levels a node stores: to decide when it is built.

### 6.3 To measure, after a first version exists

On a GCP confidential VM, after the tests on the remote server:

- Keygen time and memory for 2^18 leaves, 3-of-4 and 5-of-7 (`cpk` is written to disk as it is
  made, not held in memory).
  Measured outside a TEE on the remote server (6 cores, 12 threads; release build; the ignored
  test `key_generation_at_full_size`): 5-of-7, 2^18 leaves on 11 threads in 3.6 minutes
  (2026-12-15), peak memory 19 MB, `cpk` 1,019,215,872 bytes, public file 4.8 MB (with 18-byte values). The time is
  the PRF: 35 keys for 5-of-7, six for 3-of-4. The figures of 2026-12-14 (49 minutes on one
  thread, 8.9 on 11) were taken while another process held about 80% of the CPU: too high.
- BLS signing while a key is made, measured on the same server (2026-12-15, the ignored e2e
  test `signing_while_a_leanxmss_key_is_made`): four processes on loopback, the dealer pinned
  to 6 CPU threads and each other node to 2, one attestation every 100 ms. A 3-of-4 key of 2^18
  leaves: key generation 93 s on 5 threads, then all three keyholders had `cpk` in 16 s. No
  request failed. Latency p50 / p99 through the dealer: 301 / 640 ms before, 307 / 604 ms during
  key generation (through another node 293 / 655 and 304 / 739): key generation does not slow
  signing. During the transfer one request in about fifteen took 2 to 4 s, in every run, all of
  it in the consensus commit. The cause was the disk: a node wrote `cpk` and synced the whole
  1 GB once at the end, which held every other sync on the same disk; with the nodes' data in
  memory there was no slow request. Now `cpk` is synced every 64 chunks as it is written (16 MB then, about 20 MB with 20-byte values): in two
  runs the slowest request of the transfer took 0.76 s (p50 about 420 ms against 300 before
  it), and the transfer 22 s. On this disk a signature costs about 300 ms, in memory 25 ms:
  signing latency here is the disk's sync time.
- The VRF tree of 2^32 leaves, measured on the same server (2026-12-15, release build, 11
  threads, the ignored test `the_whole_tree_at_full_size`): built in 15.7 minutes; a proof for
  a slot in 77 ms; 4.7 MB kept. It costs more than the key itself. With the threads taking
  subtrees from a shared counter: 15.4 minutes on this server, where the equal split lost
  little; what it gains on the 2-core VMs of the GCP run is not measured.
- A whole ceremony in real TEEs (2026-12-15, `integration/tee/gcp/gcp.sh pq`, run
  `pq-20261215T115415Z`): four sealed nodes on GCP Confidential VMs (Intel TDX,
  `c3-standard-4`: 4 vCPUs, 2 cores), a 3-of-4 key of 2^18 leaves and a VRF tree of depth 32,
  started with `mpc-admin` by two approvers. The key was installed on every node, the same key
  and VRF root, 262,143 leaves left. Each of the three other nodes verified Google's
  attestation of the dealer for the manifest (the image's measurement and the dealer's VM),
  with Google's key set fetched by the node.
  - Time: the keyholders' keys 63 s; the dealer 65 minutes (the key, then its tree, on 3
    threads); the other nodes 63 minutes (attestation, `cpk`, their trees, the check of the
    key). 2 hours 9 minutes in all.
  - BLS signing all the while, one attestation every 32 s, in turn through the dealer and
    through another node: 252 signed, none failed. Median 133 to 138 ms before the ceremony
    and 139 ms during it; the slowest 162 ms. The ceremony does not slow signing.
  - Seen on the VMs' CPU graphs: the tree's work was split into three equal parts in advance,
    and on 2 cores one thread finished early and its core idled. Fixed after the run: the
    threads take the next subtree from a shared counter.
  - Not measured apart: the transfer of `cpk` (inside the 63 minutes).
  - The same key on SEV-SNP guests (2026-12-29, run `pq-replace-full-20261229T163140Z`: 4
    vCPUs a guest on an EPYC 8224P, three keyholders building at once): the dealer 76 minutes,
    the other nodes 74 (`cpk` within a minute of the manifest, then the tree), 2 hours 30
    minutes in all ([tee.md](../tee.md#results)).
  - A 5-of-7 key of 2^18 leaves there (run `pq7-full-20261229T231117Z`, nine guests on the
    same server): the dealer 91 minutes, the six other nodes 78 to 81 with six trees built
    at once, 2 hours 52 minutes in all; about 1.8 GB on each node's disk.
- leanXMSS signing of a validator's duties (2026-12-16, the ignored e2e test
  `leanxmss_signing_capacity`, release build, the 160-bit parameters): four processes on
  loopback on the same server, 3 of 4, no anchor. A request is a vote at the Web3Signer
  endpoint: the consensus commit under slashing protection, then the session of §4.4.
  Milliseconds until the answer:

  | | First version | Searches beside the sessions |
  |---|---|---|
  | One at a time, 40 requests, p50 / p95 / max | 471 / 927 / 977 | 421-449 / 654-738 / 708-743 |
  | First through a node that just restarted | 295 | 419-512 |
  | 10 at once, the last answer | 1,102 | 612-795 |
  | 30 at once, the last answer | 2,026 | 1,161-1,563 |
  | 100 at once, the last answer | 4,636 | 2,666-2,711 |
  | 100 at once, answered within 4 s | 80 | 100 |

  In the first version a keyholder made its search for the randomizer (11 to 120 ms, by luck)
  inside its actor, one leaf at a time. Now the search runs on the runtime's blocking pool and
  the actor records the leaf when it ends (two runs in the right column). No request failed.
  - One request costs about what a BLS one costs here (301 ms, above): the consensus commit,
    which on this disk is the sync.
  - The 100 at once are votes of one key for 100 epochs, not 100 validators: a keyholder's
    work per signature is the same, but its record of openings is one file.
  - In a burst about 2 s pass before a session has its randomizer: the commits and reveals of
    100 sessions go through each keyholder's actor one after another, each commit with a read
    of the committed state and of the record. Not looked into.
  - Not measured here: with the anchor, on separate machines, in a TEE, with 5 of 7. All four
    were measured since on sealed nodes, TDX on GCP and SEV-SNP: 100 at once all within 4 s on
    both, and with 5 of 7 too
    ([load-test.md](../load-test.md#11-leanxmss-research-pq-measured)).
- Transfer time of `cpk` to the nodes.
- Signing on a WAN against the attestation deadline: three round trips and the search for `R` by
  each keyholder that opens. Measured on 2026-12-18 with nodes in Europe and the
  US: 50 at once all within 4 s, 100 mostly not ([load-test.md](../load-test.md#11-leanxmss-research-pq-measured)).

### 6.4 Later

#### After the preregistration format is fixed

Decided 2026-12-15: the ceremony does not sign the preregistration. Its check signs a message of
its own at leaf 0. The preregistration is signed later, by the signing protocol, at any unused
leaf, when its format is fixed.

Why: on 2026-12-15 no source gives the bytes that an XMSS preregistration signs.
- The `pq` branch (`validator.md`, "Preregister") says a system contract verifies the signature
  and emits a `ValidatorPreregistrationRequest` (`pubkey`, `withdrawal_credentials`, `vrf_root`)
  without it. It does not say what is hashed and signed.
- EIP-8205 on the EIPs master branch is about BLS: a BLS signature over
  `compute_signing_root(ValidatorPreregistration, DOMAIN_PREREGISTRATION)`, verified by the
  consensus layer, no VRF root; the request type and the contract address are TBD there.
- Obol's notes do the same as we do: a proof of possession at leaf 0, the preregistration at
  another leaf.

To do when the format is fixed:
1. Read the contract's text: the signed bytes (fields, order, hash, domain, chain or contract
   binding), the calldata layout, and whether it limits the leaf.
2. A duty type for the preregistration in the signing protocol: built from the key, the
   withdrawal credentials and the VRF root of the installed ceremony, and authorized by the
   approvers (it fixes the withdrawal credentials for good).
3. `mpc-admin` output of the request and the signature in the contract's calldata layout.
4. Check the signature against the reference verifier, and the whole request on a pq devnet.
5. Decide whether the ceremony's check should sign the preregistration at leaf 0 after all, in
   place of its own message: only if the format has nothing that is unknown at key generation.
6. Renewal: an expired binding is resubmitted with the same request and signature, so the
   signature must be kept (where: to decide).

#### Fix: the ceremony actor falls behind while it deals

Found on 2026-12-18, 100 keys of 2^18 leaves on four SEV-SNP guests: about 3 minutes a key.
- The actor (`src/pq/actor.rs`) makes a key inside its step. One block's tick steps every open
  ceremony, so a dealer of 25 keys holds its mailbox for about 80 minutes. The ticks and
  ceremony updates queue behind it, up to an hour behind the committed state.
- From that stale view it submits again commands already committed: node 1 sent its
  `Recipient` about 59 times for each ceremony (each tick past `RESUBMIT_BLOCKS` of the queue).
  Each one goes through consensus.
- It fetches no other dealer's key until its own are all made, so the first key of a batch is
  installed only after every dealer has made all of its own.

Fixed in part (2026-12-19): before each step the actor reads every event queued, so it steps
once from the latest state and submits nothing already committed. In the next run of 100 keys of
2^18 leaves the commands through consensus fell from about 280,000 to 1,293 a node, and every
burst was signed ([load-test.md](../load-test.md#11-leanxmss-research-pq-measured)). Still to do:
make the key outside the actor's loop (a task that reports back), so a dealer reads ticks and
updates while it makes its keys and fetches the other dealers' keys meanwhile.

#### Other

- Web3Signer or beacon-API types for PQ duties.
- Import of an existing XMSS key through the dealer path.
- Dealerless keygen (hash inside MPC), a threshold VRF for `R0`, identification of a faulty
  keyholder.
- A separate dealer image.
- `F_lat` instead of `F_hash` for larger clusters and resharing.

# Documentation review, 2026-12-23

Every document checked against the code of `main` at 66280e2. The BLS side matches almost
everywhere: flags, endpoints, constants, versions and links. The gap is the research feature `pq`:
apart from threat-model.md and the pq documents themselves, no document mentions it.

The two findings marked *checked* were confirmed in the code by hand; the rest come from the
review and cite the code they rest on.

**Fixed on branch `docs/review-2026-12-23`:** sections 1 (the gateway's limit documented, its
code unchanged), 2 and 4, except as listed below. Section 3 is open, apart from what the diagrams
needed (the pq partitions, channel and architecture rows, the record's `leaves` field, the
leanXMSS path in the flows).

Still open:
- the gateway's leanXMSS verification (code);
- section 3;
- rfp-compliance.md links research/tee-signer-comparison.md, which is not committed;
- an SEV-SNP entry of its own in audit.md (L-31 now has a paragraph on it).

Found while fixing: the mixed run of 2026-12-17 (`mixed-20261217T170145Z`, 65 checks) ran on two
EPYC Siena servers (8124P, 8024P; CPUID family 19h model A0h), not Siena and Genoa as
rfp-compliance.md said; it is now recorded in tee.md.

## 1. Errors that could do harm

- **Manual recovery copies another node's leanXMSS share** (*checked*). recovery.md:213 and
  internals.md:445 say to replace every partition except the secret store, the consensus journals
  and `vault/`. In a `pq` build that copies `registry-pq` (the node's leanXMSS share and sealed VRF
  seed; src/pq/actor.rs:283) and `registry-pq-openings` (its record of one opening per leaf;
  src/pq/node.rs:590). Both belong on the never-copy list.
- **leanXMSS keys cannot sign through the gateway** (*checked*; code, not only docs). The gateway
  verifies every signature as BLS (src/gateway/route.rs:143 → src/eth/web3signer.rs:97 decodes a
  BLS `GroupKey`). A leanXMSS signature never verifies: each node is marked faulty for 60 s and the
  client gets 503. Either teach the gateway leanXMSS or state the limit (gateway.md).
- **Rollback recovery omits `pq-skip`.** recovery.md §6–7: after a state rollback a leanXMSS key's
  leaf counter is behind the nodes' marks, and no keyholder opens those leaves until the approvers
  run `mpc-admin draft pq-skip` (src/rpc.rs:2269; test `anchor::an_7`). An acknowledged rollback
  gives no leaf back.

## 2. Diagrams

| Diagram | Verdict |
|---|---|
| architecture.md layer diagram | Stale: no pq actor or channel, no pq signing session, no leaf bindings in the anchor |
| architecture.md signing lifecycle | Right for BLS; no leanXMSS path (leaf assignment, commit/reveal/open) |
| ethereum-signing.md Flow | Right for BLS; no leanXMSS path at steps 3–4 |
| slashing-protection.md signing gate | Right for BLS; the leaf assignment is written in the same sync (src/storage.rs:1372-1385) |
| anchor.md record table | Lacks the `leaves` field of record version 2 (src/anchor/record.rs:19-30) |
| pq-validator-signatures.md §4.4 steps 1–5 | The original design; "What is built" explains the difference, the steps need a pointer to it |
| internals.md architecture block | Current, but the keyholder line names only the DKG actor |
| README sequence, Kurtosis, gateway topology, key-import and resharing lifecycles, reconfiguration epoch table, pq "Who opens", pq `pq-start` | Current |

## 3. `pq` missing where it belongs

- administration.md: no `pq-start`, `pq-sign`, `pq-skip`, `pq-register` (src/admin.rs:422-445,
  bodies :703-762), no node flags `--pq-dealer-policy`, `--pq-dealer-jwks` (src/main.rs:342-353),
  no pq tags in the upgrade section (command 19, prefixes 12 and 13, values 19 and 20).
- ethereum-signing.md: no section on leanXMSS keys at `/api/v1/eth2/sign` (48-byte identifier: 8
  zero bytes then the key; only BLOCK_V2, ATTESTATION, PAYLOAD_ATTESTATION_MESSAGE,
  PROPOSER_PREFERENCES; a 2,264-byte signature; 503 on a keyholder failure); no refusals
  `not_a_lean_xmss_duty`, `no_leaf_left` (412); no `/pq/*` routes, `/pq/vrf` among them.
- slashing-protection.md: no prefixes 12 and 13, no "a leaf must be left" rule, no startup check
  "a leanXMSS validator matches its ceremony's key" (src/storage.rs:946-958).
- remote-signing-api.md: 412 and 503 also cover the leanXMSS refusals and failures.
- internals.md: no `src/pq`, `src/clock`, `src/encoded.rs` in the modules; no pq channel
  (`u64::MAX - 1`), partitions, endpoints, tests; "an_1 to an_6" (now an_9); `env.sh validate`
  never runs the `--features pq` tests.
- resharing.md, reconfiguration.md: a leanXMSS key cannot be reshared (409, by accident of
  `NoGeneration`); its keyholders are fixed at Start, so after R3 they are still A, B, C, D; every
  node must be built with the same features (command tag 19 is `#[cfg(feature = "pq")]`).
- recovery.md: the startup checks and `share_unavailable` cover BLS shares only
  (src/storage.rs:1096-1100).
- anchor.md: no leaf marks, `LEAF_RESERVE = 64`, `anchor.leaves_at_start`, `pq-skip`, tests an_7
  and an_8.
- README, architecture.md (features), security-review.md, audit.md: no word on `pq`. At least
  "research, never enable", or out of scope. README's documentation table lacks
  research/pq-validator-signatures.md, load-test.md, rfp-compliance.md.
- tee.md, integration/tee/README.md: no `pq`, `pq-load`, `mixed` commands, no `TEE_FEATURES`,
  `PQ_*`, `NODE_ZONES`, `MACHINE`, `SNP_PQ_*`, `SNP_DATA_SIZE`, `SNP_REMOTE_*`, `SNP_POLICY`.
- tests/fixtures/pq and tests/vectors/ssz_static have no README.

## 4. Stale or wrong

- pq-validator-signatures.md: the header says "Nothing here is built yet" on its old branch; :951
  says the coordinator searches for `R` (it does not, src/pq/signing.rs:800-804); :814 has 130,000
  hashes (84,352 for 80 chains summing to 160; 129,958 was the old 72/147 set), and :152 calls it
  the figure used below; old-set remnants: 72 chains (:145, now 80), `P` of 18 bytes (:811, now
  20), 288 PRF points and 216 chain steps (:193-195, now 320 and 240); :353-355 contradicts :435ff
  and :694; the test list (:430) lacks `a_spare_opens_for_a_keyholder_of_the_quorum_that_is_silent`;
  :393 the 2.5 s run from the open requests, not the session's start; :895 "every 16 MB" is about
  19.7 MB.
- Code comments: src/pq/xmss.rs:150 and Cargo.toml:150 say 130,000 trials; src/pq/mod.rs:6-7 says
  validator duties are not built (src/rpc.rs:992 signs them); the `unknown operation` message
  (src/admin.rs:765) and the `Draft` doc (src/bin/mpc-admin.rs:185) lack the pq operations.
- security-review.md: "not provided: a trusted time source" (`--roughtime` exists); "TEEs other
  than … Intel TDX" (SEV-SNP exists, also :18); "every decoder is a fuzz target" (not the pq
  ones); the anchor tests end at an_6.
- audit.md: "a rolled-back quorum is undetected (L-1)" (the restart floor and the anchor detect
  it); no entry for SEV-SNP; "partial signature only in `dkg::actor::partial`" (not for leanXMSS).
- Broken anchors: formal.md:111, :113, :215, audit.md:39-40, slashing-protection.md:500 (the
  headings gained "(fixed)").
- rfp-compliance.md: links the untracked research/tee-signer-comparison.md; cites the mixed run of
  2026-12-17 that no document records; TDX at 150 "in 4 to 5 s" is under 5.2 s.
- architecture.md:69: `--vault gcp-tdx` only (also `sev-snp`).
- resharing.md:379: checked against commonware 2026.9.0 (pinned is 2026.10.0).
- ethereum-devnet.md:986: "no other validator client is tested" (`IT_VC` runs four).
- load-test.md: header "(proposal)" and branch `feat/load-test`; the 2^18 command lacks
  `SNP_DATA_SIZE`.
- anchor.md:256: a pq record adds 4 bytes plus 12 per key.
- threat-model.md: "3 of 4" for `pq`; 5 of 7 is allowed too (src/pq/state.rs:169).

# lidofinance/tee-signer compared with eth-mpc-signer, and what to take from it

Research note, 2026-11-03. Sources: [lidofinance/tee-signer](https://github.com/lidofinance/tee-signer)
at `40ee6b3`, mainly:

- `README.md`;
- `signer-core/README.md` (slashing protection, restart floor, policy, Gloas);
- `tee-signer/docs/runner.md`;
- `slashing-log/docs/marklog.md` and `durable-state.md`;
- `signer-protocol/docs/protocol.md` (share import, `CONFIG_UPDATE`).

Their code was read in places and not run. It is an early proof of concept, not audited. File
references below are theirs unless they start with `src/`, `docs/` or `tests/`.

## 1. What it is

A BLS signer for Ethereum validators that runs inside a TEE: AWS Nitro Enclaves, Azure
confidential containers (SEV-SNP) or GCP Confidential Space.

- **Threshold:** each runner holds one share of each validator key, from a trusted-dealer t-of-n
  split with `2t > n`. A gateway combines the first t partial signatures.
- **Runner checks:** every runner applies EIP-3076 slashing protection and a signing policy on its
  own. The checks are in a portable C core (`signer-core`), which also targets an OP-TEE trusted
  app.
- **Its own marks:** each runner keeps its slashing marks in an external append-only log on WORM
  object storage, so a restarted, rolled-back or cloned runner never signs below them.
- **Trusted clock:** a quorum of NTS servers, with an error bound, failing closed.
- **Administration:** approver-signed setups and updates (m of n, time locks).
- **Trust model:** everything outside the runner (client, gateway, host, operator) is untrusted.

## 2. Similar

| | tee-signer | eth-mpc-signer |
| --- | --- | --- |
| Threshold BLS, partials combined by one party | t of n, the gateway combines | 3 of 4, the coordinator combines |
| Web3Signer API, EIP-3076 import and export | yes | yes |
| Fail-closed startup | detailed start-up refusals (`runner.md`, "Start-up refusals") | `engine::check_recovery`, `check_boundary`, slashing history checks |
| Storage rollback treated as a threat | central: mark log, restart floor, share set | L-1, L-7, L-23 documented, not solved for a whole-network rollback |
| A rolled-back old share revives after a reshare | named as a condition on a future feature (`durable-state.md`, "Why a rolled-back copy is no slashing risk") | the same hazard, documented for R1/R2 (`docs/resharing.md`, limitations) |

## 3. Different

| | tee-signer | eth-mpc-signer |
| --- | --- | --- |
| Trust model | TEE: measured image, attestation, keys sealed to the image | BFT consensus of 4 nodes, no TEE |
| Who authorizes a signature | each runner alone; no consensus between runners | consensus: one deterministic authorization in replicated state |
| Slashing state | minimal watermarks per runner (highest slot, source, target), commit ahead | full history per validator with surround checks, in replicated state |
| Exact repeat after a restart | refused (repeat roots in RAM only) | answered (`AlreadyAccepted`, durable) |
| Keys | trusted-dealer split only | DKG without a dealer, or an imported split |
| Share and member changes | none | R1 refresh, R2 keyholder replacement, R3 voter replacement |
| Time | trusted clock (NTS quorum, error bound, fail closed) | none: the state machine never reads a clock |
| Administration | approver-signed updates, k of n with k > n/2, versioned, time-locked | unauthenticated loopback API (L-6), local approval files (R2, L-20), no authorization of a reconfiguration (L-22) |
| Network config | pinned per build and setup (genesis time, slot times, fork schedule) | only `genesis_validators_root`, pinned at activation; `fork_info` trusted (L-12) |
| Gloas (EIP-7732) | PTC votes, payload envelopes, proposer preferences | refused (`400`) |

## 4. Findings

### 4.1 A far-future attestation can stop a key for good (new)

Our state machine has no time horizon: `Protection::authorize` (`src/slashing.rs`) never compares
a duty's slot or epoch with time, and the state machine has no clock.

**The attack.** An attestation with an old source `s` and a far-future target `T` passes every
rule. From then on, every honest vote `(s', t')` with `s' > s` and `t' < T` is surrounded by it and
refused. Once the chain justifies past `s`, the key attests nothing until `T`.

**Who can do it.**
- Any client of a node's API, since there is no authentication (L-6, which describes only the loss
  of one duty).
- A Byzantine voter, as a leader, can include such a duty itself.

**What it costs.** Liveness of that key, permanently. Not safety.

**How tee-signer prevents it** (`signer-core/README.md`, "Policy"):
- **Slot rule:** a message that moves a mark signs only if its slot has started:
  `slot ≤ slot(now + 2 s)`.
- **Horizon:** no target, block or RANDAO epoch beyond `epoch(now) + max_epochs_ahead`.

The same gap exists for imports (L-17): an interchange with far-future floors stops a key before
its activation.

### 4.2 A keyholder restart floor would cover a whole-network rollback (L-1)

The tee-signer runner raises its loaded mark to a restart floor every time it starts
(`signer-core/README.md`, "Restart floor"):

```text
F = epoch(now) + max_epochs_ahead + 1
```

- The core never signs past `epoch(now) + max_epochs_ahead`, so `F` is above everything signed
  before the restart.
- A lost, old or garbled mark therefore costs signing time, not safety.

For us, the same rule works at each keyholder, outside consensus:
- After its process starts, a keyholder gives no partial signature for a duty at an epoch ≤ F.
- Every signature needs 3 of 4 keyholders. A whole-network rollback restarts every node, so every
  keyholder has a floor, and nothing at or below F is signed again, whatever the rolled-back state
  authorizes.
- This needs 4.1's horizon (nothing was ever authorized past it) and a clock that does not run
  backwards. It replaces the external anchor proposed in `docs/slashing-protection.md` ("Proposal:
  an independent durable anchor") for this purpose.

### 4.3 Their administration model answers our open admin API

`CONFIG_UPDATE` (`signer-protocol/docs/protocol.md`) is accepted only when all of these hold:

- k of n approvers signed it, with k at least 2 and above n/2, under a signature context;
- its version is above the current one and `prev_hash` names the update it replaces;
- its effective time is at least the time lock in force from now: 48 hours by default, 7 days for
  a new allowed image.

Changing the approver set needs every new key's signature too. The same pattern would authorize
our trust-changing commands:
- `Reconfigure`;
- a reshare to new keyholders;
- an imported key's activation.

That would close L-22 and replace R2's local approval files (L-20).

### 4.4 A pinned network configuration

tee-signer pins genesis time, slot time changes, the fork schedule and the Gloas epoch per build
and setup. It updates the schedule only for epochs beyond
`epoch(effective time) + max_epochs_ahead + 1`, so no epoch is ever signed under two schedules.

For us that would:
- let the state machine map time to slots (needed by 4.1 and 4.2);
- check `fork_info` against the pinned schedule (L-12);
- sign `VALIDATOR_REGISTRATION`, whose domain uses the genesis fork version, which we refuse
  today.

### 4.5 Policy beyond slashing

tee-signer also refuses:
- a validator registration with a fee recipient not on a list, a gas limit out of range, or a
  timestamp too far ahead;
- an exit or a block proposal for another validator index than the one bound to the key.

We have none of these (`docs/ethereum-signing.md`).

### 4.6 Gloas

**PTC votes and payload envelopes.** They are not slashable, yet a threshold signer must not let
two quorums sign two different ones for one slot. So the core refuses a second, different message
for a slot, except an exact repeat (`signer-core/README.md`, "Gloas"). The envelope is also bound to
the block the validator signed for that slot.

**Proposer preferences.** Signed under the fee-recipient and gas-limit policy.

We refuse all three types today.

### 4.7 The mark log as a design for an external anchor

If a full anchor is still wanted for L-1, `slashing-log/docs/marklog.md` is a worked design:

- records written once on WORM storage;
- each record hash-chained to the previous one, with a log ID and an Ed25519 signature;
- a newer record that cannot be read stops the start, instead of falling back to an older mark;
- a share-set root binds the stored shares to the log, so a replayed old share record is detected.

That binding is what our reshares would need against a revived old generation.

### 4.8 Test and build practices

tee-signer has, beyond what we do:
- fuzz targets for every decoder (Go and C, with ASan and UBSan);
- a simulator that feeds the core a hostile host (storage and clock lying);
- a slashing model test over 500 seeds;
- a release gate, and module boundary and secret scans;
- reproducible images, built twice with the digests compared.

### 4.9 Not taken

- **The TEE itself.** Another threat model, tied to cloud providers.
- **Independent per-runner watermarks without consensus.** Our replicated full history is stricter
  and keeps exact repeats durable; theirs refuses a validator client's retry after a restart.
- **Trusted-dealer key generation only.** We have a DKG.
- **Commit-ahead watermarks.** They save storage writes, and we write every block anyway.

## 5. Plan

**Status (P0 hardening, 2026-11-03).** Two findings are addressed by a narrower design than the
plan below, with no new dependency and no consensus timestamps:

- **4.1 (P3, part of P1):** a time horizon checked by each node against its own clock where it
  decides what enters consensus: the API, the leader, the voter (the security boundary) and the
  keyholder. It is not a rule of the state machine. The network is configured per node
  (`--eth-network`, `--eth-genesis-*`), not pinned at activation. P2 (block time agreed by
  consensus) and P4 (a trusted clock) were not needed and are not done: the clock assumption is
  documented instead ([ethereum-signing.md](../ethereum-signing.md#time-horizon), audit L-24).
- **4.3 (P6 without time locks):** approver-signed administration (m of n Ed25519, cluster id,
  replicated nonce, checked by every voter) for activations, imported-key registrations, reshares
  to new keyholders and reconfigurations ([administration.md](../administration.md)). No time
  lock, governance or rotation (audit L-25). R2's local approval files stay as a second gate.
  P7 is not done.

P5, P8, P9 and P10 are unchanged. L-1 is not solved.

Items in dependency order. Effort is in working days, tests and docs included.

| Item | What | Depends on | Effort |
| --- | --- | --- | --- |
| P1 | Pinned network configuration at activation | — | 3–4 |
| P2 | Block time agreed by consensus | — | 3–4 |
| P3 | Time horizon and slot rule in the state machine (closes 4.1) | P1, P2 | 2–3 |
| P4 | Trusted clock | — (P2 and P5 rely on it) | 3–5 |
| P5 | Keyholder restart floor (covers L-1) | P1, P3, P4 | 2 |
| P6 | Approver-signed administration with time locks | P2 | 8–10 |
| P7 | Registration and index policy | P1, P6 | 3 |
| P8 | Gloas duties | P1 | 6–8 |
| P9 | External mark log (only if P5 is not enough) | — | 10–15 |
| P10 | Fuzzing, hostile storage, reproducible builds | — | 3–4 |

Milestones:

- **M1** (P1, P2, P3; P4 as a documented NTP assumption): no key can be stopped by a far-future
  duty or import. About 2 weeks.
- **M2** (P4, P5): a whole-network rollback cannot sign a conflicting duty. About 1 week.
- **M3** (P6, P7): administration authorized by approvers. About 2.5 weeks.
- **M4** (P8): before Gloas is scheduled on the target network. About 1.5 weeks.
- P10 alongside; P9 deferred.

### P1. Pinned network configuration

- **Pinned at activation:** `ChainIdentity` (`src/slashing.rs`) gains genesis time, seconds per
  slot, the genesis fork version and the fork schedule (versions and epochs). `ActivateValidator`
  carries it; `/validators/activate` takes a named network (mainnet, Hoodi, the devnet's config) or
  explicit values.
- **Existing keys:** activated before this change, they get a one-time `PinNetwork` command that
  only adds the missing fields. Activation stays immutable.
- **Duty checks:** `fork_info` must match the pinned schedule at the duty's epoch (closes L-12).
- **Schedule updates:** `UpdateForkSchedule`, accepted only if no epoch at or below
  `epoch(block time) + max_epochs_ahead + 1` changes (after P2; signed after P6).
- **Storage:** a new value tag for the extended activation; an older binary refuses it.
- **Tests:**
  - unit: schedule lookup, `fork_info` mismatch refused, schedule update rule;
  - E2E: a duty with a wrong fork version is refused;
  - devnet: run unchanged.

### P2. Block time agreed by consensus

- **The block:** `Block` (`src/types.rs`) gains `time` (milliseconds), set by the leader from its
  clock.
- **`Application::verify` refuses** a block whose time is:
  - not above its parent's;
  - more than Δ from the voter's clock (Δ = 1 s, below the leader timeout).

  A faulty leader can then shift time by at most Δ; more needs a quorum of faulty voters.
- **Determinism:** the state machine reads only `block.time`, never a clock.
- **Format:** the block codec gets a version (blocks before the upgrade height decode without
  time), or the prototype starts a new chain. Upgrade every node first, as for R3.
- **Tests:**
  - unit: verify rules;
  - E2E: a leader with a skewed clock (test hook) is refused, and the chain goes on.

### P3. Time horizon and slot rule

With the pinned configuration and the block time `T`, `Protection::authorize` refuses (new reason
`future`, HTTP 412):

- **A duty that moves a mark** (block proposal, attestation) whose slot has not started:
  `slot > slot(T + 2 s)`.
- **Any duty** whose epoch is beyond `epoch(T) + max_epochs_ahead` (default 1). Exits keep no
  horizon, as in tee-signer.
- **An interchange import** with a floor beyond the same bound (closes the far-future import of
  L-17).

Documentation: update L-6, and add an audit entry for 4.1, solved.

Tests:
- unit: every duty type at, before and after the bounds;
- E2E: a far-future attestation refused, its key still attests;
- devnet run: no duty missed.

### P4. Trusted clock

- **Steps 1 and 2:** document the NTP assumption first. P2 already bounds how far honest voters
  disagree.
- **Step 3:** an NTS client with a quorum of k of m servers and an error bound. The node refuses to
  propose, vote and give partials while it has no quorum.
  - Possible source: tee-signer's Apache-2.0 `trusted-time` crate (`signer-nts`, `no_std` core),
    or an existing Rust NTS crate. Check licences and pin hashes as they do.
- **Tests:** a loopback NTS server; quorum loss stops signing (fail closed).

### P5. Keyholder restart floor

- **The floor:** at process start each keyholder computes
  `F = epoch(now) + max_epochs_ahead + 1` from its trusted clock and the pinned configuration.
- **The check:** in `dkg::actor`'s partial-signature path, before computing a partial, it refuses
  any duty whose epoch is at or below F. A duty authorized in consensus but refused here is signed
  by the other keyholders, or not at all.
- **The cost:**
  - one restarted node misses about `max_epochs_ahead + 2` epochs of partials, which the other
    three cover;
  - two at once: up to that many epochs without signatures.
- **Planned restarts:** every R3 reconfiguration and every rolling upgrade restarts all voters, so
  each costs about 2 epochs (13 min on mainnet) of missed attestations.
  - A rollback cannot be told from a clean restart, by design.
  - Options: accept it (the default, safe), or a `--no-restart-floor` flag for a planned restart,
    documented as giving up L-1's protection for that start.
- **Tests:**
  - E2E: the L-1 reproducer (`eth2::e2e_eth_l1`, every node restored to an old snapshot) no
    longer signs the double proposal, so `env.sh validate` then expects it to pass;
  - a restart within F refuses; after F the node signs.

### P6. Approver-signed administration

- **Approver set:**
  - stored in the replicated state, set at genesis (`--approvers` file, every node the same; a
    mismatch refuses to start, like `--participants`);
  - between 2 and 8 Ed25519 keys, threshold k above n/2.
- **Signed admin commands:** carry k signatures over `context ‖ body`, where the body holds the
  cluster id, a command version above the last and the `prev_hash` of the last one. The state
  machine checks them deterministically.
- **Time lock:** a trust-changing command takes effect at `activate_at ≥ T + W` (W from the set,
  48 h by default). Covered: `Reconfigure`, a reshare to new keyholders, `RegisterImportedKey`,
  imported activation, `UpdateForkSchedule`, policy changes.
- **Rotation:** changing the set needs k of the old set and every key of the new one.
- **Tooling:**
  - `mpc-admin draft`, `sign` and `submit`;
  - signatures from files or an external signer (tee-signer supports OpenPGP smartcards through
    gpg-agent).
- **Removes:** `--approved-reshares` (R2) becomes an approved command. Closes L-22 and the admin
  part of L-6; the signing API stays loopback-only.
- **Tests:**
  - unit: signatures, versions, time locks, rotation;
  - E2E: unsigned or under-signed commands refused; a time-locked reconfiguration waits, then
    applies.

### P7. Registration and index policy

- **Policy:** a fee-recipient list, a gas-limit range and a maximum registration timestamp ahead of
  block time. Set at activation, changed by a signed command (P6).
- **`VALIDATOR_REGISTRATION`:** signed under that policy, with the pinned genesis fork version
  (P1).
- **Validator index:** bound to the key once, by a command checked against the beacon chain by the
  operator. After that, exits and block proposals for another index are refused.

### P8. Gloas duties

- **New duty kinds:** `PayloadAttestationData` (PTC vote), `ExecutionPayloadEnvelope` (self-built)
  and `ProposerPreferences`, with their domains and signing roots. The envelope's root uses
  progressive merkleization (EIP-7916, EIP-7495). Test vectors from the consensus specs.
- **Rules:**
  - Gloas only from the pinned Gloas epoch (P1);
  - one PTC vote and one envelope per slot, an exact repeat allowed;
  - the envelope bound to the block this key signed for that slot (exact in our replicated state);
  - preferences under the P7 policy.
- **Lighthouse:** follow its Gloas Web3Signer support; devnet run with a Gloas-enabled network.

### P9. External mark log (deferred)

Only if P5's cost on planned restarts is not acceptable. Follow `slashing-log/docs/marklog.md`:

- WORM storage; hash-chained, signed records with a log ID;
- a fail-closed reader (a newer record that cannot be read stops the start);
- the share generation bound into the log against a revived old share after a reshare.

Each authorization is written there before any partial is given.

### P10. Tests and builds

- **Fuzzing:** `cargo fuzz` targets for `Command`, `Value`, `Block`, `EpochRecord`,
  `signer::wire::Message`, the Web3Signer request parser and the EIP-3076 interchange parser.
  Short runs in `env.sh validate`, long ones on demand.
- **Hostile storage:** a test harness that serves a node old, truncated or mixed partitions.
  Expected: a startup refusal or nothing wrongly signed.
- **Reproducible build:** `env.sh build` twice in clean target directories, digests compared.

// Slashing safety of the signing protocol: 4 nodes, f = 1, a signature needs 3 partials.
// See docs/formal.md. The replicated rules (`decide`) are the specification the Kani proofs
// (formal/kani) show `src/slashing.rs` implements; this model checks what the network does with
// them: consensus, the atomic record and authorization, the keyholders' signing gate, crashes,
// rollbacks of one node or of every node, the restart floor and the WORM anchor.
//
// Abstractions:
// - Consensus is a single finalized log of duty commands (BFT safety is assumed, not modeled).
//   `authAt[k]` is the authorized set after the first k commands. A node's durable state is a
//   prefix of the log (`height`): the record and the authorization are one commit.
// - One validator key. A duty is a block (slot) or an attestation (source, target); `data`
//   stands for the rest of the signed object. Clients are arbitrary: any duty can be decided.
// - Time: each node's clock counts slots (an epoch per slot), never runs backwards on that node,
//   and nodes may disagree. A keyholder signs a block or attestation only once its slot (target)
//   has started by its clock (the time horizon).
// - The Byzantine nodes sign everything: they always count toward a quorum.
// - The anchor's records are the marks an honest keyholder wrote before each partial. At start a
//   node takes, for each mark, the second-highest value across nodes; the Byzantine record is
//   chosen at each read, as low or as high as it can be.
module duties {
  pure val NONE = -1

  type Duty = { block: bool, slot: int, source: int, target: int, data: int }
  type Marks = { slot: int, source: int, target: int }

  pure val NO_MARKS: Marks = { slot: NONE, source: NONE, target: NONE }

  pure def block(slot: int, data: int): Duty =
    { block: true, slot: slot, source: NONE, target: NONE, data: data }
  pure def attestation(source: int, target: int, data: int): Duty =
    { block: false, slot: NONE, source: source, target: target, data: data }

  // The slot a duty belongs to: a block's slot, an attestation's target.
  pure def time(d: Duty): int = if (d.block) d.slot else d.target

  // Proposer slashing and the double vote: two different duties of one slot or target.
  pure def double(a: Duty, b: Duty): bool =
    a.block == b.block and a != b and time(a) == time(b)

  // `is_slashable_attestation_data`'s surround vote, in either order.
  pure def surround(a: Duty, b: Duty): bool =
    not(a.block) and not(b.block) and (
      (a.source < b.source and b.target < a.target) or
      (b.source < a.source and a.target < b.target)
    )

  pure def slashable(a: Duty, b: Duty): bool = double(a, b) or surround(a, b)

  pure def raise(m: Marks, d: Duty): Marks =
    if (d.block) { ...m, slot: if (d.slot > m.slot) d.slot else m.slot }
    else {
      ...m,
      source: if (d.source > m.source) d.source else m.source,
      target: if (d.target > m.target) d.target else m.target,
    }

  // The second-highest of the values of `v` (with repetitions).
  pure def secondHighest(v: str -> int): int =
    v.keys().fold(NONE, (acc, i) =>
      if (v.keys().exists(j => j != i and v.get(j) >= v.get(i)) and v.get(i) > acc) v.get(i)
      else acc)

  // Whether marks are at or above a duty's.
  pure def covers(m: Marks, d: Duty): bool =
    if (d.block) m.slot >= d.slot else m.source >= d.source and m.target >= d.target

  // `keeper::anchored_refusal`: a new duty past the marks a node read from the anchor.
  pure def past(m: Marks, d: Duty): bool =
    if (d.block) d.slot > m.slot else d.target > m.target and d.source >= m.source
}

module slashing {
  import duties.*
  export duties.*

  const BYZANTINE: Set[str]
  const WHOLE_ROLLBACK: bool
  const RESTART_FLOOR: bool
  const ANCHOR: bool
  // The restart floor exempts the duties a keyholder loaded at start (the code before the fix of
  // BUG-10); the anchor exempts them (before the fix of BUG-11).
  const FLOOR_EXEMPTS_LOADED: bool
  const ANCHOR_EXEMPTS_LOADED: bool
  const MAX_LOG: int

  pure val NODES = Set("n1", "n2", "n3", "n4")
  pure val QUORUM = 3
  val HONEST = NODES.exclude(BYZANTINE)

  // The duties clients may send (a small scope, chosen so that every kind of conflict occurs):
  // two blocks of slot 1, two attestations of target 1 (a double vote), and an attestation
  // (1, 1) that (0, 2) surrounds. Every slot and epoch is at most MAX_TIME.
  pure val MAX_TIME = 2
  pure val DUTIES: Set[Duty] = Set(
    block(1, 0), block(1, 1),
    attestation(0, 1, 0), attestation(0, 1, 1),
    attestation(1, 1, 0), attestation(0, 2, 0),
  )

  // The replicated rules: an exact repeat stays authorized, a slashable duty is refused, any
  // other is authorized (Kani K-1 and K-2 show the code decides exactly this).
  pure def decide(auth: Set[Duty], d: Duty): Set[Duty] =
    if (auth.contains(d) or auth.exists(a => slashable(a, d))) auth else auth.union(Set(d))

  var authAt: List[Set[Duty]]
  var height: str -> int
  var clock: str -> int
  // The restart floor: the slot started when the keyholder's process started.
  var floor: str -> int
  // The authorizations a keyholder loaded at start.
  var loaded: str -> Set[Duty]
  // Each honest keyholder's latest anchor record: its marks, and the block it names (its height
  // and the state that block left, which stands for the block's digest).
  var records: str -> Marks
  var recordHeight: str -> int
  var recordState: str -> Set[Duty]
  var anchored: str -> Marks
  // Stopped with exit status 77: the anchor shows a rollback.
  var halted: str -> bool
  var partials: Set[(str, Duty)]

  def authOf(i: str): Set[Duty] = authAt[height.get(i)]

  def signers(d: Duty): int =
    HONEST.filter(i => partials.contains((i, d))).size() + BYZANTINE.size()

  def signed(d: Duty): bool = signers(d) >= QUORUM

  // What a node reads from the anchor at start, the Byzantine record as `byzantine`.
  def anchorRead(byzantine: Marks): Marks = {
    val recs = NODES.mapBy(i => if (BYZANTINE.contains(i)) byzantine else records.get(i))
    {
      slot: secondHighest(recs.keys().mapBy(i => recs.get(i).slot)),
      source: secondHighest(recs.keys().mapBy(i => recs.get(i).source)),
      target: secondHighest(recs.keys().mapBy(i => recs.get(i).target)),
    }
  }

  // Rules (a) and (b) of docs/anchor.md: the records of two or more nodes name other blocks at
  // heights a node at height `h` of `log` has applied. Only honest records are counted: the
  // Byzantine one can add a stop, never prevent one. The confirmation gate is not modeled: it only
  // refuses more.
  def rolledBack(log: List[Set[Duty]], h: int): bool =
    ANCHOR and HONEST.filter(j =>
      recordHeight.get(j) > 0 and recordHeight.get(j) <= h and
      log[recordHeight.get(j)] != recordState.get(j)
    ).size() >= 2

  def floorAllows(i: str, d: Duty): bool =
    not(RESTART_FLOOR) or (FLOOR_EXEMPTS_LOADED and loaded.get(i).contains(d)) or
      time(d) > floor.get(i)

  def anchorAllows(i: str, d: Duty): bool = {
    val m = anchored.get(i)
    not(ANCHOR) or (ANCHOR_EXEMPTS_LOADED and loaded.get(i).contains(d)) or (
      past(m, d)
    )
  }

  action init = all {
    authAt' = [Set()],
    height' = NODES.mapBy(_ => 0),
    clock' = NODES.mapBy(_ => 0),
    floor' = NODES.mapBy(_ => NONE),
    loaded' = NODES.mapBy(_ => Set()),
    records' = NODES.mapBy(_ => NO_MARKS),
    recordHeight' = NODES.mapBy(_ => 0),
    recordState' = NODES.mapBy(_ => Set()),
    anchored' = NODES.mapBy(_ => NO_MARKS),
    halted' = NODES.mapBy(_ => false),
    partials' = Set(),
  }

  // Consensus decides a duty command; every node decides it with the same rules.
  action decideDuty(d: Duty): bool = all {
    authAt.length() <= MAX_LOG,
    authAt' = authAt.append(decide(authAt[authAt.length() - 1], d)),
    height' = height, clock' = clock, floor' = floor, loaded' = loaded, records' = records,
    recordHeight' = recordHeight, recordState' = recordState, anchored' = anchored,
    halted' = halted, partials' = partials,
  }

  // A node applies the next finalized block: records and authorizations in one sync.
  action apply(i: str): bool = all {
    height.get(i) < authAt.length() - 1,
    height' = height.set(i, height.get(i) + 1),
    halted' = halted.set(i, halted.get(i) or rolledBack(authAt, height.get(i) + 1)),
    authAt' = authAt, clock' = clock, floor' = floor, loaded' = loaded, records' = records,
    recordHeight' = recordHeight, recordState' = recordState, anchored' = anchored,
    partials' = partials,
  }

  action tick(i: str): bool = all {
    clock.get(i) < MAX_TIME,
    clock' = clock.set(i, clock.get(i) + 1),
    authAt' = authAt, height' = height, floor' = floor, loaded' = loaded, records' = records,
    recordHeight' = recordHeight, recordState' = recordState, anchored' = anchored,
    halted' = halted, partials' = partials,
  }

  // An honest keyholder gives a partial only for a duty its committed state authorizes, whose
  // slot has started, past its restart floor and anchored marks; it writes its anchor record
  // first.
  action sign(i: str, d: Duty): bool = all {
    not(halted.get(i)),
    authOf(i).contains(d),
    time(d) <= clock.get(i),
    floorAllows(i, d),
    anchorAllows(i, d),
    partials' = partials.union(Set((i, d))),
    records' = if (ANCHOR) records.set(i, raise(records.get(i), d)) else records,
    recordHeight' = if (ANCHOR) recordHeight.set(i, height.get(i)) else recordHeight,
    recordState' = if (ANCHOR) recordState.set(i, authOf(i)) else recordState,
    authAt' = authAt, height' = height, clock' = clock, floor' = floor, loaded' = loaded,
    anchored' = anchored, halted' = halted,
  }

  // A crash and restart, or a restore of the node from older storage (a prefix: `h`). Its peers
  // keep the log, which it replays.
  action restart(i: str, h: int, byzantine: Marks): bool = all {
    h <= height.get(i),
    height' = height.set(i, h),
    floor' = if (RESTART_FLOOR) floor.set(i, clock.get(i)) else floor,
    loaded' = loaded.set(i, authAt[h]),
    anchored' = if (ANCHOR) anchored.set(i, anchorRead(byzantine)) else anchored,
    halted' = halted.set(i, halted.get(i) or rolledBack(authAt, h)),
    authAt' = authAt, clock' = clock, records' = records, recordHeight' = recordHeight,
    recordState' = recordState, partials' = partials,
  }

  // L-1: every node's storage restored to before command `k`, and every node restarted. The log
  // after it is lost with them; the anchor's records are outside the rollback domain.
  action rollbackAll(k: int, byzantine: Marks): bool = all {
    WHOLE_ROLLBACK,
    k < authAt.length() - 1,
    val log = authAt.slice(0, k + 1)
    val h = NODES.mapBy(i => if (height.get(i) < k) height.get(i) else k)
    all {
      authAt' = log,
      height' = h,
      floor' = if (RESTART_FLOOR) clock else floor,
      loaded' = NODES.mapBy(i => log[h.get(i)]),
      anchored' = if (ANCHOR) NODES.mapBy(_ => anchorRead(byzantine)) else anchored,
      halted' = NODES.mapBy(i => halted.get(i) or rolledBack(log, h.get(i))),
    },
    clock' = clock, records' = records, recordHeight' = recordHeight,
    recordState' = recordState, partials' = partials,
  }

  action step = {
    nondet d = DUTIES.oneOf()
    nondet i = HONEST.oneOf()
    nondet k = 0.to(MAX_LOG).oneOf()
    nondet low = Set(true, false).oneOf()
    val byzantine = if (low or not(ANCHOR)) NO_MARKS
      else { slot: MAX_TIME, source: MAX_TIME, target: MAX_TIME }
    any {
      decideDuty(d),
      apply(i),
      tick(i),
      sign(i, d),
      restart(i, k, byzantine),
      rollbackAll(k, byzantine),
    }
  }

  pure val HIGH_MARKS: Marks = { slot: MAX_TIME, source: MAX_TIME, target: MAX_TIME }

  // BUG-11's trace up to n2's restart with the surrounding vote loaded. Three whole-network
  // rollbacks give n1 and n2 each a partial of (1, 1), and n1 one of (0, 2).
  pure val inner = attestation(1, 1, 0)
  pure val outer = attestation(0, 2, 0)
  run loadedPastTheMarks =
    init.then(tick("n1"))
      .then(decideDuty(inner)).then(apply("n1")).then(sign("n1", inner))
      .then(rollbackAll(0, NO_MARKS)).then(tick("n1"))
      .then(decideDuty(outer)).then(apply("n1")).then(sign("n1", outer))
      .then(rollbackAll(0, NO_MARKS)).then(tick("n2"))
      .then(decideDuty(inner)).then(apply("n2")).then(sign("n2", inner))
      .then(rollbackAll(0, HIGH_MARKS))
      .then(decideDuty(outer)).then(apply("n2"))
      .then(restart("n2", 1, HIGH_MARKS)).then(tick("n2"))

  // The inductive invariant of the anchor (docs/formal.md): with it, safety holds after any number
  // of steps, from one step out of any state that has it. Nothing here is about the length of a
  // log, clocks, floors or stopped nodes.
  val log = authAt[authAt.length() - 1]

  // A log authorizes no slashable pair, and a node's state is a part of it.
  val logSound = and {
    log.forall(a => log.forall(b => not(slashable(a, b)))),
    authAt.indices().forall(k => authAt[k].subseteq(log)),
    NODES.forall(i => height.get(i) >= 0 and height.get(i) < authAt.length()),
  }
  // A keyholder's record covers what it signed.
  val recorded = partials.forall(p => covers(records.get(p._1), p._2))
  // A signed duty is in the log, or a rollback lost it and every keyholder read the anchor since.
  val remembered = DUTIES.forall(d => signed(d) implies
    (log.contains(d) or HONEST.forall(i => covers(anchored.get(i), d))))

  // No two slashable duties both have a quorum of partials.
  val noDoubleSignature = DUTIES.forall(a => DUTIES.forall(b =>
    double(a, b) implies not(signed(a) and signed(b))))
  val noSurroundSignature = DUTIES.forall(a => DUTIES.forall(b =>
    surround(a, b) implies not(signed(a) and signed(b))))
  val safety = noDoubleSignature and noSurroundSignature
  val inductive = logSound and recorded and remembered and safety

  // Any state at all, reachable or not, with a log the rules decided: MAX_LOG commands or fewer.
  pure val TIMES = NONE.to(MAX_TIME)
  pure val ALL_MARKS = tuples(TIMES, TIMES, TIMES).map(t => { slot: t._1, source: t._2, target: t._3 })
  action anyInductive = {
    nondet commands = 1.to(MAX_LOG).setOfMaps(DUTIES).oneOf()
    nondet decided = 0.to(MAX_LOG).oneOf()
    nondet heights = NODES.setOfMaps(0.to(MAX_LOG)).oneOf()
    nondet clocks = NODES.setOfMaps(0.to(MAX_TIME)).oneOf()
    nondet floors = NODES.setOfMaps(TIMES).oneOf()
    nondet loads = NODES.setOfMaps(DUTIES.powerset()).oneOf()
    nondet recs = NODES.setOfMaps(ALL_MARKS).oneOf()
    nondet recHeights = NODES.setOfMaps(0.to(MAX_LOG)).oneOf()
    nondet recStates = NODES.setOfMaps(DUTIES.powerset()).oneOf()
    nondet marks = NODES.setOfMaps(ALL_MARKS).oneOf()
    nondet halts = NODES.setOfMaps(Bool).oneOf()
    nondet given = tuples(HONEST, DUTIES).powerset().oneOf()
    all {
      authAt' = 1.to(MAX_LOG).fold([Set()], (acc, k) =>
        if (k <= decided) acc.append(decide(acc[acc.length() - 1], commands.get(k))) else acc),
      height' = heights, clock' = clocks, floor' = floors, loaded' = loads, records' = recs,
      recordHeight' = recHeights, recordState' = recStates, anchored' = marks, halted' = halts,
      partials' = given,
    }
  }
}

// Every configuration but the `...Exempt` ones is the code as it is. Removing an exemption only
// removes steps, so a property TLC proves with one holds without it too.

// The fault model: one Byzantine node, crashes and one-node restores, no whole rollback.
module faultModel {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = false, RESTART_FLOOR = true, ANCHOR = false,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 2,
  ).*
}

// L-1 without the restart floor: a double proposal is signed (the E2E reproducer).
module rollbackNoFloor {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = false, ANCHOR = false,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 2,
  ).*

  pure val b1 = block(1, 0)
  pure val b1other = block(1, 1)

  run doubleProposalTest =
    init.then(tick("n1")).then(tick("n2"))
      .then(decideDuty(b1)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", b1)).then(sign("n2", b1))
      .then(rollbackAll(0, NO_MARKS))
      .then(decideDuty(b1other)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", b1other)).then(sign("n2", b1other))
      .expect(not(noDoubleSignature))
}

// BUG-10, the code before its fix: the floor refuses the other block at first, but the next
// restart loads it as an authorized duty, exempt from the floor, and signs it.
module rollbackFloorExempt {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = false,
    FLOOR_EXEMPTS_LOADED = true, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 2,
  ).*

  pure val b1 = block(1, 0)
  pure val b1other = block(1, 1)

  run restartAfterRollbackSignsADoubleProposalTest =
    init.then(tick("n1")).then(tick("n2"))
      .then(decideDuty(b1)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", b1)).then(sign("n2", b1))
      .then(rollbackAll(0, NO_MARKS))
      .then(decideDuty(b1other)).then(apply("n1")).then(apply("n2"))
      // The floor refuses it.
      .expect(not(floorAllows("n1", b1other)) and not(floorAllows("n2", b1other)))
      // A plain restart of each node, on the state it has.
      .then(restart("n1", 1, NO_MARKS)).then(restart("n2", 1, NO_MARKS))
      .then(sign("n1", b1other)).then(sign("n2", b1other))
      .expect(not(noDoubleSignature))
}

// L-1 with the restart floor: no double proposal or vote; a crafted surround vote is signed.
module rollbackFloor {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = false,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 2,
  ).*

  pure val b1 = block(1, 0)
  pure val b1other = block(1, 1)

  // BUG-10's scenario: the floor of the next restart still refuses.
  run restartAfterRollbackStillRefusesTest =
    init.then(tick("n1")).then(tick("n2"))
      .then(decideDuty(b1)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", b1)).then(sign("n2", b1))
      .then(rollbackAll(0, NO_MARKS))
      .then(decideDuty(b1other)).then(apply("n1")).then(apply("n2"))
      .then(restart("n1", 1, NO_MARKS)).then(restart("n2", 1, NO_MARKS))
      .expect(not(floorAllows("n1", b1other)) and not(floorAllows("n2", b1other)))

  run surroundVoteTest =
    init.then(tick("n1")).then(tick("n2"))
      .then(decideDuty(inner)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", inner)).then(sign("n2", inner))
      .then(rollbackAll(0, NO_MARKS))
      .then(tick("n1")).then(tick("n2"))
      .then(decideDuty(outer)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", outer)).then(sign("n2", outer))
      .expect(not(noSurroundSignature))
}

// L-1 with the restart floor and the WORM anchor: no slashable pair.
// Proved by induction for logs of any length (`anchorInductive`, `anchorAnyPair`). TLC once
// checked every reachable state with one command per log, which is what this configuration has.
module rollbackAnchor {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = true,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 1,
  ).*

  pure val b1 = block(1, 0)
  pure val b1other = block(1, 1)

  // BUG-10's scenario under the floor's exemption would be stopped here too: the nodes stop when
  // they apply the other block, whose height the records name with another digest (rule (b)).
  run rollbackIsDetectedTest =
    init.then(tick("n1")).then(tick("n2"))
      .then(decideDuty(b1)).then(apply("n1")).then(apply("n2"))
      .then(sign("n1", b1)).then(sign("n2", b1))
      .then(rollbackAll(0, NO_MARKS))
      .then(decideDuty(b1other)).then(apply("n1")).then(apply("n2"))
      .expect(halted.get("n1") and halted.get("n2"))

  // BUG-11's trace: the anchored marks refuse the loaded surrounding vote.
  run loadedDutyIsRefusedTest =
    loadedPastTheMarks.expect(not(anchorAllows("n2", outer)))
}

// The invariant of the anchor is inductive: one step from any state that has it (Apalache). So
// `rollbackAnchor` is safe after any number of steps, not only in the states TLC reached.
module anchorInductive {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = true,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = false, MAX_LOG = 6,
  ).*

  var stepped: bool
  action first = all { init, stepped' = false }
  action from = all { anyInductive, stepped' = false }
  action once = all { inductive, step, stepped' = true }
  val kept = stepped implies inductive
}

// The same with BUG-11: the step that signs a loaded duty breaks the invariant.
module anchorInductiveExempt {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = true,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = true, MAX_LOG = 6,
  ).*

  var stepped: bool
  action first = all { init, stepped' = false }
  action from = all { anyInductive, stepped' = false }
  action once = all { inductive, step, stepped' = true }
  val kept = stepped implies inductive
}

// The same argument for any two slashable duties, of any slots and epochs, among any number of
// other duties and of commands: no bound at all, so TLC cannot check it and Apalache does, over
// the integers. What `slashing` has and this leaves out only refuses more (clocks, floors, stopped
// nodes) or is covered by an arbitrary choice:
// - the log is whether it holds `a` and `b`; a node may sign what the log holds, applied or not;
// - a keyholder that signs another duty raises its marks by any duty's;
// - at each read the Byzantine record is any marks, others for each node.
module anchorAnyPair {
  import duties.*

  pure val HONEST = Set("n1", "n2", "n3")
  pure val PAIR = Set("a", "b")

  var duty: str -> Duty
  // Which of the two the current log holds.
  var log: Set[str]
  var records: str -> Marks
  var anchored: str -> Marks
  // Which honest keyholders ever gave a partial of each.
  var gave: str -> Set[str]
  var stepped: bool

  // With the Byzantine partial, two honest ones are a quorum.
  def signed(d: str): bool = gave.get(d).size() >= 2

  val safety = not(signed("a") and signed("b"))
  val inductive = and {
    slashable(duty.get("a"), duty.get("b")),
    log != PAIR,
    PAIR.forall(d => gave.get(d).forall(i => covers(records.get(i), duty.get(d)))),
    PAIR.forall(d => signed(d) implies
      (log.contains(d) or HONEST.forall(i => covers(anchored.get(i), duty.get(d))))),
    safety,
  }

  def read(byzantine: Marks): Marks = {
    val recs = HONEST.union(Set("n4")).mapBy(i => if (i == "n4") byzantine else records.get(i))
    {
      slot: secondHighest(recs.keys().mapBy(i => recs.get(i).slot)),
      source: secondHighest(recs.keys().mapBy(i => recs.get(i).source)),
      target: secondHighest(recs.keys().mapBy(i => recs.get(i).target)),
    }
  }

  // Any two slashable duties. Slots and epochs are at least 0: NONE is below them all.
  action anyPair = {
    nondet blocks = PAIR.setOfMaps(Bool).oneOf()
    nondet slots = PAIR.setOfMaps(Int).oneOf()
    nondet sources = PAIR.setOfMaps(Int).oneOf()
    nondet targets = PAIR.setOfMaps(Int).oneOf()
    nondet data = PAIR.setOfMaps(Int).oneOf()
    val chosen = PAIR.mapBy(d =>
      if (blocks.get(d)) block(slots.get(d), data.get(d))
      else attestation(sources.get(d), targets.get(d), data.get(d)))
    all {
      PAIR.forall(d => slots.get(d) >= 0 and sources.get(d) >= 0 and targets.get(d) >= 0),
      slashable(chosen.get("a"), chosen.get("b")),
      duty' = chosen,
      stepped' = false,
    }
  }

  action init = all {
    anyPair,
    log' = Set(),
    records' = HONEST.mapBy(_ => NO_MARKS),
    anchored' = HONEST.mapBy(_ => NO_MARKS),
    gave' = PAIR.mapBy(_ => Set()),
  }

  // Any state at all, reachable or not.
  action from = {
    nondet held = PAIR.powerset().oneOf()
    nondet given = PAIR.setOfMaps(HONEST.powerset()).oneOf()
    nondet recSlot = HONEST.setOfMaps(Int).oneOf()
    nondet recSource = HONEST.setOfMaps(Int).oneOf()
    nondet recTarget = HONEST.setOfMaps(Int).oneOf()
    nondet readSlot = HONEST.setOfMaps(Int).oneOf()
    nondet readSource = HONEST.setOfMaps(Int).oneOf()
    nondet readTarget = HONEST.setOfMaps(Int).oneOf()
    all {
      anyPair,
      log' = held,
      records' = HONEST.mapBy(i =>
        { slot: recSlot.get(i), source: recSource.get(i), target: recTarget.get(i) }),
      anchored' = HONEST.mapBy(i =>
        { slot: readSlot.get(i), source: readSource.get(i), target: readTarget.get(i) }),
      gave' = given,
    }
  }

  // Consensus decides one of the two, never the second of them.
  action decided(d: str): bool = all {
    log.subseteq(Set(d)),
    log' = Set(d), records' = records, anchored' = anchored, gave' = gave,
  }

  action sign(i: str, d: str): bool = all {
    log.contains(d),
    past(anchored.get(i), duty.get(d)),
    records' = records.set(i, raise(records.get(i), duty.get(d))),
    gave' = gave.set(d, gave.get(d).union(Set(i))),
    log' = log, anchored' = anchored,
  }

  action signOther(i: str, d: Duty): bool = all {
    records' = records.set(i, raise(records.get(i), d)),
    log' = log, anchored' = anchored, gave' = gave,
  }

  action restart(i: str, byzantine: Marks): bool = all {
    anchored' = anchored.set(i, read(byzantine)),
    log' = log, records' = records, gave' = gave,
  }

  // Every node put back: the log keeps any part of what it had.
  action rollbackAll(kept: Set[str], byzantine: str -> Marks): bool = all {
    log' = log.intersect(kept),
    anchored' = HONEST.mapBy(i => read(byzantine.get(i))),
    records' = records, gave' = gave,
  }

  action step = {
    nondet i = HONEST.oneOf()
    nondet d = PAIR.oneOf()
    nondet part = PAIR.powerset().oneOf()
    nondet slots = HONEST.setOfMaps(Int).oneOf()
    nondet sources = HONEST.setOfMaps(Int).oneOf()
    nondet targets = HONEST.setOfMaps(Int).oneOf()
    val byzantine = HONEST.mapBy(j =>
      { slot: slots.get(j), source: sources.get(j), target: targets.get(j) })
    val other = if (d == "a") block(slots.get(i), 0) else attestation(sources.get(i), targets.get(i), 0)
    all {
      any {
        decided(d),
        sign(i, d),
        signOther(i, other),
        restart(i, byzantine.get(i)),
        rollbackAll(part, byzantine),
      },
      duty' = duty, stepped' = true,
    }
  }

  action first = init
  action once = all { inductive, step }
  val kept = stepped implies inductive
}

// BUG-11, the code before its fix: a duty loaded at start passed the anchored marks. TLC found
// the trace (24 states): n2 restarts with (0, 2) loaded and signs it past marks that refuse it.
module rollbackAnchorExempt {
  import slashing(
    BYZANTINE = Set("n4"), WHOLE_ROLLBACK = true, RESTART_FLOOR = true, ANCHOR = true,
    FLOOR_EXEMPTS_LOADED = false, ANCHOR_EXEMPTS_LOADED = true, MAX_LOG = 1,
  ).*

  run loadedDutyPassesTheMarksTest =
    loadedPastTheMarks
      .then(sign("n2", outer))
      .expect(not(noSurroundSignature))
}

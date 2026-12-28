// One-time use of leanXMSS leaves (research, `pq`): a keyholder opens one (message, randomizer)
// pair per leaf, for ever. See docs/formal.md. Two openings of one leaf by a quorum give a forgery.
//
// The model is of the keyholders' side only, against an arbitrary environment:
// - Any message may have any leaf in a node's committed state, at any time: this covers every log
//   consensus decides, its rollbacks, and a consensus that f + 1 faulty nodes broke.
// - Coordinators and the other keyholders are arbitrary: a session may give any randomizer, stop
//   anywhere, and run beside others of its leaf.
// - A node restarts at any time on a copy of its storage as old as it can be, and two processes of
//   one node may run at once (a clone, `src/anchor/keeper.rs`).
// - A write of an anchor record may be lost and land later, after a restart too.
//
// Property 1 (`oncePerNode`): no node opens two pairs at one leaf. With at most f faulty nodes no
// two pairs then have a quorum (`quorumsMeetTest`). It must hold without the binding.
// Property 2 (`oncePerLeaf`): no two nodes open different pairs at one leaf, whatever else is
// broken. It is what the anchor's binding adds: it holds with any number of faulty nodes.
//
// Anchor records of a node are a chain: a record is written at the next place, only if that is
// free. A process whose head is not the latest record cannot write (the code halts). So of the
// sequence numbers only this matters: whether a process's head is the latest record (`known`), and
// which lost writes may still take the next place (`lost`).
module leaves {
  // The processes, and the node each one is of: two of one node are clones.
  const NODE_OF: str -> str
  const MAX_LEAF: int
  // LEAF_RESERVE: 64 in the code.
  const RESERVE: int
  const MESSAGES: Set[int]
  const RANDOMIZERS: Set[int]
  // The leaf marks of the anchor records.
  const MARKS: bool
  // The anchor's object for each leaf (`AnchorStore::bind_leaf`).
  const BINDING: bool
  // The storage may be put back under a running process too.
  const DISK_BACK: bool
  // `finish` refuses a leaf this process has opened, as `commit` does.
  const FINISH_CHECKS_MEMORY: bool
  // The record of a stop in good order keeps the highest leaf the process asked for; if not, it
  // goes back to the mark of the process's start.
  const CLOSE_KEEPS_ASKED: bool

  pure val NONE = -1
  pure val PROCESSES = NODE_OF.keys()
  pure val NODES = PROCESSES.map(p => NODE_OF.get(p))
  pure val LEAVES = 0.to(MAX_LEAF)

  type Pair = { message: int, randomizer: int }
  pure val FREE: Pair = { message: NONE, randomizer: NONE }
  type Session = { leaf: int, message: int }
  // A record sent, its outcome lost. `sender`: the process that knows of it, "" once that is gone.
  type Lost = { node: str, mark: int, sender: str }

  pure def max(a: int, b: int): int = if (a > b) a else b
  pure def min(a: int, b: int): int = if (a < b) a else b

  // The anchor: each node's mark in its latest record, the lost writes that may still land, and
  // each leaf's binding.
  var mark: str -> int
  var lost: Set[Lost]
  var binding: int -> Pair
  // A process (`Keeper`): the mark of the head it knows; what it knows of it ("latest": it is the
  // node's latest record; "lost": the latest is it or the lost write; "stale": another's record is
  // after it); the mark at its start; the highest leaf it asked for; whether it is stopping.
  var headMark: str -> int
  var known: str -> str
  var start: str -> int
  var asked: str -> int
  var closed: str -> bool
  // (`Holder`): the sessions that may open a leaf, the leaves this process opened, and the record
  // of openings on its storage.
  var sessions: str -> Set[Session]
  var memory: str -> Set[int]
  var record: str -> (int -> Pair)
  // What ever left a node, and the highest leaf a node ever asked for.
  var opened: Set[{ node: str, leaf: int, pair: Pair }]
  var ever: str -> int

  action init = all {
    mark' = NODES.mapBy(_ => NONE),
    lost' = Set(),
    binding' = LEAVES.mapBy(_ => FREE),
    headMark' = PROCESSES.mapBy(_ => NONE),
    known' = PROCESSES.mapBy(_ => "latest"),
    start' = PROCESSES.mapBy(_ => NONE),
    asked' = PROCESSES.mapBy(_ => NONE),
    closed' = PROCESSES.mapBy(_ => false),
    sessions' = PROCESSES.mapBy(_ => Set()),
    memory' = PROCESSES.mapBy(_ => Set()),
    record' = PROCESSES.mapBy(_ => LEAVES.mapBy(_ => FREE)),
    opened' = Set(),
    ever' = NODES.mapBy(_ => NONE),
  }

  action keepHolder = all {
    sessions' = sessions, memory' = memory, record' = record, opened' = opened,
    binding' = binding,
  }

  // The heads after a record of `node` landed, written by `writer` (or by nobody running).
  def knownAfter(node: str, writer: str): str -> str =
    PROCESSES.mapBy(q =>
      if (NODE_OF.get(q) != node or q == writer) known.get(q) else "stale")

  // `Keeper::leaf_refusal`: a leaf past the mark at start, by a process that is not stopping.
  def allowed(p: str, leaf: int): bool =
    not(MARKS) or (not(closed.get(p)) and leaf > start.get(p))

  // `Keeper::step_leaf` of a leaf the head does not cover: a record that raises the mark past it.
  // `lands`: the write is answered; otherwise its outcome is lost and nothing is opened under it.
  action raise(p: str, leaf: int, lands: bool): bool = {
    val node = NODE_OF.get(p)
    val raised = min(leaf + RESERVE, MAX_LEAF)
    all {
      MARKS,
      allowed(p, leaf),
      leaf > headMark.get(p),
      known.get(p) != "stale",
      asked' = asked.set(p, max(asked.get(p), leaf)),
      ever' = ever.set(node, max(ever.get(node), leaf)),
      if (lands) {
        // After the latest record, read again if its head was not known: a mark never goes down.
        val new = max(mark.get(node), raised)
        all {
          mark' = mark.set(node, new),
          headMark' = headMark.set(p, new),
          known' = knownAfter(node, p).set(p, "latest"),
          lost' = lost.filter(l => l.node != node),
        }
      } else all {
        lost' = lost.union(Set({ node: node, mark: max(mark.get(node), raised), sender: p })),
        known' = known.set(p, "lost"),
        mark' = mark, headMark' = headMark,
      },
      start' = start, closed' = closed,
      keepHolder,
    }
  }

  // A lost write takes the next place of its node's chain. The process that sent it takes it for
  // its own when it reads its head again (`after_attempt`).
  action land(l: Lost): bool = all {
    lost.contains(l),
    mark' = mark.set(l.node, l.mark),
    known' = knownAfter(l.node, l.sender),
    lost' = lost.filter(other => other.node != l.node),
    headMark' = headMark, start' = start, asked' = asked, closed' = closed, ever' = ever,
    keepHolder,
  }

  // `Keeper::close`, a stop in good order: no new leaf, and a last record that takes back the
  // reserve. Sessions that hold a leaf already may still open it.
  action close(p: str, lands: bool): bool = {
    val node = NODE_OF.get(p)
    val back = if (asked.get(p) == NONE) headMark.get(p)
      else if (CLOSE_KEEPS_ASKED) asked.get(p) else start.get(p)
    all {
      MARKS,
      not(closed.get(p)),
      closed' = closed.set(p, true),
      if (known.get(p) != "latest" or back == headMark.get(p)) all {
        mark' = mark, headMark' = headMark, known' = known, lost' = lost,
      } else if (lands) all {
        mark' = mark.set(node, back),
        headMark' = headMark.set(p, back),
        known' = knownAfter(node, p),
        lost' = lost.filter(l => l.node != node),
      } else all {
        lost' = lost.union(Set({ node: node, mark: back, sender: p })),
        known' = known.set(p, "lost"),
        mark' = mark, headMark' = headMark,
      },
      start' = start, asked' = asked, ever' = ever,
      keepHolder,
    }
  }

  // `Holder::commit` with `reserve_leaf` answered: a session that may open the leaf. A leaf the
  // record or this process has opened gets no session (its openings may be given again).
  action commit(p: str, s: Session): bool = all {
    record.get(p).get(s.leaf) == FREE,
    not(memory.get(p).contains(s.leaf)),
    allowed(p, s.leaf),
    not(MARKS) or s.leaf <= headMark.get(p),
    not(sessions.get(p).contains(s)),
    sessions' = sessions.set(p, sessions.get(p).union(Set(s))),
    asked' = asked.set(p, max(asked.get(p), s.leaf)),
    ever' = ever.set(NODE_OF.get(p), max(ever.get(NODE_OF.get(p)), s.leaf)),
    mark' = mark, lost' = lost, headMark' = headMark, known' = known, start' = start,
    closed' = closed, memory' = memory, record' = record, opened' = opened, binding' = binding,
  }

  // The session's randomizer is found: the leaf is bound in the anchor, recorded (`claim`), and
  // the opening leaves the node.
  action open(p: str, s: Session, randomizer: int): bool = {
    val pair = { message: s.message, randomizer: randomizer }
    val stored = record.get(p).get(s.leaf)
    all {
      sessions.get(p).contains(s),
      not(BINDING) or Set(FREE, pair).contains(binding.get(s.leaf)),
      not(FINISH_CHECKS_MEMORY) or not(memory.get(p).contains(s.leaf)) or stored == pair,
      stored == FREE or stored == pair,
      binding' = if (BINDING) binding.set(s.leaf, pair) else binding,
      record' = record.set(p, record.get(p).set(s.leaf, pair)),
      memory' = memory.set(p, memory.get(p).union(Set(s.leaf))),
      opened' = opened.union(Set({ node: NODE_OF.get(p), leaf: s.leaf, pair: pair })),
      sessions' = sessions.set(p, sessions.get(p).exclude(Set(s))),
      mark' = mark, lost' = lost, headMark' = headMark, known' = known, start' = start,
      asked' = asked, closed' = closed, ever' = ever,
    }
  }

  // The record of openings as an older copy of the storage has it: only the leaves `kept`.
  def older(p: str, kept: Set[int]): int -> Pair =
    LEAVES.mapBy(leaf => if (kept.contains(leaf)) record.get(p).get(leaf) else FREE)

  // The process ends (a crash, or after `close`) and starts again, on its storage or an older
  // copy. It reads its node's latest record.
  action restart(p: str, kept: Set[int]): bool = {
    val latest = mark.get(NODE_OF.get(p))
    all {
      record' = record.set(p, older(p, kept)),
      sessions' = sessions.set(p, Set()),
      memory' = memory.set(p, Set()),
      headMark' = headMark.set(p, latest),
      known' = known.set(p, "latest"),
      start' = start.set(p, latest),
      asked' = asked.set(p, NONE),
      closed' = closed.set(p, false),
      lost' = lost.map(l => if (l.sender == p) { ...l, sender: "" } else l),
      mark' = mark, binding' = binding, opened' = opened, ever' = ever,
    }
  }

  // The storage is put back under the running process.
  action diskBack(p: str, kept: Set[int]): bool = all {
    DISK_BACK,
    record' = record.set(p, older(p, kept)),
    sessions' = sessions, memory' = memory, headMark' = headMark, known' = known, start' = start,
    asked' = asked, closed' = closed, lost' = lost, mark' = mark, binding' = binding,
    opened' = opened, ever' = ever,
  }

  // What an older copy of `p`'s record may still have: any part of what it has now.
  def parts(p: str): Set[Set[int]] = LEAVES.filter(leaf => record.get(p).get(leaf) != FREE).powerset()

  action step = {
    nondet p = PROCESSES.oneOf()
    any {
      { nondet leaf = LEAVES.oneOf()
        nondet lands = Set(true, false).oneOf()
        raise(p, leaf, lands) },
      { nondet lands = Set(true, false).oneOf()
        close(p, lands) },
      { nondet leaf = LEAVES.oneOf()
        nondet message = MESSAGES.oneOf()
        commit(p, { leaf: leaf, message: message }) },
      all { sessions.get(p) != Set(), {
        nondet s = sessions.get(p).oneOf()
        nondet randomizer = RANDOMIZERS.oneOf()
        open(p, s, randomizer) } },
      { nondet kept = parts(p).oneOf()
        restart(p, kept) },
      { nondet kept = parts(p).oneOf()
        diskBack(p, kept) },
      all { lost != Set(), { nondet l = lost.oneOf() land(l) } },
    }
  }

  val oncePerLeaf = opened.forall(a => opened.forall(b => a.leaf == b.leaf implies a.pair == b.pair))
  val oncePerNode = opened.forall(a => opened.forall(b =>
    a.node == b.node and a.leaf == b.leaf implies a.pair == b.pair))
  // A restart passes over at most the reserve: no node starts past the leaves it asked for by
  // more. (A key must not lose its leaves to restarts.)
  val boundedLoss = PROCESSES.forall(p =>
    start.get(p) <= ever.get(NODE_OF.get(p)) + RESERVE)
  val nodeSafety = oncePerNode and boundedLoss
}

// Property 1 gives a signature safety: any two quorums of a key shape the code allows
// (`state::shape`) have an honest keyholder in common while at most f are faulty.
module quorums {
  pure def meet(n: int, t: int, f: int): bool = {
    val quorums = 1.to(n).powerset().filter(q => q.size() == t)
    quorums.forall(a => quorums.forall(b => a.intersect(b).size() > f))
  }
  var unused: bool
  action init = unused' = true
  run quorumsMeetTest = init.expect(meet(4, 3, 1) and meet(7, 5, 2))
  // Why the binding: with f + 1 faulty two quorums may share faulty keyholders only.
  run oneMoreFaultTest = init.expect(not(meet(4, 3, 2)) and not(meet(7, 5, 3)))
}

// One node, without the binding: the marks and the record alone.
module oneNode {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 3, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// The same with a longer reserve.
module oneNodeReserve2 {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 4, RESERVE = 2,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// A clone of the node runs beside it, on a copy of its storage as old as can be.
module clones {
  import leaves(
    NODE_OF = Map("p1" -> "n1", "p2" -> "n1"), MAX_LEAF = 3, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0), MARKS = true,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// The storage may be put back under the running process.
module diskBack {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 2, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = true,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// The same without the check of the process's memory in `finish`: the code before 2026-12-25
// (docs/formal.md, F-3).
module diskBackBefore {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 2, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = true,
    FINISH_CHECKS_MEMORY = false, CLOSE_KEEPS_ASKED = true,
  ).*
}

// Two nodes with the binding alone: no marks, and committed states that have nothing in common
// (f + 1 faulty nodes).
module bound {
  import leaves(
    NODE_OF = Map("p1" -> "n1", "p2" -> "n2"), MAX_LEAF = 0, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = false,
    BINDING = true, DISK_BACK = true,
    FINISH_CHECKS_MEMORY = false, CLOSE_KEEPS_ASKED = true,
  ).*
}

// Without the binding two nodes whose states differ open a leaf for two messages.
module unbound {
  import leaves(
    NODE_OF = Map("p1" -> "n1", "p2" -> "n2"), MAX_LEAF = 0, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// Without the marks a node put back opens a leaf again.
module noMarks {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 0, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = false,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = true,
  ).*
}

// A stop in good order that took back too much.
module closeForgets {
  import leaves(
    NODE_OF = Map("p1" -> "n1"), MAX_LEAF = 2, RESERVE = 1,
    MESSAGES = Set(0, 1), RANDOMIZERS = Set(0, 1), MARKS = true,
    BINDING = false, DISK_BACK = false,
    FINISH_CHECKS_MEMORY = true, CLOSE_KEEPS_ASKED = false,
  ).*
}

// A share changes hands (research, `pq`; docs/formal.md): D held it, a replacement gives it to
// E, and E has D's keys but not D's record of openings. Two sessions of one leaf give two
// randomizers, so the two must open no leaf in common. What keeps that, when consensus is safe
// and the state is not rolled back, is the order of commands alone:
// - `since` is the key's next leaf when the command that ends the replacement is applied;
// - E opens only leaves at or above `since`;
// - D begins a session only for a leaf its state has a message for, and only while its state
//   has D as the holder.
//
// The log of commands is some leaves' messages, the end of the replacement (once), and more
// leaves' messages. D and E each have a prefix of it, which grows by any number of commands at
// once: a node reads its state between blocks, and a block has any number of commands, so the
// end of a replacement and a leaf's message are next to each other in both orders. A session
// of D that has begun may open its leaf at any later time: the model does not need D's
// sessions to end when D sees itself replaced.
//
// Leaf 0, the check's, is not here: both open the one pair the manifest fixes.
module handover {
  const MAX_LEAF: int
  // E refuses a leaf below `since`.
  const SINCE: bool
  // D begins no session once its state has the end of the replacement.
  const D_STOPS: bool

  pure val NONE = -1
  // The leaves that have a message, 1 to `assigned`, and the key's next leaf when the
  // replacement ended: that command is the `since`-th of the log.
  var assigned: int
  var since: int
  // How many commands of the log each node has applied.
  var seen: str -> int
  // The leaves D has begun a session for, and what each node opened.
  var sessions: Set[int]
  var opened: Set[{ node: str, leaf: int }]

  val decided = if (since == NONE) assigned else assigned + 1
  // Whether a prefix of `count` commands has the end of the replacement, and the leaves that
  // have a message in it.
  def replaced(count: int): bool = since != NONE and count >= since
  def given(count: int): int = if (replaced(count)) count - 1 else count

  action init = all {
    assigned' = 0, since' = NONE, seen' = Set("D", "E").mapBy(_ => 0),
    sessions' = Set(), opened' = Set(),
  }

  // Consensus gives the next leaf a message, or ends the replacement.
  action give = all {
    assigned < MAX_LEAF,
    assigned' = assigned + 1,
    since' = since, seen' = seen, sessions' = sessions, opened' = opened,
  }
  action hand = all {
    since == NONE,
    since' = assigned + 1,
    assigned' = assigned, seen' = seen, sessions' = sessions, opened' = opened,
  }

  // A node applies blocks: its prefix grows.
  action apply(node: str, count: int): bool = all {
    seen.get(node) < count, count <= decided,
    seen' = seen.set(node, count),
    assigned' = assigned, since' = since, sessions' = sessions, opened' = opened,
  }

  // `Holder::commit` on D: a new session, for a leaf its state has a message for.
  action begin(leaf: int): bool = all {
    leaf <= given(seen.get("D")),
    D_STOPS implies not(replaced(seen.get("D"))),
    sessions' = sessions.union(Set(leaf)),
    assigned' = assigned, since' = since, seen' = seen, opened' = opened,
  }
  // A session of D opens its leaf, whenever.
  action openD(leaf: int): bool = all {
    sessions.contains(leaf),
    opened' = opened.union(Set({ node: "D", leaf: leaf })),
    assigned' = assigned, since' = since, seen' = seen, sessions' = sessions,
  }
  // E, once its state has it as the holder: a leaf its state has a message for, from `since`.
  action openE(leaf: int): bool = all {
    replaced(seen.get("E")),
    leaf <= given(seen.get("E")),
    SINCE implies leaf >= since,
    opened' = opened.union(Set({ node: "E", leaf: leaf })),
    assigned' = assigned, since' = since, seen' = seen, sessions' = sessions,
  }

  action step = any {
    give,
    hand,
    { nondet node = Set("D", "E").oneOf()
      nondet count = 1.to(MAX_LEAF + 1).oneOf()
      apply(node, count) },
    { nondet leaf = 1.to(MAX_LEAF).oneOf()
      any { begin(leaf), openD(leaf), openE(leaf) } },
  }

  // No leaf is opened by both.
  val oneHolderPerLeaf = opened.forall(a => opened.forall(b => a.leaf == b.leaf implies a.node == b.node))
}

// As built.
module handoverAsBuilt {
  import handover(MAX_LEAF = 3, SINCE = true, D_STOPS = true).*
}

// E opens whatever its state has a message for: a leaf that D opened before the replacement.
module handoverNoSince {
  import handover(MAX_LEAF = 3, SINCE = false, D_STOPS = true).*
}

// D goes on after its state has it replaced: a leaf at or above `since`, which E opens.
module handoverNoStop {
  import handover(MAX_LEAF = 3, SINCE = true, D_STOPS = false).*
}


//! Unit tests of `crate::pq::signing`: a child module of it (`#[path]` in `src/pq/signing.rs`),
//! so private items are in scope.

use super::*;
use crate::pq::{
    node::tests::{Net, nodes, run},
    state::{self, Command, Progress, State},
};
use commonware_codec::DecodeExt as _;
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use rand::{SeedableRng as _, rngs::StdRng};

const MESSAGE: xmss::Message = [0x42; xmss::MESSAGE_LEN];
const OTHER: xmss::Message = [0x43; xmss::MESSAGE_LEN];

/// The keyholders of an installed 3-of-4 key of eight leaves, by share index, and the state.
/// With a key whose shares change hands ([`Cluster::over`]): every node of the network, by its
/// position there.
struct Cluster {
    holders: Vec<Holder<deterministic::Context>>,
    peers: Vec<PublicKey>,
    state: State,
    config: state::Config,
    rng: StdRng,
}

impl Cluster {
    async fn new(context: &deterministic::Context) -> Self {
        let (nodes, config) = nodes(context, None);
        Self::of(nodes, config).await
    }

    /// The keyholders of an installed 5-of-7 key of eight leaves.
    async fn five_of_seven(context: &deterministic::Context) -> Self {
        use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
        use commonware_utils::TryCollect as _;
        let mut signers: Vec<_> = (0..7).map(PrivateKey::from_seed).collect();
        signers.sort_by_key(|signer| signer.public_key());
        let (_, mut config) = state::tests::ceremony();
        config.threshold = 5;
        let keys = signers.iter().map(|signer| signer.public_key());
        config.participants = keys.try_collect().unwrap();
        config.dealer = signers[0].public_key();
        let node = |(index, signer)| {
            let context = context.child("seven").with_attribute("index", index);
            crate::pq::node::Node::new(context, format!("seven{index}-pq"), signer, None)
        };
        Self::of(signers.into_iter().enumerate().map(node).collect(), config).await
    }

    async fn of(
        mut nodes: Vec<crate::pq::node::Node<deterministic::Context>>,
        mut config: state::Config,
    ) -> Self {
        config.log_leaves = 3;
        let mut state = State::default();
        run(&mut state, &mut nodes, &config).await;
        Self {
            holders: nodes.into_iter().map(Holder::new).collect(),
            peers: config.participants.iter().cloned().collect(),
            state,
            config,
            rng: StdRng::seed_from_u64(5),
        }
    }

    /// The signing side of every node of `net`, beside the nodes that `net` takes through
    /// replacements: each over its node's files, as a node's signing actor is. The state is
    /// here; [`Cluster::replaced`] lends it to the network.
    fn over(net: &mut Net) -> Self {
        let nodes = 0..net.signers.len();
        Self {
            holders: nodes.clone().map(|at| Holder::new(net.node(at))).collect(),
            peers: nodes.map(|at| net.node(at).identity()).collect(),
            state: std::mem::take(&mut net.state),
            config: net.config.clone(),
            rng: StdRng::seed_from_u64(5),
        }
    }

    /// The nodes of `net` replace the holder of the share `index` by the node `new`. No
    /// keyholder here has seen it yet.
    async fn replaced(&mut self, net: &mut Net, index: u8, new: usize, helpers: &[u8]) {
        std::mem::swap(&mut self.state, &mut net.state);
        net.replaced(index, new, helpers).await;
        std::mem::swap(&mut self.state, &mut net.state);
    }

    /// Every node's keyholder sees the key as the state has it now, as its actor is told at
    /// each change.
    fn seen(&mut self) {
        let ceremony = self.ceremony();
        for holder in &mut self.holders {
            holder.changed(&ceremony);
        }
    }

    /// The bytes of the node's record of openings of the key. A record has one handle: its
    /// keyholder's, if the node has the keyholder in memory.
    async fn record_len(&self, context: &deterministic::Context, node: usize) -> u64 {
        if let Some((_, keyholder)) = self.holders[node].keyholders.get(&self.config.id) {
            return keyholder.record_len();
        }
        let key = self.ceremony().installed().unwrap().0.to_bytes();
        let partition = format!("node{node}-pq-openings");
        context.open(&partition, &key).await.unwrap().1
    }

    fn ceremony(&self) -> Ceremony {
        self.state.get(&self.config.id).unwrap().clone()
    }

    /// Consensus gives `message` a leaf.
    fn assign(&mut self, message: xmss::Message) -> u32 {
        let ceremony = self.config.id.clone();
        let sign = Command::Sign { ceremony, message };
        match self.state.apply(&sign, &self.config.participants, 9) {
            Ok(Progress::Assigned(leaf)) => leaf,
            other => panic!("{other:?}"),
        }
    }

    /// What keyholder 3 coordinates with for `message`.
    async fn job(&self, message: xmss::Message) -> Job {
        let id = &self.config.id;
        let leaf = self.state.assigned(id, &message).unwrap().leaf;
        let node = &self.holders[3].node;
        let public = node.public_file(id).await.unwrap();
        let record = node.record(id, leaf).await.unwrap();
        Job {
            ceremony: id.clone(),
            key: public.key,
            proof: public.proof(leaf, &record).unwrap(),
            leaf,
            message,
            participants: self.ceremony().holders(),
            threshold: self.config.threshold,
        }
    }

    /// The keyholder `index` answers `step` of the session `id` of keyholder 3.
    async fn answer(&mut self, index: usize, id: u64, step: Step, now: SystemTime) -> Answer {
        let ceremony = self.ceremony();
        let at = (&self.peers[3], id);
        let holder = &mut self.holders[index];
        match step {
            Step::Commit { message, .. } => {
                let leaf = self.state.assigned(&self.config.id, &message).unwrap().leaf;
                let rng = &mut self.rng;
                holder
                    .commit(at, &ceremony, (leaf, &message), now, rng)
                    .await
            }
            Step::Reveal { commitments } => holder.reveal(at, commitments),
            Step::Open { reveals } => holder.open(at, &reveals).await,
        }
    }

    /// The commitments of `members` in the session `id` for `message`.
    async fn commitments(
        &mut self,
        id: u64,
        message: xmss::Message,
        members: &[usize],
    ) -> Vec<(u8, Value)> {
        let mut commitments = Vec::new();
        for member in members {
            let ceremony = self.config.id.clone();
            let commit = Step::Commit { ceremony, message };
            let index = self.ceremony().holds(&self.peers[*member]).unwrap();
            match self
                .answer(*member, id, commit, SystemTime::UNIX_EPOCH)
                .await
            {
                Answer::Commitment(commitment) => commitments.push((index, commitment)),
                other => panic!("{other:?}"),
            }
        }
        commitments
    }

    /// The values of the keyholders of `commitments` in the session `id`.
    async fn reveals(&mut self, id: u64, commitments: &[(u8, Value)]) -> Vec<Value> {
        let mut values = Vec::new();
        let holders = self.ceremony().holders();
        for (index, _) in commitments {
            let commitments = commitments.to_vec();
            let reveal = Step::Reveal { commitments };
            let now = SystemTime::UNIX_EPOCH;
            let holder = &holders[usize::from(*index)];
            let member = self.peers.iter().position(|peer| peer == holder).unwrap();
            match self.answer(member, id, reveal, now).await {
                Answer::Reveal(value) => values.push(value),
                other => panic!("{other:?}"),
            }
        }
        values
    }

    /// Keyholder 3 coordinates the session `id` for `message`. `behave` may change a
    /// keyholder's answer, or drop it.
    async fn sign(
        &mut self,
        context: &deterministic::Context,
        id: u64,
        message: xmss::Message,
        behave: impl Fn(usize, Answer) -> Option<Answer>,
    ) -> Result<xmss::Signature, SignError> {
        let job = self.job(message).await;
        let (steps, mut queue) = mpsc::unbounded_channel();
        let (answers, receiver) = mpsc::unbounded_channel();
        let send = move |peer: &PublicKey, step: &Step| {
            let _ = steps.send((peer.clone(), step.clone()));
        };
        let keyholders = async {
            while let Some((peer, step)) = queue.recv().await {
                let index = self.peers.iter().position(|other| *other == peer).unwrap();
                let answer = self.answer(index, id, step, context.current()).await;
                if let Some(answer) = behave(index, answer) {
                    let _ = answers.send((peer, answer));
                }
            }
        };
        select! {
            signature = coordinate(context, &job, send, receiver) => signature,
            _ = keyholders => unreachable!("the coordinator holds the queue"),
        }
    }
}

#[test]
fn the_keyholders_sign_and_a_second_session_gives_the_same_signature() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        // Leaf 0 signed the check of the key.
        assert_eq!(cluster.assign(MESSAGE), 1);
        assert_eq!(cluster.assign(MESSAGE), 1);
        let key = cluster.ceremony().installed().unwrap().0;

        let signature = cluster.sign(&context, 1, MESSAGE, |_, answer| Some(answer));
        let signature = signature.await.unwrap();
        assert_eq!(signature.leaf, 1);
        assert!(xmss::verify(&key, &MESSAGE, &signature));

        // The first three to commit opened the leaf, and the fourth did not search: they answer
        // the commit with their openings, and it with a commitment.
        let opened = std::cell::Cell::new(0);
        let again = cluster.sign(&context, 2, MESSAGE, |index, answer| {
            let first = matches!(answer, Answer::Opened { .. });
            assert_eq!(first, index < 3, "{index}: {answer:?}");
            opened.set(opened.get() + usize::from(first));
            Some(answer)
        });
        assert_eq!(again.await.unwrap().to_bytes(), signature.to_bytes());
        assert_eq!(opened.get(), 3);

        // Another message has the next leaf and its own randomizer.
        assert_eq!(cluster.assign(OTHER), 2);
        let other = cluster.sign(&context, 3, OTHER, |_, answer| Some(answer));
        let other = other.await.unwrap();
        assert!(xmss::verify(&key, &OTHER, &other));
        assert_ne!(other.randomizer, signature.randomizer);
    });
}

#[test]
fn three_keyholders_sign_without_the_fourth() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        cluster.assign(MESSAGE);
        let key = cluster.ceremony().installed().unwrap().0;
        let silent = |index, answer| (index != 0).then_some(answer);
        let signature = cluster.sign(&context, 1, MESSAGE, silent).await.unwrap();
        assert!(xmss::verify(&key, &MESSAGE, &signature));

        // Two keyholders are not enough.
        cluster.assign(OTHER);
        let two = cluster.sign(&context, 2, OTHER, |index, answer| {
            (index > 1).then_some(answer)
        });
        let Err(SignError::Incomplete { step, got, .. }) = two.await else {
            panic!("signed with two keyholders");
        };
        assert_eq!((step, got), ("committed", 2));
    });
}

/// A keyholder that has not applied the block that gives the leaf when the coordinator asks, as
/// a follower often has not, is asked again soon. With another keyholder silent the signature
/// needs it, and does not wait for the coordinator's next round of requests.
#[test]
fn a_keyholder_a_moment_behind_is_asked_again_soon() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        cluster.assign(MESSAGE);
        let key = cluster.ceremony().installed().unwrap().0;
        let asked = std::cell::Cell::new(0);
        let started = context.current();
        let signature = cluster.sign(&context, 1, MESSAGE, |index, answer| match index {
            0 => None,
            // Twice behind, then there.
            1 if asked.replace(asked.get() + 1) < 2 => Some(Answer::Refused(Refusal::NotAssigned)),
            _ => Some(answer),
        });
        assert!(xmss::verify(&key, &MESSAGE, &signature.await.unwrap()));
        let took = context.current().duration_since(started).unwrap();
        assert!(
            asked.get() >= 3 && took < super::RETRY + super::GRACE,
            "{took:?}"
        );
    });
}

#[test]
fn a_wrong_opening_is_passed_by_while_another_quorum_answers() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        cluster.assign(MESSAGE);
        let key = cluster.ceremony().installed().unwrap().0;
        let wrong = |index, mut answer| {
            if let (1, Answer::Opened { openings, .. }) = (index, &mut answer) {
                openings.iter_mut().for_each(|opening| opening[0][0] ^= 1);
            }
            Some(answer)
        };
        let signature = cluster.sign(&context, 1, MESSAGE, wrong).await.unwrap();
        assert!(xmss::verify(&key, &MESSAGE, &signature));

        // With three keyholders in the session there is no other quorum: the leaf is lost.
        cluster.assign(OTHER);
        let lost = cluster.sign(&context, 2, OTHER, |index, answer| {
            (index != 0).then(|| wrong(index, answer)).flatten()
        });
        let Err(SignError::Incomplete { step, got, .. }) = lost.await else {
            panic!("signed with a wrong opening");
        };
        assert_eq!((step, got), ("gave openings that combine", 3));
    });
}

#[test]
fn a_spare_opens_for_a_keyholder_of_the_quorum_that_is_silent() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        cluster.assign(MESSAGE);
        let key = cluster.ceremony().installed().unwrap().0;
        // Keyholder 0 commits first and reveals, then does not open: after `SPARES_AFTER` the
        // fourth, revealed already, opens under the same randomizer.
        let started = context.current();
        let signature = cluster.sign(&context, 1, MESSAGE, |index, answer| {
            (index != 0 || !matches!(answer, Answer::Opened { .. })).then_some(answer)
        });
        assert!(xmss::verify(&key, &MESSAGE, &signature.await.unwrap()));
        let took = context.current().duration_since(started).unwrap();
        assert!(took >= super::SPARES_AFTER, "{took:?}");
    });
}

/// Five of seven: each keyholder gives its openings for the 15 quorums it is in, and the
/// coordinator combines one of the 21 whose keyholders all answered.
#[test]
fn five_of_seven_sign_with_two_silent_and_past_a_wrong_opening() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::five_of_seven(&context).await;
        let key = cluster.ceremony().installed().unwrap().0;
        let message = |byte| [byte; xmss::MESSAGE_LEN];
        let mut sessions = 0;
        let mut sign =
            async |cluster: &mut Cluster, byte, behave: fn(usize, Answer) -> Option<Answer>| {
                sessions += 1;
                cluster.assign(message(byte));
                cluster
                    .sign(&context, sessions, message(byte), behave)
                    .await
            };

        let all = sign(&mut cluster, 1, |_, answer| {
            if let Answer::Opened { openings, .. } = &answer {
                assert_eq!(openings.len(), 15);
            }
            Some(answer)
        });
        assert!(xmss::verify(&key, &message(1), &all.await.unwrap()));

        // Two are silent: the other five are one quorum.
        let five = sign(&mut cluster, 2, |index, answer| {
            (index > 1).then_some(answer)
        });
        assert!(xmss::verify(&key, &message(2), &five.await.unwrap()));

        // One of seven gives wrong openings: a quorum without it signs.
        let wrong = sign(&mut cluster, 3, |index, mut answer| {
            if let (2, Answer::Opened { openings, .. }) = (index, &mut answer) {
                openings.iter_mut().for_each(|opening| opening[0][0] ^= 1);
            }
            Some(answer)
        });
        assert!(xmss::verify(&key, &message(3), &wrong.await.unwrap()));

        // Three are silent: four are not enough.
        let four = sign(&mut cluster, 4, |index, answer| {
            (index > 2).then_some(answer)
        });
        let Err(SignError::Incomplete {
            step, got, needed, ..
        }) = four.await
        else {
            panic!("signed with four keyholders");
        };
        assert_eq!((step, got, needed), ("committed", 4, 5));
    });
}

#[test]
fn a_keyholder_reveals_once_per_session_and_a_few_times_per_leaf() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        let leaf = cluster.assign(MESSAGE);
        let key = cluster.ceremony().installed().unwrap().0;
        let now = SystemTime::UNIX_EPOCH;
        let reveal = |commitments: &[(u8, Value)]| Step::Reveal {
            commitments: commitments.to_vec(),
        };

        let commitments = cluster.commitments(1, MESSAGE, &[0, 1, 2]).await;
        // The commit again: the same commitment.
        assert_eq!(
            cluster.commitments(1, MESSAGE, &[0]).await,
            commitments[..1]
        );

        // Too few commitments, another keyholder's in place of its own, and out of order.
        let mut others = commitments.clone();
        others[0].1 = commitments[1].1;
        let mut unordered = commitments.clone();
        unordered.swap(1, 2);
        for bad in [&commitments[..2], &others, &unordered] {
            let refused = cluster.answer(0, 1, reveal(bad), now).await;
            assert_eq!(refused, Answer::Refused(Refusal::Commitments));
        }
        let unknown = cluster.answer(0, 77, reveal(&commitments), now).await;
        assert_eq!(unknown, Answer::Refused(Refusal::Session));

        let values = cluster.reveals(1, &commitments).await;
        for ((index, committed), value) in commitments.iter().zip(&values) {
            assert_eq!(commitment(&key, leaf, &MESSAGE, *index, value), *committed);
        }
        // The same set again: the same value. Another set: nothing.
        assert_eq!(cluster.reveals(1, &commitments).await, values);
        let mut another = commitments.clone();
        another[1].1[0] ^= 1;
        let refused = cluster.answer(0, 1, reveal(&another), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Session));

        // A value that was not committed opens nothing.
        let mut reveals = values.clone();
        reveals[1][0] ^= 1;
        let refused = cluster.answer(0, 1, Step::Open { reveals }, now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Reveals));

        // Sessions that stop after the reveals: the keyholder gives MAX_REVEALS for the leaf.
        for id in 2..=u64::from(MAX_REVEALS) {
            let commitments = cluster.commitments(id, MESSAGE, &[0, 1, 2]).await;
            cluster.reveals(id, &commitments).await;
        }
        let commitments = cluster.commitments(9, MESSAGE, &[0, 1, 2]).await;
        let refused = cluster.answer(0, 9, reveal(&commitments), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Limit));
        // The first session still opens.
        let reveals = values;
        let opened = cluster.answer(0, 1, Step::Open { reveals }, now).await;
        assert!(matches!(opened, Answer::Opened { .. }));
    });
}

#[test]
fn a_keyholder_opens_one_randomizer_at_a_leaf() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        cluster.assign(MESSAGE);
        let now = SystemTime::UNIX_EPOCH;
        let mut sessions = Vec::new();
        for id in [1, 2] {
            let commitments = cluster.commitments(id, MESSAGE, &[0, 1, 2]).await;
            sessions.push(cluster.reveals(id, &commitments).await);
        }
        let [first, second] = sessions.try_into().unwrap();
        let opened = cluster.answer(0, 1, Step::Open { reveals: first }, now);
        let opened = opened.await;
        assert!(matches!(opened, Answer::Opened { .. }));
        // The other session's values give another randomizer.
        let refused = cluster.answer(0, 2, Step::Open { reveals: second }, now);
        assert_eq!(refused.await, Answer::Refused(Refusal::Used));

        // A new session gets what the keyholder opened, and no commitment.
        let ceremony = cluster.config.id.clone();
        let message = MESSAGE;
        let commit = Step::Commit { ceremony, message };
        assert_eq!(cluster.answer(0, 3, commit, now).await, opened);
        // Another message at the leaf (the state never gives one): refused.
        let ceremony = cluster.ceremony();
        let at = (&cluster.peers[3], 4);
        let rng = &mut cluster.rng;
        let other = cluster.holders[0].commit(at, &ceremony, (1, &OTHER), now, rng);
        assert_eq!(other.await, Answer::Refused(Refusal::Used));
    });
}

/// The storage is put back under a running keyholder while a second session of the leaf is open:
/// its record of openings is free again, and this process still knows what it opened (the trace
/// of `formal/quint/leaves.qnt`, `diskBackBefore`).
#[test]
fn a_keyholder_whose_record_is_put_back_opens_no_second_randomizer() {
    deterministic::Runner::default().start(|context| async move {
        let mut cluster = Cluster::new(&context).await;
        let leaf = cluster.assign(MESSAGE);
        let now = SystemTime::UNIX_EPOCH;
        let mut sessions = Vec::new();
        for id in [1, 2] {
            let commitments = cluster.commitments(id, MESSAGE, &[0, 1, 2]).await;
            sessions.push(cluster.reveals(id, &commitments).await);
        }
        let [first, second] = sessions.try_into().unwrap();
        let opened = cluster.answer(0, 1, Step::Open { reveals: first }, now);
        assert!(matches!(opened.await, Answer::Opened { .. }));

        let keyholder = cluster.holders[0].keyholders.get_mut(&cluster.config.id);
        keyholder.unwrap().1.put_back(leaf).await;
        let refused = cluster.answer(0, 2, Step::Open { reveals: second }, now);
        assert_eq!(refused.await, Answer::Refused(Refusal::Used));
    });
}

#[test]
fn the_messages_survive_the_wire() {
    let steps = [
        Step::Commit {
            ceremony: CeremonyId::new("approved.pq-1").unwrap(),
            message: MESSAGE,
        },
        Step::Reveal {
            commitments: vec![(0, [1; 32]), (2, [2; 32]), (3, [3; 32])],
        },
        Step::Open {
            reveals: vec![[4; 32]; 3],
        },
    ];
    for step in steps {
        let message = wire::Message::Sign { id: 7, step };
        assert_eq!(wire::Message::decode(message.encode()).unwrap(), message);
    }
    let answers = [
        Answer::Commitment([5; 32]),
        Answer::Reveal([6; 32]),
        Answer::Opened {
            randomizer: [7; xmss::N],
            openings: vec![[[8; xmss::N]; xmss::V]; 3],
        },
        Answer::Refused(Refusal::Checks),
    ];
    for answer in answers {
        let message = wire::Message::Signed { id: 7, answer };
        assert_eq!(wire::Message::decode(message.encode()).unwrap(), message);
    }
    for (tag, refusal) in REFUSALS.into_iter().enumerate() {
        assert_eq!(refusal as usize, tag);
    }
}

// A share that changes hands.

/// The bytes of a leaf in a keyholder's record of openings.
const OPENED_LEN: u64 = keyholder::RECORD_LEN as u64;

fn pass(_: usize, answer: Answer) -> Option<Answer> {
    Some(answer)
}

#[test]
fn a_new_keyholder_signs_from_its_first_leaf_and_the_old_one_no_more() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "since", state::tests::four(), 1).await;
        let mut cluster = Cluster::over(&mut net);
        let key = cluster.ceremony().installed().unwrap().0;
        let now = SystemTime::UNIX_EPOCH;
        let commit = |message| Step::Commit {
            ceremony: CeremonyId::new("approved.pq-1").unwrap(),
            message,
        };

        // A message has its leaf before E takes the share of D; another one after.
        assert_eq!(cluster.assign(MESSAGE), 1);
        cluster.replaced(&mut net, 3, 4, &[0, 1, 2]).await;
        assert_eq!(cluster.ceremony().since(3), 2);
        assert_eq!(cluster.assign(OTHER), 2);

        // E refuses the leaf from before it came, and D holds nothing: the others sign it. D
        // coordinates: it has the public file and `cpk` still.
        let refused = cluster.answer(4, 1, commit(MESSAGE), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Before));
        let refused = cluster.answer(3, 1, commit(MESSAGE), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::NoShare));
        let signature = cluster.sign(&context, 1, MESSAGE, pass).await.unwrap();
        assert!(xmss::verify(&key, &MESSAGE, &signature));
        assert_eq!(cluster.record_len(&context, 4).await, OPENED_LEN);

        // The leaf after it: the coordinator asks E, and with C silent E signs.
        let without_c = |node: usize, answer| (node != 2).then_some(answer);
        let signature = cluster.sign(&context, 2, OTHER, without_c).await.unwrap();
        assert!(xmss::verify(&key, &OTHER, &signature));
        assert_eq!(signature.leaf, 2);
        assert_eq!(cluster.record_len(&context, 4).await, 3 * OPENED_LEN);
        // D opened nothing through it all.
        assert_eq!(cluster.record_len(&context, 3).await, OPENED_LEN);
    });
}

/// The node that is replaced sees the change between each two steps of a session it is in. It
/// plays D at one point, then the node that took its share at the next, and so on.
#[test]
fn a_replaced_node_ends_its_sessions_wherever_they_are() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "ends", state::tests::four(), 3).await;
        let mut cluster = Cluster::over(&mut net);
        let now = SystemTime::UNIX_EPOCH;
        let coordinator = cluster.peers[3].clone();
        assert_eq!(cluster.assign(MESSAGE), 1);

        // After its commitment, while its own checks of the leaf run: when they end, the
        // coordinator gets a refusal, not the commitment. Nothing answers for the session.
        let commitments = cluster.commitments(1, MESSAGE, &[0, 1, 3]).await;
        cluster.replaced(&mut net, 3, 4, &[0, 1, 2]).await;
        cluster.seen();
        let at = (&coordinator, 1);
        let commitment = Answer::Commitment(commitments[2].1);
        let refused = cluster.holders[3].reserved(at, commitment.clone(), None);
        assert_eq!(refused, Answer::Refused(Refusal::Session));
        let reveal = Step::Reveal {
            commitments: commitments.clone(),
        };
        let refused = cluster.answer(3, 1, reveal.clone(), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Session));
        assert!(cluster.holders[3].keyholders.is_empty());
        // A helper's session goes on, and its checks' answer is its commitment.
        let commitment = Answer::Commitment(commitments[0].1);
        let kept = cluster.holders[0].reserved(at, commitment.clone(), None);
        assert_eq!(kept, commitment);
        assert!(matches!(
            cluster.answer(0, 1, reveal, now).await,
            Answer::Reveal(_)
        ));

        // After its reveal: it does not search, and opens nothing.
        assert_eq!(cluster.assign(OTHER), 2);
        let commitments = cluster.commitments(2, OTHER, &[0, 1, 4]).await;
        let reveals = cluster.reveals(2, &commitments).await;
        cluster.replaced(&mut net, 3, 5, &[0, 1, 2]).await;
        cluster.seen();
        let open = Step::Open {
            reveals: reveals.clone(),
        };
        let refused = cluster.answer(4, 2, open.clone(), now).await;
        assert_eq!(refused, Answer::Refused(Refusal::Session));
        assert_eq!(cluster.record_len(&context, 4).await, OPENED_LEN);
        // The helpers of the session open the leaf: it was theirs before the change.
        for helper in [0, 1] {
            let opened = cluster.answer(helper, 2, open.clone(), now).await;
            assert!(matches!(opened, Answer::Opened { .. }), "{opened:?}");
        }

        // While its search runs, and while the anchor binds the leaf: what comes back finds no
        // session, and the leaf's record stays free.
        let third: xmss::Message = [0x44; xmss::MESSAGE_LEN];
        assert_eq!(cluster.assign(third), 3);
        let commitments = cluster.commitments(3, third, &[0, 1, 5]).await;
        let reveals = cluster.reveals(3, &commitments).await;
        let at = (&coordinator, 3);
        let search = cluster.holders[5].prepare(at, &reveals).unwrap();
        cluster.replaced(&mut net, 3, 6, &[0, 1, 2]).await;
        cluster.seen();
        let found = search.run();
        assert!(cluster.holders[5].binding(at, &found.unwrap()).is_none());
        let refused = cluster.holders[5].finish(at, found).await;
        assert_eq!(refused, Answer::Refused(Refusal::Session));
        assert_eq!(cluster.record_len(&context, 5).await, OPENED_LEN);

        // A node that has not been told yet finds out at the next session it is asked for.
        let fourth: xmss::Message = [0x45; xmss::MESSAGE_LEN];
        assert_eq!(cluster.assign(fourth), 4);
        cluster.commitments(4, fourth, &[6]).await;
        cluster.replaced(&mut net, 3, 4, &[0, 1, 2]).await;
        let ceremony = cluster.config.id.clone();
        let fifth: xmss::Message = [0x46; xmss::MESSAGE_LEN];
        assert_eq!(cluster.assign(fifth), 5);
        let commit = Step::Commit {
            ceremony,
            message: fifth,
        };
        let refused = cluster.answer(6, 5, commit, now).await;
        assert_eq!(refused, Answer::Refused(Refusal::NoShare));
        assert!(cluster.holders[6].sessions.is_empty());
    });
}

/// 5 of 7, F and G lost. X takes the share of F and signs; then Y takes the share of G with X a
/// helper, which makes the mask keys of the pair.
#[test]
fn a_helper_signs_with_the_mask_keys_it_made_and_its_record_is_whole() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "pair", state::tests::seven(), 2).await;
        net.served.down.extend([5, 6]);
        let mut cluster = Cluster::over(&mut net);
        let key = cluster.ceremony().installed().unwrap().0;
        cluster.replaced(&mut net, 5, 7, &[0, 1, 2, 3, 4]).await;
        cluster.seen();

        // X signs with four of the first five: its keyholder is in memory, with its record.
        assert_eq!(cluster.assign(MESSAGE), 1);
        let silent = |out: [usize; 3]| move |node, answer| (!out.contains(&node)).then_some(answer);
        let signature = cluster.sign(&context, 1, MESSAGE, silent([4, 5, 6]));
        assert!(xmss::verify(&key, &MESSAGE, &signature.await.unwrap()));
        assert_eq!(cluster.record_len(&context, 7).await, 2 * OPENED_LEN);

        // Y comes. X is told nothing: at the next session it reads its share again, with the
        // new mask keys, into the keyholder it has. The one quorum of those that answer has
        // both X and Y.
        cluster.replaced(&mut net, 6, 8, &[0, 1, 2, 3, 4, 5]).await;
        assert_eq!(cluster.assign(OTHER), 2);
        let signature = cluster.sign(&context, 2, OTHER, silent([3, 4, 6]));
        assert!(xmss::verify(&key, &OTHER, &signature.await.unwrap()));

        // The record was not opened a second time and not cut: it has both leaves.
        assert_eq!(cluster.record_len(&context, 7).await, 3 * OPENED_LEN);
        let (_, keyholder) = &cluster.holders[7].keyholders[&cluster.config.id];
        for (leaf, message) in [(1, MESSAGE), (2, OTHER)] {
            assert!(keyholder.opened(leaf, &message).await.unwrap().is_some());
        }
    });
}

//! Unit tests of `crate::pq::signing`: a child module of it (`#[path]` in `src/pq/signing.rs`),
//! so private items are in scope.

use super::*;
use crate::pq::{
    node::tests::{nodes, run},
    state::{self, Command, Progress, State},
};
use commonware_codec::DecodeExt as _;
use commonware_runtime::{Runner as _, deterministic};
use rand::{SeedableRng as _, rngs::StdRng};

const MESSAGE: xmss::Message = [0x42; xmss::MESSAGE_LEN];
const OTHER: xmss::Message = [0x43; xmss::MESSAGE_LEN];

/// The keyholders of an installed 3-of-4 key of eight leaves, by share index, and the state.
struct Cluster {
    holders: Vec<Holder<deterministic::Context>>,
    peers: Vec<PublicKey>,
    state: State,
    config: state::Config,
    rng: StdRng,
}

impl Cluster {
    async fn new(context: &deterministic::Context) -> Self {
        let (mut nodes, mut config) = nodes(context, None);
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
            participants: self.peers.clone(),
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
            match self
                .answer(*member, id, commit, SystemTime::UNIX_EPOCH)
                .await
            {
                Answer::Commitment(commitment) => commitments.push((*member as u8, commitment)),
                other => panic!("{other:?}"),
            }
        }
        commitments
    }

    /// The values of the keyholders of `commitments` in the session `id`.
    async fn reveals(&mut self, id: u64, commitments: &[(u8, Value)]) -> Vec<Value> {
        let mut values = Vec::new();
        for (member, _) in commitments {
            let commitments = commitments.to_vec();
            let reveal = Step::Reveal { commitments };
            let now = SystemTime::UNIX_EPOCH;
            match self.answer(usize::from(*member), id, reveal, now).await {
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

        // Every keyholder opened the leaf: it answers the commit with its openings.
        let again = cluster.sign(&context, 2, MESSAGE, |_, answer| {
            assert!(matches!(answer, Answer::Opened { .. }));
            Some(answer)
        });
        assert_eq!(again.await.unwrap().to_bytes(), signature.to_bytes());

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

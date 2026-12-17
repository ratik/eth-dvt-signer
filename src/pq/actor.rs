//! Runs this node's side of every leanXMSS dealer ceremony (`node`): it learns about ceremonies
//! from the executor (committed state only), submits this node's commands through consensus, and
//! reads the dealer's files from it, and serves its own, over the leanXMSS p2p channel (`wire`).
//!
//! One step runs at a time: a keyholder that fetches a key, and a dealer that makes one, do
//! nothing else here until it is done. This actor signs nothing.

use super::{
    node::{Error, File, Node, PIECE, Source, Trust},
    signing,
    state::{Ceremony, Command},
    wire,
};
use crate::{anchor::AnchorStore, attestation::Attester, dkg::CeremonyId, executor, vault::Cipher};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_macros::select;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Handle, Spawner, Storage};
use commonware_utils::channel::{mpsc, oneshot};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::{debug, info, warn};

/// The leanXMSS p2p channel. The consensus epochs' channels count up from a small number
/// (`engine::consensus_channels`) and never get here.
pub const CHANNEL: u64 = u64::MAX - 1;

/// How long a read waits for its response.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// A command missing from the committed state after this many blocks is submitted again.
const RESUBMIT_BLOCKS: u64 = 8;

// A few of these per block: boxing the ceremony would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// A ceremony changed in the committed state.
    Ceremony(Ceremony),
    /// A block was applied.
    Tick,
    /// A peer reads a file (`wire::Message::Request`).
    Request {
        from: PublicKey,
        id: u64,
        ceremony: CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    },
}

/// The reads that wait for a response: `(the peer asked, where its answer goes)` by request id.
type Waiting = HashMap<u64, (PublicKey, oneshot::Sender<Option<Vec<u8>>>)>;

/// Routes responses to the reads that wait for them.
#[derive(Clone, Default)]
struct Pending(Arc<Mutex<(u64, Waiting)>>);

impl Pending {
    fn register(&self, peer: PublicKey) -> (u64, oneshot::Receiver<Option<Vec<u8>>>) {
        let (sender, receiver) = oneshot::channel();
        let mut pending = self.0.lock().expect("not poisoned");
        pending.0 += 1;
        let id = pending.0;
        pending.1.insert(id, (peer, sender));
        (id, receiver)
    }

    /// Gives `bytes` to the read `id`, if `from` is the peer it asked.
    fn answer(&self, from: &PublicKey, id: u64, bytes: Option<Vec<u8>>) {
        let mut pending = self.0.lock().expect("not poisoned");
        if pending.1.get(&id).is_some_and(|(peer, _)| peer == from)
            && let Some((_, sender)) = pending.1.remove(&id)
        {
            let _ = sender.send(bytes);
        }
    }

    fn forget(&self, id: u64) {
        self.0.lock().expect("not poisoned").1.remove(&id);
    }
}

/// The files of `peer`, read over the channel.
struct Remote<'a, C, S> {
    clock: &'a C,
    sender: &'a Mutex<S>,
    pending: &'a Pending,
    peer: &'a PublicKey,
}

impl<C: Clock, S: Sender<PublicKey = PublicKey>> Source for Remote<'_, C, S> {
    async fn read(
        &self,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        let (id, response) = self.pending.register(self.peer.clone());
        let request = wire::Message::Request {
            id,
            ceremony: ceremony.clone(),
            file,
            offset,
            len,
        };
        self.sender.lock().expect("not poisoned").send(
            Recipients::One(self.peer.clone()),
            request.encode(),
            false,
        );
        select! {
            response = response => response.ok().flatten(),
            _ = self.clock.sleep(READ_TIMEOUT) => {
                self.pending.forget(id);
                None
            },
        }
    }
}

pub struct Actor<E: Storage + Spawner + Clock, S> {
    node: Node<E>,
    mailbox: mpsc::UnboundedReceiver<Message>,
    executor: executor::Client,
    sender: Mutex<S>,
    pending: Pending,
    /// The ceremonies that have not installed a key, as committed.
    open: BTreeMap<CeremonyId, Ceremony>,
    /// The last command submitted for a ceremony, and the tick it was submitted at.
    submitted: BTreeMap<CeremonyId, (Command, u64)>,
    /// Ceremonies this node cannot finish.
    failed: BTreeSet<CeremonyId>,
    ticks: u64,
    /// Whether this node may take part: it has an anchor to bind the key's leaves.
    anchored: bool,
}

impl<E: Storage + Spawner + Clock, S: Sender<PublicKey = PublicKey>> Actor<E, S> {
    async fn run(mut self, clock: impl Clock, mut rng: impl CryptoRng) {
        while let Some(message) = self.mailbox.recv().await {
            match message {
                Message::Ceremony(ceremony) => {
                    let id = ceremony.config.id.clone();
                    if ceremony.failed() {
                        if self.open.remove(&id).is_some() {
                            warn!(ceremony = %id, "leanXMSS ceremony failed: a quorum's signature does not verify");
                        }
                        self.submitted.remove(&id);
                        continue;
                    }
                    if let Some((key, _)) = ceremony.installed() {
                        if self.open.remove(&id).is_some() {
                            let key = hex::encode(key.to_bytes());
                            info!(ceremony = %id, key, "leanXMSS key installed");
                        }
                        self.submitted.remove(&id);
                        continue;
                    }
                    self.open.insert(id.clone(), ceremony);
                    self.step(&id, &clock, &mut rng).await;
                }
                Message::Tick => {
                    self.ticks += 1;
                    for id in self.open.keys().cloned().collect::<Vec<_>>() {
                        self.step(&id, &clock, &mut rng).await;
                    }
                }
                Message::Request {
                    from,
                    id,
                    ceremony,
                    file,
                    offset,
                    len,
                } => {
                    let bytes = self
                        .node
                        .read(&ceremony, file, offset, len.min(PIECE))
                        .await;
                    let response = wire::Message::Response { id, bytes };
                    self.sender.lock().expect("not poisoned").send(
                        Recipients::One(from),
                        response.encode(),
                        false,
                    );
                }
            }
        }
    }

    /// Does this node's next step of the ceremony `id`, if it has one.
    async fn step(&mut self, id: &CeremonyId, clock: &impl Clock, rng: &mut impl CryptoRng) {
        let Some(ceremony) = self.open.get(id) else {
            return;
        };
        if self.failed.contains(id) {
            return;
        }
        if !self.anchored {
            warn!(ceremony = %id, "leanXMSS ceremony: this node cannot finish it: a leanXMSS key needs the anchor (--anchor)");
            self.failed.insert(id.clone());
            return;
        }
        let dealer = Remote {
            clock,
            sender: &self.sender,
            pending: &self.pending,
            peer: &ceremony.config.dealer,
        };
        match self.node.advance(ceremony, &dealer, rng).await {
            Ok(None) => {}
            Ok(Some(command)) => {
                let waits = self.submitted.get(id).is_some_and(|(last, at)| {
                    *last == command && self.ticks - at < RESUBMIT_BLOCKS
                });
                if waits {
                    return;
                }
                debug!(ceremony = %id, ?command, "submitting a leanXMSS ceremony command");
                let _ = self.executor.submit_pq(command.clone(), None);
                self.submitted.insert(id.clone(), (command, self.ticks));
            }
            // The dealer may still be making the key: the next block tries again.
            Err(error @ (Error::Missing(_) | Error::TimedOut(_) | Error::Storage(_))) => {
                debug!(ceremony = %id, %error, "leanXMSS ceremony: not yet");
            }
            Err(error) => {
                warn!(ceremony = %id, %error, "leanXMSS ceremony: this node cannot finish it");
                self.failed.insert(id.clone());
            }
        }
    }
}

/// Starts this node's leanXMSS actor on `channel`, the `(sender, receiver)` of [`CHANNEL`]: it
/// keeps its files in the partition `<prefix>-pq`. `attestation` is the node's attester, for the
/// manifests it deals, and its policy for other dealers (`Node::attested`).
///
/// With it starts the node's signing actor (`signing`), which reads the same files; the client
/// asks it for signatures. `keyholder` is the node's BLS keyholder actor, which writes its
/// anchor records; `anchor` is where the signing actor binds each leaf before it opens it. A node
/// without an anchor takes part in no ceremony: its key could be forged by f + 1 nodes.
pub fn start<E, S, R>(
    context: E,
    prefix: &str,
    signer: PrivateKey,
    cipher: Option<Cipher>,
    attestation: (Option<Arc<Attester>>, Option<Trust>),
    (executor, keyholder, anchor): (
        executor::Client,
        Option<crate::dkg::actor::Client>,
        Option<Arc<AnchorStore>>,
    ),
    channel: (S, R),
) -> (Vec<Handle<()>>, signing::Client)
where
    E: Storage + Clock + Spawner + CryptoRng,
    S: Sender<PublicKey = PublicKey> + Clone,
    R: Receiver<PublicKey = PublicKey>,
{
    let (sender, mut receiver) = channel;
    let files = |context: E| {
        Node::new(
            context,
            format!("{prefix}-pq"),
            signer.clone(),
            cipher.clone(),
        )
    };
    let (signing_handle, signing, answers) = signing::start(
        context.child("signing"),
        files(context.child("signing_files")),
        signer.public_key(),
        executor.clone(),
        keyholder,
        anchor.clone(),
        sender.clone(),
    );
    let steps = signing.clone();
    let (actor, mailbox) = mpsc::unbounded_channel();
    let pending = Pending::default();
    // The executor sends every ceremony of the state now, and each change after.
    let _ = executor.watch_pq(actor.clone());
    let node = files(context.child("files")).attested(attestation.0, attestation.1);
    let actor_handle = context.child("actor").spawn({
        let actor = Actor {
            node,
            mailbox,
            executor,
            sender: Mutex::new(sender),
            pending: pending.clone(),
            open: BTreeMap::new(),
            submitted: BTreeMap::new(),
            failed: BTreeSet::new(),
            ticks: 0,
            anchored: anchor.is_some() || crate::hooks::pq_without_anchor(),
        };
        move |context| {
            let clock = context.child("clock");
            actor.run(clock, context)
        }
    });
    let receiver_handle = context.child("receiver").spawn(move |_| async move {
        while let Ok((from, bytes)) = receiver.recv().await {
            match wire::Message::decode(bytes) {
                Ok(wire::Message::Request {
                    id,
                    ceremony,
                    file,
                    offset,
                    len,
                }) => {
                    let request = Message::Request {
                        from,
                        id,
                        ceremony,
                        file,
                        offset,
                        len,
                    };
                    if actor.send(request).is_err() {
                        return;
                    }
                }
                Ok(wire::Message::Response { id, bytes }) => pending.answer(&from, id, bytes),
                Ok(wire::Message::Sign { id, step }) => {
                    if steps
                        .send(signing::Message::Step { from, id, step })
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(wire::Message::Signed { id, answer }) => answers.dispatch(from, id, answer),
                Err(err) => warn!(peer = ?from, ?err, "invalid leanXMSS message"),
            }
        }
    });
    let handles = vec![actor_handle, receiver_handle, signing_handle];
    (handles, signing::Client::new(signing))
}

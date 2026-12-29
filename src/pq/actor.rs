//! Runs this node's side of every leanXMSS dealer ceremony, and of every replacement of a
//! keyholder of an installed key (`node`): it learns about ceremonies from the executor
//! (committed state only), submits this node's commands through consensus, and reads other
//! nodes' files, and serves its own, over the leanXMSS p2p channel (`wire`).
//!
//! A ceremony is held until its key is installed, and held again while an attempt of a
//! replacement is open. At every change of an installed key the node erases the files of the key
//! that are no longer in use (`Node::tidy`).
//!
//! One step runs at a time: a keyholder that fetches a key, and a dealer that makes one, do
//! nothing else here until it is done. Peers' reads of this node's files do not wait for it: the
//! receiver serves them, so two nodes that fetch from each other do not each wait for the other's
//! step. This actor signs nothing.

use super::{
    node::{Error, File, Node, PIECE, Source, Trust},
    signing,
    state::{Ceremony, Command, Replace},
    wire,
};
use crate::{
    anchor::AnchorStore,
    attestation::Attester,
    dkg::{CeremonyId, approval::Approvals},
    executor,
    vault::Cipher,
};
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
    /// Development: whether `peer` answers a read of the ceremony's public file on the channel,
    /// and whether it has the file.
    #[cfg(feature = "dev-api")]
    Read {
        ceremony: CeremonyId,
        peer: PublicKey,
        response: oneshot::Sender<Option<bool>>,
    },
    /// Development: fetch the public file and `cpk` of `ceremony` from `peer`, check them
    /// against its manifest and store them. For a node that has neither.
    #[cfg(feature = "dev-api")]
    Fetch {
        ceremony: Ceremony,
        peer: PublicKey,
        response: oneshot::Sender<Result<(), String>>,
    },
}

/// What stopped this node at its last step of a ceremony, or of an attempt of a replacement of
/// one of its keyholders: whether it tries again at a later block, and why. For the API
/// (`GET /pq/status`), which says it beside the committed state. A step that met nothing leaves
/// no note.
#[derive(Clone, Debug, Default)]
pub struct Notes(Arc<Mutex<BTreeMap<CeremonyId, (bool, String)>>>);

impl Notes {
    pub fn of(&self, id: &CeremonyId) -> Option<(bool, String)> {
        self.0.lock().expect("not poisoned").get(id).cloned()
    }

    /// Keeps the note of the ceremony `id`. Whether it is another than the one before.
    fn keep(&self, id: &CeremonyId, again: bool, why: String) -> bool {
        let note = (again, why);
        let mut notes = self.0.lock().expect("not poisoned");
        let new = notes.get(id) != Some(&note);
        notes.insert(id.clone(), note);
        new
    }

    fn clear(&self, id: &CeremonyId) {
        self.0.lock().expect("not poisoned").remove(id);
    }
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

/// The files of other nodes, read over the channel.
struct Remote<'a, C, S> {
    clock: &'a C,
    sender: &'a Mutex<S>,
    pending: &'a Pending,
}

impl<C: Clock, S: Sender<PublicKey = PublicKey>> Remote<'_, C, S> {
    /// One read from `peer`: `None` if it did not answer in time, `Some(None)` if it answered
    /// that it has no such bytes.
    async fn ask(
        &self,
        peer: &PublicKey,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Option<Vec<u8>>> {
        let (id, response) = self.pending.register(peer.clone());
        let request = wire::Message::Request {
            id,
            ceremony: ceremony.clone(),
            file,
            offset,
            len,
        };
        self.sender.lock().expect("not poisoned").send(
            Recipients::One(peer.clone()),
            request.encode(),
            false,
        );
        select! {
            response = response => response.ok(),
            _ = self.clock.sleep(READ_TIMEOUT) => {
                self.pending.forget(id);
                None
            },
        }
    }
}

impl<C: Clock, S: Sender<PublicKey = PublicKey>> Source for Remote<'_, C, S> {
    async fn read(
        &self,
        peer: &PublicKey,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        self.ask(peer, ceremony, file, offset, len).await.flatten()
    }
}

pub struct Actor<E: Storage + Spawner + Clock, S> {
    node: Node<E>,
    mailbox: mpsc::UnboundedReceiver<Message>,
    executor: executor::Client,
    sender: Mutex<S>,
    pending: Pending,
    view: View,
    /// The last command submitted for a ceremony, and the tick it was submitted at.
    submitted: BTreeMap<CeremonyId, (Command, u64)>,
    /// What this node cannot finish: a ceremony (`None`), or the attempt of this replacement of
    /// a keyholder of its key. The next attempt is another one.
    failed: BTreeMap<CeremonyId, Option<Replace>>,
    /// What stopped this node at its last step of each ceremony: the API shows it, and a
    /// helper's wait is logged once, not at every block.
    notes: Notes,
    /// The installed keys that changed in the state since their files were last tidied, and
    /// those whose files could not be tidied: whether that was logged.
    changed: BTreeMap<CeremonyId, (Ceremony, bool)>,
    /// The node's signing actor, which holds its shares in memory.
    signing: mpsc::UnboundedSender<signing::Message>,
    /// Whether this node may take part: it has an anchor to bind the key's leaves.
    anchored: bool,
    /// Development: the reads from a peer that were asked for.
    #[cfg(feature = "dev-api")]
    asked: Vec<Message>,
}

/// The open ceremonies as the actor read them from its mailbox, and which have a step due.
#[derive(Default)]
struct View {
    /// The ceremonies that have not installed a key, and those whose key has an open attempt of
    /// a replacement, as committed.
    open: BTreeMap<CeremonyId, Ceremony>,
    /// The blocks applied.
    ticks: u64,
    /// Each ceremony once, however many blocks and changes came since its last step.
    due: BTreeSet<CeremonyId>,
}

impl View {
    /// Reads `message`; returns the ceremony it closes, if any: it failed, or its key is
    /// installed and has no open attempt.
    fn read(&mut self, message: Message) -> Option<CeremonyId> {
        let ceremony = match message {
            Message::Tick => {
                self.ticks += 1;
                self.due.extend(self.open.keys().cloned());
                return None;
            }
            Message::Ceremony(ceremony) => ceremony,
            #[cfg(feature = "dev-api")]
            Message::Read { .. } | Message::Fetch { .. } => return None,
        };
        let id = ceremony.config.id.clone();
        let replacing = ceremony.attempt().is_some_and(|attempt| !attempt.failed());
        if !ceremony.failed() && (ceremony.installed().is_none() || replacing) {
            self.open.insert(id.clone(), ceremony);
            self.due.insert(id);
            return None;
        }
        self.due.remove(&id);
        if let Some(before) = self.open.remove(&id) {
            match (ceremony.installed(), before.installed().is_some()) {
                (None, _) => {
                    warn!(ceremony = %id, "leanXMSS ceremony failed: a quorum's signature does not verify");
                }
                (Some((key, _)), false) => {
                    let key = hex::encode(key.to_bytes());
                    info!(ceremony = %id, key, "leanXMSS key installed");
                }
                (Some(_), true) if ceremony.attempt().is_some() => {
                    warn!(ceremony = %id, "leanXMSS replacement failed: a quorum's signature does not verify, the keyholder stays");
                }
                (Some(_), true) => {
                    let holders: Vec<_> = ceremony
                        .holders()
                        .iter()
                        .map(crate::admin::format_key)
                        .collect();
                    info!(ceremony = %id, ?holders, "leanXMSS keyholder replaced");
                }
            }
        }
        Some(id)
    }
}

impl<E: Storage + Spawner + Clock, S: Sender<PublicKey = PublicKey>> Actor<E, S> {
    async fn run(mut self, clock: impl Clock, mut rng: impl CryptoRng) {
        while let Some(message) = self.mailbox.recv().await {
            self.read(message);
            // A step can take minutes (making a key): what came meanwhile is read before the
            // next step, so each acts on the state as committed now. Stepping from an older one,
            // a node submitted again, every few blocks, commands long committed.
            let mut untidied = BTreeMap::new();
            loop {
                while let Ok(message) = self.mailbox.try_recv() {
                    self.read(message);
                }
                #[cfg(feature = "dev-api")]
                for asked in std::mem::take(&mut self.asked) {
                    self.develop(asked, &clock).await;
                }
                for (id, (ceremony, logged)) in std::mem::take(&mut self.changed) {
                    // The keyholder in memory first: a node that holds the share no more ends
                    // its sessions and drops it. Then its files go.
                    let (done, seen) = oneshot::channel();
                    let changed = signing::Message::Changed {
                        ceremony: Box::new(ceremony.clone()),
                        done,
                    };
                    if self.signing.send(changed).is_ok() {
                        let _ = seen.await;
                    }
                    match self.node.tidy(&ceremony).await {
                        Ok(()) => drop(untidied.remove(&id)),
                        Err(error) => {
                            if !logged {
                                warn!(ceremony = %id, %error, "leanXMSS key: its files could not be tidied, this node tries again");
                            }
                            untidied.insert(id, (ceremony, true));
                        }
                    }
                }
                let Some(id) = self.view.due.pop_first() else {
                    break;
                };
                self.step(&id, &clock, &mut rng).await;
            }
            // Tried again at the next message, not in this loop: the storage that failed a
            // moment ago fails again. Nothing else would try before the key changes again.
            self.changed.extend(untidied);
        }
    }

    fn read(&mut self, message: Message) {
        #[cfg(feature = "dev-api")]
        if matches!(message, Message::Read { .. } | Message::Fetch { .. }) {
            self.asked.push(message);
            return;
        }
        // A key that had no replacement has nothing to tidy.
        if let Message::Ceremony(ceremony) = &message
            && ceremony.attempts() > 0
        {
            self.changed
                .insert(ceremony.config.id.clone(), (ceremony.clone(), false));
        }
        if let Some(closed) = self.view.read(message) {
            self.submitted.remove(&closed);
            self.notes.clear(&closed);
        }
    }

    /// Development: a read from a peer, asked for through the API.
    #[cfg(feature = "dev-api")]
    async fn develop(&mut self, asked: Message, clock: &impl Clock) {
        let remote = Remote {
            clock,
            sender: &self.sender,
            pending: &self.pending,
        };
        match asked {
            Message::Read {
                ceremony,
                peer,
                response,
            } => {
                let answer = remote.ask(&peer, &ceremony, File::Public, 0, 1).await;
                let _ = response.send(answer.map(|bytes| bytes.is_some()));
            }
            Message::Fetch {
                ceremony,
                peer,
                response,
            } => {
                let id = &ceremony.config.id;
                let fetched = match ceremony.manifest() {
                    None => Err("the ceremony has no manifest".to_string()),
                    Some(_) if self.node.public_file(id).await.is_some() => {
                        Err("this node has the key's public file".to_string())
                    }
                    Some(manifest) => {
                        let fetched = self.node.fetch(manifest, &remote, &peer).await;
                        fetched.map_err(|error| error.to_string())
                    }
                };
                let _ = response.send(fetched);
            }
            Message::Ceremony(_) | Message::Tick => {}
        }
    }

    /// Does this node's next step of the ceremony `id`, if it has one.
    async fn step(&mut self, id: &CeremonyId, clock: &impl Clock, rng: &mut impl CryptoRng) {
        let Some(ceremony) = self.view.open.get(id) else {
            return;
        };
        // What a failure is of: the ceremony, or the open attempt of a replacement.
        let open = ceremony.attempt().filter(|attempt| !attempt.failed());
        let of = open.map(|attempt| attempt.replace.clone());
        if self.failed.get(id) == Some(&of) {
            return;
        }
        if !self.anchored {
            warn!(ceremony = %id, "leanXMSS ceremony: this node cannot finish it: a leanXMSS key needs the anchor (--anchor)");
            self.failed.insert(id.clone(), of);
            let why = "a leanXMSS key needs the anchor (--anchor)";
            self.notes.keep(id, false, why.into());
            return;
        }
        let peers = Remote {
            clock,
            sender: &self.sender,
            pending: &self.pending,
        };
        match self.node.advance(ceremony, &peers, rng).await {
            Ok(None) => self.notes.clear(id),
            Ok(Some(command)) => {
                self.notes.clear(id);
                let waits = self.submitted.get(id).is_some_and(|(last, at)| {
                    *last == command && self.view.ticks - at < RESUBMIT_BLOCKS
                });
                if waits {
                    return;
                }
                debug!(ceremony = %id, ?command, "submitting a leanXMSS ceremony command");
                let _ = self.executor.submit_pq(command.clone(), None);
                self.submitted
                    .insert(id.clone(), (command, self.view.ticks));
            }
            // The dealer may still be making the key: the next block tries again.
            Err(error @ (Error::Missing(_) | Error::TimedOut(_) | Error::Storage(_))) => {
                debug!(ceremony = %id, %error, "leanXMSS ceremony: not yet");
                self.notes.keep(id, true, error.to_string());
            }
            // The operator may approve yet, and the anchor answer: the next block tries again.
            Err(error @ (Error::NotApproved(_) | Error::Anchor(_))) => {
                let error = error.to_string();
                if self.notes.keep(id, true, error.clone()) {
                    warn!(ceremony = %id, %error, "leanXMSS replacement: this node gives no part yet");
                }
            }
            Err(error) => {
                warn!(ceremony = %id, %error, "leanXMSS ceremony: this node cannot finish it");
                self.failed.insert(id.clone(), of);
                self.notes.keep(id, false, error.to_string());
            }
        }
    }
}

/// Starts this node's leanXMSS actor on `channel`, the `(sender, receiver)` of [`CHANNEL`]: it
/// keeps its files in the partition `<prefix>-pq`. `local` is the node's attester, for the
/// manifests it deals, its policy for other dealers (`Node::attested`), and its operator's
/// approvals of new keyholders: without one this node gives no part of a share
/// (`Node::guarded`).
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
    local: (Option<Arc<Attester>>, Option<Trust>, Approvals),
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
    let mut responses = sender.clone();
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
    let notes = Notes::default();
    // The executor sends every ceremony of the state now, and each change after.
    let _ = executor.watch_pq(actor.clone());
    #[cfg(feature = "dev-api")]
    let ceremonies = actor.clone();
    let node = files(context.child("files"))
        .attested(local.0, local.1)
        .guarded(local.2, anchor.clone());
    let actor_handle = context.child("actor").spawn({
        let actor = Actor {
            node,
            mailbox,
            executor,
            sender: Mutex::new(sender),
            pending: pending.clone(),
            view: View::default(),
            submitted: BTreeMap::new(),
            failed: BTreeMap::new(),
            notes: notes.clone(),
            changed: BTreeMap::new(),
            signing: signing.clone(),
            anchored: anchor.is_some() || crate::hooks::pq_without_anchor(),
            #[cfg(feature = "dev-api")]
            asked: Vec::new(),
        };
        move |context| {
            let clock = context.child("clock");
            actor.run(clock, context)
        }
    });
    // Serves peers' reads beside the actor, from the same files.
    let files_served = files(context.child("served_files"));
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
                    let bytes = files_served
                        .read(&from, &ceremony, file, offset, len.min(PIECE))
                        .await;
                    let response = wire::Message::Response { id, bytes };
                    responses.send(Recipients::One(from), response.encode(), false);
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
    let client = signing::Client::new(signing, notes);
    #[cfg(feature = "dev-api")]
    let client = client.with_ceremonies(ceremonies);
    (handles, client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::state::{
        State,
        tests::{Key, ceremony, commands, four, node},
    };

    /// Fifty blocks and two changes queued while a step ran: the next steps each ceremony once,
    /// from its last change. Installed, it is closed and due no more.
    #[test]
    fn a_backlog_gives_one_step_from_the_latest_state() {
        let (signers, config) = ceremony();
        let commands = commands(&signers, &config);
        let mut state = State::default();
        let mut view = View::default();
        let mut seen = Vec::new();
        for command in &commands {
            state.apply(command, &config.participants, 1).unwrap();
            seen.push(state.get(&config.id).unwrap().clone());
        }
        let (recipient, manifest, installed) = (&seen[1], &seen[5], seen.last().unwrap());
        assert!(installed.installed().is_some() && manifest.installed().is_none());

        assert_eq!(view.read(Message::Ceremony(recipient.clone())), None);
        for _ in 0..50 {
            assert_eq!(view.read(Message::Tick), None);
        }
        assert_eq!(view.read(Message::Ceremony(manifest.clone())), None);
        assert_eq!(view.ticks, 50);
        assert_eq!(view.due.iter().collect::<Vec<_>>(), [&config.id]);
        assert!(view.open[&config.id].manifest().is_some());

        assert_eq!(
            view.read(Message::Ceremony(installed.clone())),
            Some(config.id.clone())
        );
        assert!(view.open.is_empty() && view.due.is_empty());
        view.read(Message::Tick);
        assert!(view.due.is_empty());
    }

    /// An installed key is held again while an attempt of a replacement is open, and let go
    /// when the attempt ends.
    #[test]
    fn an_open_attempt_holds_an_installed_key_again() {
        let mut key = Key::installed(four());
        let id = key.ceremony().config.id.clone();
        let mut view = View::default();
        let read =
            |view: &mut View, key: &Key| view.read(Message::Ceremony(key.ceremony().clone()));
        assert_eq!(read(&mut view, &key), Some(id.clone()));
        assert!(view.open.is_empty());

        let new = node(1);
        let replace = key.replacement(3, &new, &[0, 1, 2]);
        key.apply(&Command::Replace(replace.clone())).unwrap();
        assert_eq!(read(&mut view, &key), None);
        assert_eq!(view.due.iter().collect::<Vec<_>>(), [&id]);
        view.due.clear();
        view.read(Message::Tick);
        assert_eq!(view.due.iter().collect::<Vec<_>>(), [&id]);

        let (commands, _) = key.attempt(&replace, &new);
        let (last, before) = commands.split_last().unwrap();
        for command in before {
            key.apply(command).unwrap();
            assert_eq!(read(&mut view, &key), None);
        }
        key.apply(last).unwrap();
        assert_eq!(key.ceremony().holds(&new.public_key()), Some(3));
        assert_eq!(read(&mut view, &key), Some(id));
        assert!(view.open.is_empty() && view.due.is_empty());
    }

    /// A note is kept for the API, and says whether it is new: a helper's wait is logged once.
    #[test]
    fn a_note_is_kept_until_the_step_goes_through() {
        let (_, config) = ceremony();
        let (notes, id) = (Notes::default(), &config.id);
        assert_eq!(notes.of(id), None);
        assert!(notes.keep(id, true, "not approved".into()));
        assert!(!notes.keep(id, true, "not approved".into()));
        assert_eq!(notes.of(id), Some((true, "not approved".into())));
        // Another reason, or the same one as final, is another note.
        assert!(notes.keep(id, true, "the anchor".into()));
        assert!(notes.keep(id, false, "the anchor".into()));
        assert_eq!(notes.of(id), Some((false, "the anchor".into())));
        notes.clear(id);
        assert_eq!(notes.of(id), None);
    }
}

//! Signing with an installed threshold leanXMSS key: the randomizer by commit-reveal, then the
//! openings (docs/research/pq-validator-signatures.md, §4.4).
//!
//! Consensus gives the message its leaf (`state::Command::Sign`). Any node then coordinates, and
//! every keyholder checks the leaf in its own committed state:
//!
//! ```text
//! coordinator                                 each keyholder
//!   Commit(ceremony, message)   ──>   draws a value, answers its commitment
//!   Reveal(the commitments)     ──>   answers its value (at most MAX_REVEALS times per leaf)
//!   Open(the values)            ──>   checks every value against its commitment, finds the
//!                                     randomizer from all of them, records it for the leaf,
//!                                     answers its openings for every quorum it is in
//!   combines a quorum's openings, verifies the signature
//! ```
//!
//! The randomizer is nobody's choice: it comes from the values of every keyholder of the
//! session, each fixed by its commitment before any is shown. A party that stops a session
//! after the reveals gets one more draw, so a keyholder reveals a few times per leaf only.
//!
//! A keyholder that has opened a leaf answers `Commit` with those openings again: a signature
//! that was made can be made again, from any coordinator.
//!
//! A share may change hands (`state::Replace`). The keyholders of a session are the holders the
//! state has now. A keyholder begins a session only while the state has it as the holder of its
//! share, and only for a leaf from the first one it holds the share for: the node it took the
//! share from may have opened the leaves before that one, with another randomizer. A node that
//! sees itself replaced ends its sessions of the key and drops the share it has in memory.
//!
//! Before it opens, the keyholder binds the leaf to `(message, randomizer)` in the anchor, an
//! object written only if absent (`AnchorStore::bind_leaf`), and opens only what the leaf is
//! bound to. Its own record holds while at most f keyholders are faulty: f + 1 could open two
//! messages at one leaf through two quorums whose honest keyholders differ, and forge. The
//! anchor holds one binding per leaf whoever is faulty. A node without an anchor opens nothing.
//!
//! Not built: the signed transcript that lets a keyholder outside the session open the
//! session's randomizer. So if keyholders of a session open and too few of them answer, the
//! others cannot finish it: the leaf is lost and the message needs a new one. Nothing says
//! which keyholder gave a wrong opening.

use super::{
    keyholder::{self, Keyholder},
    node::Node,
    state::{Assigned, Ceremony, openings_size, quorums_of, read_openings, write_openings},
    threshold::{self, LeafProof, Opening, Public},
    tprf::{self, Parties},
    vrf, wire, xmss,
};
use crate::{anchor::AnchorStore, dkg::CeremonyId, executor};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
};
use commonware_cryptography::ed25519::PublicKey;
use commonware_macros::select;
use commonware_p2p::{Recipients, Sender};
use commonware_runtime::{Clock, Handle, Spawner, Storage};
use commonware_utils::channel::{mpsc, oneshot};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// What a keyholder draws for a session, and a commitment to it.
pub type Value = [u8; 32];

/// The reveals a keyholder gives for one leaf before it refuses the leaf. Each session that
/// stops after the reveals is one more draw of the randomizer for whoever stopped it.
pub const MAX_REVEALS: u8 = 4;
/// A session a keyholder has not opened is forgotten after this long.
const SESSION_TTL: Duration = Duration::from_secs(30);
/// The sessions a keyholder holds at once.
const MAX_SESSIONS: usize = 1024;
/// How long a coordinator waits in each of the three steps.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// After this long without an answer the coordinator asks for the commitment again.
const RETRY: Duration = Duration::from_millis(500);
/// A keyholder whose state has no leaf for the message yet is a moment behind the coordinator
/// (a follower applies a block after the voters): it is asked again after this long, then after
/// twice as long each time, up to [`RETRY`].
const SOON: Duration = Duration::from_millis(100);
/// Once enough keyholders committed, the coordinator waits this long for the others: each one
/// more is a quorum to spare.
const GRACE: Duration = Duration::from_millis(200);
/// A quorum is asked to open first; the session's other keyholders are asked too once one of it
/// refuses, its openings do not combine, or it has not answered after this long: late enough that
/// a burst which only queues its searches does not add more, soon enough that one stopped keyholder
/// still leaves time for a signature (in the GCP runs of 2026-12-20, 1 s added work at 200 at once).
const SPARES_AFTER: Duration = Duration::from_millis(2500);

/// A coordinator's request to a keyholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Commit {
        ceremony: CeremonyId,
        message: xmss::Message,
    },
    /// The commitments of the session's keyholders, by share index, ascending.
    Reveal { commitments: Vec<(u8, Value)> },
    /// The values, in the order of the commitments.
    Open { reveals: Vec<Value> },
}

/// A keyholder's answer.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    Commitment(Value),
    Reveal(Value),
    /// The leaf's randomizer and the keyholder's opening for every quorum it is in
    /// (`state::quorums_of`).
    Opened {
        randomizer: xmss::Digest,
        openings: Vec<Opening>,
    },
    Refused(Refusal),
}

impl core::fmt::Debug for Answer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Commitment(_) => f.write_str("Commitment"),
            Self::Reveal(_) => f.write_str("Reveal"),
            Self::Opened { openings, .. } => write!(f, "Opened({})", openings.len()),
            Self::Refused(refusal) => write!(f, "Refused({refusal:?})"),
        }
    }
}

/// Why a keyholder does not answer a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[repr(u8)]
pub enum Refusal {
    #[error("its committed state gives the message no leaf (yet)")]
    NotAssigned = 0,
    #[error("it has no share of the key")]
    NoShare = 1,
    #[error("it does not know the session, or the step is out of order")]
    Session = 2,
    #[error("the commitments are not those of enough keyholders, its own among them")]
    Commitments = 3,
    #[error("it revealed for the leaf too many times")]
    Limit = 4,
    #[error("a value is not the one committed")]
    Reveals = 5,
    #[error("it opened another message or randomizer at the leaf")]
    Used = 6,
    #[error("its storage failed")]
    Storage = 7,
    #[error("it holds too many sessions")]
    Busy = 8,
    #[error("its own checks of the duty, or its anchor, refuse (its log says why)")]
    Checks = 9,
    #[error("the leaf is from before it held the share")]
    Before = 10,
}

const REFUSALS: [Refusal; 11] = [
    Refusal::NotAssigned,
    Refusal::NoShare,
    Refusal::Session,
    Refusal::Commitments,
    Refusal::Limit,
    Refusal::Reveals,
    Refusal::Used,
    Refusal::Storage,
    Refusal::Busy,
    Refusal::Checks,
    Refusal::Before,
];

fn read_count(buf: &mut impl Buf) -> Result<usize, CodecError> {
    let count = usize::from(u8::read(buf)?);
    if count > usize::from(tprf::MAX_PARTIES) {
        return Err(CodecError::InvalidLength(count));
    }
    Ok(count)
}

impl Write for Step {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Commit { ceremony, message } => {
                0u8.write(buf);
                ceremony.write(buf);
                buf.put_slice(message);
            }
            Self::Reveal { commitments } => {
                1u8.write(buf);
                buf.put_u8(commitments.len() as u8);
                for (index, commitment) in commitments {
                    buf.put_u8(*index);
                    buf.put_slice(commitment);
                }
            }
            Self::Open { reveals } => {
                2u8.write(buf);
                buf.put_u8(reveals.len() as u8);
                for value in reveals {
                    buf.put_slice(value);
                }
            }
        }
    }
}

impl Read for Step {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Commit {
                ceremony: CeremonyId::read(buf)?,
                message: xmss::Message::read(buf)?,
            }),
            1 => Ok(Self::Reveal {
                commitments: (0..read_count(buf)?)
                    .map(|_| Ok((u8::read(buf)?, Value::read(buf)?)))
                    .collect::<Result<_, CodecError>>()?,
            }),
            2 => Ok(Self::Open {
                reveals: (0..read_count(buf)?)
                    .map(|_| Value::read(buf))
                    .collect::<Result<_, _>>()?,
            }),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for Step {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Commit { ceremony, .. } => ceremony.encode_size() + xmss::MESSAGE_LEN,
            Self::Reveal { commitments } => 1 + commitments.len() * 33,
            Self::Open { reveals } => 1 + reveals.len() * 32,
        }
    }
}

impl Write for Answer {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Commitment(commitment) => {
                0u8.write(buf);
                buf.put_slice(commitment);
            }
            Self::Reveal(value) => {
                1u8.write(buf);
                buf.put_slice(value);
            }
            Self::Opened {
                randomizer,
                openings,
            } => {
                2u8.write(buf);
                buf.put_slice(randomizer);
                write_openings(openings, buf);
            }
            Self::Refused(refusal) => {
                3u8.write(buf);
                buf.put_u8(*refusal as u8);
            }
        }
    }
}

impl Read for Answer {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Commitment(Value::read(buf)?)),
            1 => Ok(Self::Reveal(Value::read(buf)?)),
            2 => Ok(Self::Opened {
                randomizer: xmss::Digest::read(buf)?,
                openings: read_openings(buf)?,
            }),
            3 => {
                let tag = u8::read(buf)?;
                let refusal = REFUSALS.get(usize::from(tag));
                Ok(Self::Refused(*refusal.ok_or(CodecError::InvalidEnum(tag))?))
            }
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for Answer {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Commitment(_) | Self::Reveal(_) => 32,
            Self::Opened { openings, .. } => xmss::N + openings_size(openings),
            Self::Refused(_) => 1,
        }
    }
}

fn hasher(tag: &[u8], key: &xmss::PublicKey, leaf: u32, message: &xmss::Message) -> Sha256 {
    Sha256::new()
        .chain_update(tag)
        .chain_update(key.to_bytes())
        .chain_update(leaf.to_be_bytes())
        .chain_update(message)
}

/// The commitment of the keyholder `index` to `value`, for `message` at `leaf` of `key`.
pub fn commitment(
    key: &xmss::PublicKey,
    leaf: u32,
    message: &xmss::Message,
    index: u8,
    value: &Value,
) -> Value {
    hasher(b"eth-dvt-signer/pq/v1/sign/commit", key, leaf, message)
        .chain_update([index])
        .chain_update(value)
        .finalize()
        .into()
}

/// Where every keyholder starts its search for the randomizer: a hash of all the values of the
/// session, by share index.
pub fn base(
    key: &xmss::PublicKey,
    leaf: u32,
    message: &xmss::Message,
    reveals: &[(u8, Value)],
) -> xmss::Digest {
    let mut hasher = hasher(b"eth-dvt-signer/pq/v1/sign/base", key, leaf, message);
    for (index, value) in reveals {
        hasher.update([*index]);
        hasher.update(value);
    }
    let mut base = [0; xmss::N];
    base.copy_from_slice(&hasher.finalize()[..xmss::N]);
    base
}

/// A session a keyholder has committed in.
struct Session {
    ceremony: CeremonyId,
    key: xmss::PublicKey,
    leaf: u32,
    message: xmss::Message,
    index: u8,
    /// Keyholders of the key, and how many sign.
    shape: (u8, u8),
    value: Zeroizing<Value>,
    /// What it revealed for.
    commitments: Option<Vec<(u8, Value)>>,
    expires: SystemTime,
}

impl Session {
    fn commitment(&self) -> Value {
        commitment(&self.key, self.leaf, &self.message, self.index, &self.value)
    }
}

/// What a keyholder's share was read under: how many attempts the key has installed, and the
/// digest of the last. When it changes, the share may have other mask keys.
type Version = (usize, Option<[u8; 32]>);

fn version(ceremony: &Ceremony) -> Version {
    let installed = ceremony.installed_attempts();
    (installed.len(), installed.last().map(|last| last.digest))
}

/// The keyholder's side: this node's answers to the coordinators' steps.
pub struct Holder<E: Storage + Spawner + Clock> {
    pub(super) node: Node<E>,
    /// One keyholder per key, with the one open handle of the key's record of openings.
    keyholders: BTreeMap<CeremonyId, (Version, Keyholder<E::Blob>)>,
    /// By coordinator and the coordinator's number of the session.
    sessions: HashMap<(PublicKey, u64), Session>,
    /// The reveals given for each leaf that is not opened yet.
    // shortcut: in memory, so a restart of this node gives every open leaf MAX_REVEALS more;
    // put the count in the keyholder's record if restarts can be forced from outside.
    revealed: BTreeMap<(CeremonyId, u32), u8>,
    /// The leaves this process opened. The record on disk says the same, unless the disk was
    /// put back under the running node: then this refuses a second randomizer.
    opened: BTreeSet<(CeremonyId, u32)>,
}

impl<E: Storage + Spawner + Clock> Holder<E> {
    pub fn new(node: Node<E>) -> Self {
        Self {
            node,
            keyholders: BTreeMap::new(),
            sessions: HashMap::new(),
            revealed: BTreeMap::new(),
            opened: BTreeSet::new(),
        }
    }

    /// Forgets the session `id` of `from`: its keyholder may not open the leaf.
    pub fn forget(&mut self, (from, id): (&PublicKey, u64)) {
        self.sessions.remove(&(from.clone(), id));
    }

    /// This node holds no share of the key of the ceremony `id` any more: its sessions of the
    /// key end, and the keyholder in memory goes, its share with it.
    fn leave(&mut self, id: &CeremonyId) {
        self.sessions.retain(|_, session| session.ceremony != *id);
        self.revealed.retain(|(ceremony, _), _| ceremony != id);
        self.keyholders.remove(id);
    }

    /// The key of `ceremony` changed in the committed state: a node that holds no share of it
    /// now leaves it. Its sessions were of leaves from before the change, which it might have
    /// opened; they end here all the same.
    pub fn changed(&mut self, ceremony: &Ceremony) {
        if ceremony.holds(&self.node.identity()).is_none() {
            self.leave(&ceremony.config.id);
        }
    }

    /// What goes to the coordinator of the session `at` when this node's checks of the leaf
    /// end: `answer`, its commitment, if they passed and the session is still held. A session
    /// that ended meanwhile gets a refusal, not a commitment nothing stands behind.
    pub fn reserved(
        &mut self,
        at: (&PublicKey, u64),
        answer: Answer,
        refusal: Option<Refusal>,
    ) -> Answer {
        match refusal {
            Some(refusal) => {
                self.forget(at);
                Answer::Refused(refusal)
            }
            None if self.sessions.contains_key(&(at.0.clone(), at.1)) => answer,
            None => Answer::Refused(Refusal::Session),
        }
    }

    /// Answers `Commit`. `ceremony` and `leaf` are what this node's committed state has for the
    /// step's ceremony and message.
    pub async fn commit(
        &mut self,
        (from, id): (&PublicKey, u64),
        ceremony: &Ceremony,
        (leaf, message): (u32, &xmss::Message),
        now: SystemTime,
        rng: &mut impl CryptoRng,
    ) -> Answer {
        let at = (from.clone(), id);
        let config = &ceremony.config;
        if let Some(session) = self.sessions.get(&at) {
            // The coordinator asks again: the same answer.
            return if session.ceremony == config.id && session.message == *message {
                Answer::Commitment(session.commitment())
            } else {
                Answer::Refused(Refusal::Session)
            };
        }
        let Some((key, _)) = ceremony.installed() else {
            return Answer::Refused(Refusal::NotAssigned);
        };
        // A new session: only the holder of a share as the state has it now, and only from
        // the first leaf it holds the share for.
        let Some(index) = ceremony.holds(&self.node.identity()) else {
            self.leave(&config.id);
            return Answer::Refused(Refusal::NoShare);
        };
        if leaf < ceremony.since(index) {
            return Answer::Refused(Refusal::Before);
        }
        let version = version(ceremony);
        match self.keyholders.get_mut(&config.id) {
            Some((read, _)) if *read == version => {}
            // Another share of the key changed hands: this node's may have other mask keys.
            // It is read again into the keyholder that has the record open.
            Some((read, keyholder)) => match self.node.share(ceremony).await {
                Ok(Some(share)) => {
                    keyholder.set_share(share);
                    *read = version;
                }
                Ok(None) => {
                    self.leave(&config.id);
                    return Answer::Refused(Refusal::NoShare);
                }
                Err(_) => return Answer::Refused(Refusal::Storage),
            },
            None => match self.node.keyholder(ceremony).await {
                Ok(Some(keyholder)) => {
                    let keyholder = (version, keyholder);
                    self.keyholders.insert(config.id.clone(), keyholder);
                }
                Ok(None) => return Answer::Refused(Refusal::NoShare),
                Err(_) => return Answer::Refused(Refusal::Storage),
            },
        }
        let (_, keyholder) = &self.keyholders[&config.id];
        match keyholder.opened(leaf, message).await {
            Ok(Some((randomizer, openings))) => {
                return Answer::Opened {
                    randomizer,
                    openings,
                };
            }
            Ok(None) if self.opened.contains(&(config.id.clone(), leaf)) => {
                return Answer::Refused(Refusal::Used);
            }
            Ok(None) => {}
            Err(keyholder::Error::Used(_)) => return Answer::Refused(Refusal::Used),
            Err(_) => return Answer::Refused(Refusal::Storage),
        }
        self.sessions.retain(|_, session| session.expires > now);
        if self.sessions.len() >= MAX_SESSIONS {
            return Answer::Refused(Refusal::Busy);
        }
        let mut value = Zeroizing::new([0; 32]);
        rng.fill_bytes(value.as_mut());
        let session = Session {
            ceremony: config.id.clone(),
            key,
            leaf,
            message: *message,
            index: keyholder.index(),
            shape: (config.participants.len() as u8, config.threshold),
            value,
            commitments: None,
            expires: now + SESSION_TTL,
        };
        let commitment = session.commitment();
        self.sessions.insert(at, session);
        Answer::Commitment(commitment)
    }

    /// Answers `Reveal`: this keyholder's value, once it has the commitments of enough
    /// keyholders, its own among them. A session reveals for one set of commitments.
    pub fn reveal(
        &mut self,
        (from, id): (&PublicKey, u64),
        commitments: Vec<(u8, Value)>,
    ) -> Answer {
        let Some(session) = self.sessions.get_mut(&(from.clone(), id)) else {
            return Answer::Refused(Refusal::Session);
        };
        if let Some(given) = &session.commitments {
            return if *given == commitments {
                Answer::Reveal(*session.value)
            } else {
                Answer::Refused(Refusal::Session)
            };
        }
        let (n, t) = session.shape;
        let valid = commitments.len() >= usize::from(t)
            && commitments.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && commitments.last().is_some_and(|last| last.0 < n)
            && commitments.contains(&(session.index, session.commitment()));
        if !valid {
            return Answer::Refused(Refusal::Commitments);
        }
        let count = self
            .revealed
            .entry((session.ceremony.clone(), session.leaf))
            .or_default();
        if *count >= MAX_REVEALS {
            return Answer::Refused(Refusal::Limit);
        }
        *count += 1;
        session.commitments = Some(commitments);
        Answer::Reveal(*session.value)
    }

    /// The first part of `Open`: with a value for every commitment it revealed for, the search
    /// for the randomizer they give. The search needs no secret and nothing of this keyholder:
    /// the caller runs it where it does not hold up other sessions.
    pub fn prepare(
        &self,
        (from, id): (&PublicKey, u64),
        reveals: &[Value],
    ) -> Result<Search, Answer> {
        let Some(session) = self.sessions.get(&(from.clone(), id)) else {
            return Err(Answer::Refused(Refusal::Session));
        };
        let Some(commitments) = &session.commitments else {
            return Err(Answer::Refused(Refusal::Session));
        };
        let (key, leaf, message) = (session.key, session.leaf, session.message);
        let matches = reveals.len() == commitments.len()
            && commitments
                .iter()
                .zip(reveals)
                .all(|((index, committed), value)| {
                    commitment(&key, leaf, &message, *index, value) == *committed
                });
        if !matches {
            return Err(Answer::Refused(Refusal::Reveals));
        }
        let indices = commitments.iter().map(|(index, _)| *index);
        let revealed: Vec<_> = indices.zip(reveals.iter().copied()).collect();
        let base = base(&key, leaf, &message, &revealed);
        Ok(Search {
            key,
            leaf,
            base,
            message,
        })
    }

    /// The key, leaf and record the session `id` of `from` binds in the anchor under
    /// `randomizer`.
    pub fn binding(
        &self,
        (from, id): (&PublicKey, u64),
        randomizer: &xmss::Digest,
    ) -> Option<(xmss::PublicKey, u32, [u8; keyholder::RECORD_LEN])> {
        let session = self.sessions.get(&(from.clone(), id))?;
        let pair = keyholder::pair(&session.message, randomizer);
        Some((session.key, session.leaf, pair))
    }

    /// The second part of `Open`: this keyholder's openings under the randomizer its search
    /// found, recorded for the leaf.
    pub async fn finish(
        &mut self,
        (from, id): (&PublicKey, u64),
        randomizer: Option<xmss::Digest>,
    ) -> Answer {
        let Some(session) = self.sessions.remove(&(from.clone(), id)) else {
            return Answer::Refused(Refusal::Session);
        };
        let (Some((_, keyholder)), Some(randomizer)) =
            (self.keyholders.get_mut(&session.ceremony), randomizer)
        else {
            return Answer::Refused(Refusal::NoShare);
        };
        let leaf = session.leaf;
        // As in `commit`: the record may have been put back since this session began. What this
        // process opened may be given again only as the record still has it.
        if self.opened.contains(&(session.ceremony.clone(), leaf)) {
            return match keyholder.opened(leaf, &session.message).await {
                Ok(Some((stored, openings))) if stored == randomizer => Answer::Opened {
                    randomizer,
                    openings,
                },
                Ok(_) | Err(keyholder::Error::Used(_)) => Answer::Refused(Refusal::Used),
                Err(_) => Answer::Refused(Refusal::Storage),
            };
        }
        match keyholder
            .open_with(leaf, &randomizer, &session.message)
            .await
        {
            Ok(openings) => {
                self.opened.insert((session.ceremony.clone(), leaf));
                self.revealed.remove(&(session.ceremony, leaf));
                Answer::Opened {
                    randomizer,
                    openings,
                }
            }
            Err(keyholder::Error::Used(_)) => Answer::Refused(Refusal::Used),
            Err(_) => Answer::Refused(Refusal::Storage),
        }
    }

    /// Answers `Open`, the search made here.
    pub async fn open(&mut self, at: (&PublicKey, u64), reveals: &[Value]) -> Answer {
        match self.prepare(at, reveals) {
            Ok(search) => self.finish(at, search.run()).await,
            Err(answer) => answer,
        }
    }
}

/// The search for a session's randomizer: the first from the session's base that gives a
/// codeword, about 84,000 hashes.
pub struct Search {
    key: xmss::PublicKey,
    leaf: u32,
    base: xmss::Digest,
    message: xmss::Message,
}

impl Search {
    pub fn run(&self) -> Option<xmss::Digest> {
        let found = self.key.grind(self.leaf, &self.base, &self.message);
        found.map(|(randomizer, _)| randomizer)
    }
}

/// What a coordinator signs: a message with its leaf, and the leaf's record and path.
pub struct Job {
    pub ceremony: CeremonyId,
    pub key: xmss::PublicKey,
    pub proof: LeafProof,
    pub leaf: u32,
    pub message: xmss::Message,
    /// The holders of the shares now, by share index.
    pub participants: Vec<PublicKey>,
    pub threshold: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error("no such leanXMSS ceremony")]
    Unknown,
    #[error("the ceremony has no installed key")]
    NotInstalled,
    #[error("the message has no leaf: it is not approved, or this node has not applied it yet")]
    NotAssigned,
    #[error("this node does not have the key's public file and cpk")]
    Files,
    #[error("too few keyholders {step}: {got} of the {needed} needed{refusals}")]
    Incomplete {
        step: &'static str,
        got: usize,
        needed: u8,
        /// `; keyholder I: why` for each that refused.
        refusals: String,
    },
    #[error("no randomizer gives a codeword")]
    NoCodeword,
    #[error("the node is stopping")]
    Stopped,
}

/// The signature of the first quorum whose keyholders are all in `have` and that was not
/// `tried`, if it verifies.
fn combine(
    job: &Job,
    randomizer: &xmss::Digest,
    have: &BTreeMap<u8, Vec<Opening>>,
    tried: &mut BTreeSet<Parties>,
) -> Option<xmss::Signature> {
    let (n, t) = (job.participants.len() as u8, job.threshold);
    tprf::quorums(n, t).find_map(|quorum| {
        let members = (0..n).filter(|member| quorum >> member & 1 == 1);
        if !members.clone().all(|member| have.contains_key(&member)) || !tried.insert(quorum) {
            return None;
        }
        let openings: Vec<Opening> = members
            .map(|member| {
                let at = quorums_of(n, t, member).position(|other| other == quorum);
                have[&member][at.expect("the member is in the quorum")]
            })
            .collect();
        let (key, proof) = (&job.key, &job.proof);
        threshold::combine_at(key, proof, job.leaf, randomizer, &job.message, &openings)
    })
}

/// Coordinates one session for `job`: `send` gives a step to a keyholder, and `answers` has
/// what the keyholders answer to this session.
pub async fn coordinate(
    clock: &impl Clock,
    job: &Job,
    send: impl Fn(&PublicKey, &Step),
    mut answers: mpsc::UnboundedReceiver<(PublicKey, Answer)>,
) -> Result<xmss::Signature, SignError> {
    let (n, t) = (job.participants.len() as u8, job.threshold);
    let (key, leaf, message) = (&job.key, job.leaf, &job.message);
    let index_of = |peer: &PublicKey| job.participants.iter().position(|other| other == peer);
    let expected = |index: u8| quorums_of(n, t, index).count();
    let mut refusals = BTreeMap::new();
    let incomplete = |step, got, refusals: &BTreeMap<u8, Refusal>| SignError::Incomplete {
        step,
        got,
        needed: t,
        refusals: refusals
            .iter()
            .map(|(index, refusal)| format!("; keyholder {index}: {refusal}"))
            .collect(),
    };

    // 1. Every keyholder's commitment, or its openings if it opened the leaf before.
    let commit = Step::Commit {
        ceremony: job.ceremony.clone(),
        message: *message,
    };
    let mut committed = BTreeMap::new();
    // The keyholders in the order they committed: the first ones open (step 3).
    let mut arrived = Vec::new();
    let mut opened: BTreeMap<xmss::Digest, BTreeMap<u8, Vec<Opening>>> = BTreeMap::new();
    let mut tried = BTreeSet::new();
    let deadline = clock.current() + STEP_TIMEOUT;
    let (mut until, mut retry, mut soon) = (deadline, clock.current(), SOON);
    loop {
        let now = clock.current();
        // A keyholder whose state has no leaf yet is asked again.
        let refused = refusals
            .values()
            .filter(|refusal| **refusal != Refusal::NotAssigned);
        let answered =
            committed.len() + refused.count() + opened.values().map(BTreeMap::len).sum::<usize>();
        if now >= until || answered == usize::from(n) {
            break;
        }
        if now >= retry {
            for (index, peer) in job.participants.iter().enumerate() {
                let index = index as u8;
                let silent = !committed.contains_key(&index)
                    && !opened.values().any(|given| given.contains_key(&index))
                    && refusals
                        .get(&index)
                        .is_none_or(|refusal| *refusal == Refusal::NotAssigned);
                if silent {
                    refusals.remove(&index);
                    send(peer, &commit);
                }
            }
            retry = now + RETRY;
        }
        select! {
            answer = answers.recv() => {
                let (from, answer) = answer.ok_or(SignError::Stopped)?;
                let Some(index) = index_of(&from).map(|index| index as u8) else {
                    continue;
                };
                match answer {
                    Answer::Commitment(commitment) => {
                        if !committed.contains_key(&index) {
                            arrived.push(index);
                        }
                        committed.entry(index).or_insert(commitment);
                        if committed.len() == usize::from(t) {
                            until = deadline.min(clock.current() + GRACE);
                        }
                    }
                    Answer::Opened { randomizer, openings } if openings.len() == expected(index) => {
                        let have = opened.entry(randomizer).or_default();
                        have.insert(index, openings);
                        if let Some(signature) = combine(job, &randomizer, have, &mut tried) {
                            return Ok(signature);
                        }
                    }
                    Answer::Refused(refusal) => {
                        if refusal == Refusal::NotAssigned {
                            retry = retry.min(clock.current() + soon);
                            soon = (soon * 2).min(RETRY);
                        }
                        refusals.insert(index, refusal);
                    }
                    _ => {}
                }
            },
            _ = clock.sleep_until(until.min(retry)) => {},
        }
    }
    refusals.retain(|index, _| !committed.contains_key(index));
    if committed.len() < usize::from(t) {
        return Err(incomplete("committed", committed.len(), &refusals));
    }

    // 2. Their values, each checked against its commitment.
    let started = deadline - STEP_TIMEOUT;
    let since = |from: SystemTime| clock.current().duration_since(from).unwrap_or_default();
    debug!(leaf, keyholders = committed.len(), after = ?since(started), "leanXMSS session: committed");
    let commitments: Vec<(u8, Value)> = committed.into_iter().collect();
    let members = |commitments: &[(u8, Value)]| {
        let peers = commitments
            .iter()
            .map(|(index, _)| &job.participants[usize::from(*index)]);
        peers.cloned().collect::<Vec<_>>()
    };
    let members = members(&commitments);
    let reveal = Step::Reveal {
        commitments: commitments.clone(),
    };
    members.iter().for_each(|peer| send(peer, &reveal));
    let mut values = BTreeMap::new();
    let deadline = clock.current() + STEP_TIMEOUT;
    while values.len() < commitments.len() {
        select! {
            answer = answers.recv() => {
                let (from, answer) = answer.ok_or(SignError::Stopped)?;
                let Some(index) = index_of(&from).map(|index| index as u8) else {
                    continue;
                };
                let Some((_, committed)) = commitments.iter().find(|(member, _)| *member == index) else {
                    continue;
                };
                match answer {
                    Answer::Reveal(value) if commitment(key, leaf, message, index, &value) == *committed => {
                        values.insert(index, value);
                    }
                    Answer::Reveal(_) => {
                        refusals.insert(index, Refusal::Reveals);
                        return Err(incomplete("revealed", values.len(), &refusals));
                    }
                    Answer::Refused(refusal) => {
                        refusals.insert(index, refusal);
                        return Err(incomplete("revealed", values.len(), &refusals));
                    }
                    _ => {}
                }
            },
            _ = clock.sleep_until(deadline) => {
                return Err(incomplete("revealed", values.len(), &refusals));
            },
        }
    }

    // 3. Their openings under the randomizer that all the values give. Each keyholder that
    // opens first searches for it, about 84,000 hashes, most of a signature's work: so the
    // first quorum to commit opens, and the others, revealed already, only if it does not
    // sign. The coordinator does not search: a randomizer is checked by the signature.
    let revealed: Vec<(u8, Value)> = values.into_iter().collect();
    debug!(leaf, after = ?since(started), "leanXMSS session: revealed");
    let open = Step::Open {
        reveals: revealed.iter().map(|(_, value)| *value).collect(),
    };
    let peer = |index: u8| &job.participants[usize::from(index)];
    let (quorum, spares) = arrived.split_at(usize::from(t));
    quorum.iter().for_each(|index| send(peer(*index), &open));
    let (mut asked, mut spares): (BTreeSet<u8>, Vec<u8>) =
        (quorum.iter().copied().collect(), spares.to_vec());
    // The openings, and the quorums tried, by randomizer.
    let mut opened: BTreeMap<xmss::Digest, BTreeMap<u8, Vec<Opening>>> = BTreeMap::new();
    let mut tried: BTreeMap<xmss::Digest, BTreeSet<Parties>> = BTreeMap::new();
    let mut answered = BTreeSet::new();
    let deadline = clock.current() + STEP_TIMEOUT;
    let mut spares_at = clock.current() + SPARES_AFTER;
    loop {
        if !spares.is_empty() && (answered.len() == asked.len() || clock.current() >= spares_at) {
            spares.drain(..).for_each(|index| {
                send(peer(index), &open);
                asked.insert(index);
            });
        }
        if answered.len() == asked.len() {
            break;
        }
        let wake = if spares.is_empty() {
            deadline
        } else {
            deadline.min(spares_at)
        };
        select! {
            answer = answers.recv() => {
                let (from, answer) = answer.ok_or(SignError::Stopped)?;
                let Some(index) = index_of(&from).map(|index| index as u8) else {
                    continue;
                };
                if !asked.contains(&index) {
                    continue;
                }
                match answer {
                    Answer::Opened { randomizer, openings } if openings.len() == expected(index) => {
                        let have = opened.entry(randomizer).or_default();
                        have.insert(index, openings);
                        let tried = tried.entry(randomizer).or_default();
                        if let Some(signature) = combine(job, &randomizer, have, tried) {
                            return Ok(signature);
                        }
                    }
                    Answer::Refused(refusal) => {
                        refusals.insert(index, refusal);
                    }
                    Answer::Opened { .. } => {}
                    _ => continue,
                }
                answered.insert(index);
                // Honest keyholders give one randomizer: a second means one of them is wrong.
                if refusals.contains_key(&index) || opened.len() > 1 {
                    spares_at = clock.current();
                }
            },
            _ = clock.sleep_until(wake) => {
                if clock.current() >= deadline {
                    break;
                }
            },
        }
    }
    let got = opened.values().map(BTreeMap::len).max().unwrap_or_default();
    Err(incomplete("gave openings that combine", got, &refusals))
}

/// A signature and the leaf it is at.
#[derive(Clone, Debug)]
pub struct Signed {
    pub leaf: u32,
    pub signature: xmss::Signature,
}

pub enum Message {
    /// A coordinator's step for this keyholder (`wire::Message::Sign`, or this node's own).
    Step {
        from: PublicKey,
        id: u64,
        step: Step,
    },
    /// Coordinate the signature of `message`, which consensus gave a leaf of the ceremony's key.
    Sign {
        ceremony: CeremonyId,
        message: xmss::Message,
        response: oneshot::Sender<Result<Signed, SignError>>,
    },
    /// A search this keyholder made for the session `id` of `from` ended
    /// (`Holder::prepare`).
    Found {
        from: PublicKey,
        id: u64,
        randomizer: Option<xmss::Digest>,
    },
    /// This node's checks of a duty before it commits to the session `id` of `from`
    /// (`reserve_leaf`) ended: `None` passed, then `answer` (the commitment) goes to the
    /// coordinator.
    Reserved {
        from: PublicKey,
        id: u64,
        answer: Answer,
        refusal: Option<Refusal>,
    },
    /// The anchor answered the binding of the session's leaf to the randomizer `Found` gave:
    /// `Ok(true)` bound to it, `Ok(false)` to something else.
    Bound {
        from: PublicKey,
        id: u64,
        randomizer: xmss::Digest,
        bound: Result<bool, String>,
    },
    /// The validator's VRF proof for `slot`, from this node's seed and tree (`Node::vrf_proof`).
    Vrf {
        ceremony: CeremonyId,
        slot: u64,
        response: oneshot::Sender<Option<Vec<vrf::Node>>>,
    },
    /// A key whose share changed hands changed in the committed state (`Holder::changed`).
    /// `done` is answered once this node's keyholder has seen it: then the node's ceremony
    /// actor erases the files that are no longer in use.
    Changed {
        ceremony: Box<Ceremony>,
        done: oneshot::Sender<()>,
    },
}

/// Asks this node to coordinate signatures.
#[derive(Clone, Debug)]
pub struct Client {
    mailbox: mpsc::UnboundedSender<Message>,
    /// What stopped the node's ceremony actor at its last step of each ceremony.
    notes: super::actor::Notes,
    /// Development: the node's ceremony actor, which reads from peers.
    #[cfg(feature = "dev-api")]
    ceremonies: Option<mpsc::UnboundedSender<super::actor::Message>>,
}

impl Client {
    /// The signature of `message` by the installed key of `ceremony`, at the leaf consensus gave
    /// the message. Asked again, it gives the same signature.
    pub async fn sign(
        &self,
        ceremony: CeremonyId,
        message: xmss::Message,
    ) -> Result<Signed, SignError> {
        let (response, receiver) = oneshot::channel();
        let sign = Message::Sign {
            ceremony,
            message,
            response,
        };
        self.mailbox.send(sign).map_err(|_| SignError::Stopped)?;
        receiver.await.map_err(|_| SignError::Stopped)?
    }

    /// The VRF proof of the validator of `ceremony` for `slot`, its RANDAO reveal: the slot's
    /// secret, then its path. This node makes it alone. `None` if it has no seed of the
    /// ceremony, or the tree does not have the slot.
    pub async fn vrf_proof(&self, ceremony: CeremonyId, slot: u64) -> Option<Vec<vrf::Node>> {
        let (response, receiver) = oneshot::channel();
        let vrf = Message::Vrf {
            ceremony,
            slot,
            response,
        };
        self.mailbox.send(vrf).ok()?;
        receiver.await.ok()?
    }

    /// What stopped this node at its last step of `ceremony`, or of the open attempt of a
    /// replacement of one of its keyholders: whether it tries again, and why. `None` if
    /// nothing did.
    pub fn note(&self, ceremony: &CeremonyId) -> Option<(bool, String)> {
        self.notes.of(ceremony)
    }
}

/// Routes the keyholders' answers to the sessions this node coordinates.
#[derive(Clone, Default)]
pub struct Answers(Arc<Mutex<Sessions>>);

/// Where the answers to each session go, by the session's number.
type Sessions = HashMap<u64, mpsc::UnboundedSender<(PublicKey, Answer)>>;

impl Answers {
    pub fn dispatch(&self, from: PublicKey, id: u64, answer: Answer) {
        if let Some(session) = self.0.lock().expect("not poisoned").get(&id) {
            let _ = session.send((from, answer));
        }
    }
}

struct Actor<E: Storage + Spawner + Clock, S> {
    holder: Holder<E>,
    identity: PublicKey,
    mailbox: mpsc::UnboundedReceiver<Message>,
    /// This actor's own mailbox: a coordinator's steps for this node's keyholder.
    own: mpsc::UnboundedSender<Message>,
    executor: executor::Client,
    sender: Arc<Mutex<S>>,
    answers: Answers,
    /// This node's BLS keyholder actor, which writes its anchor records: asked before a leaf is
    /// opened. `None` in tests that have none.
    keyholder: Option<crate::dkg::actor::Client>,
    /// The anchor, where each leaf is bound before it is opened. Without one this node opens
    /// no leaf (the test hook `pq_without_anchor` aside).
    anchor: Option<Arc<AnchorStore>>,
    /// The public file of each key this node has coordinated for.
    public: BTreeMap<CeremonyId, Public>,
}

impl<E, S> Actor<E, S>
where
    E: Storage + Spawner + Clock + CryptoRng,
    S: Sender<PublicKey = PublicKey>,
{
    async fn run(mut self, mut context: E) {
        while let Some(message) = self.mailbox.recv().await {
            match message {
                Message::Step { from, id, step } => {
                    if crate::hooks::no_partials() {
                        debug!(peer = ?from, "test hook: not answering a signing step");
                        continue;
                    }
                    if let Some(answer) = self.answer(&from, id, step, &mut context).await {
                        self.reply(from, id, answer);
                    }
                }
                Message::Reserved {
                    from,
                    id,
                    answer,
                    refusal,
                } => {
                    let answer = self.holder.reserved((&from, id), answer, refusal);
                    self.reply(from, id, answer);
                }
                Message::Changed { ceremony, done } => {
                    self.holder.changed(&ceremony);
                    let _ = done.send(());
                }
                Message::Found {
                    from,
                    id,
                    randomizer,
                } => {
                    let at = (&from, id);
                    let binding = randomizer.and_then(|found| self.holder.binding(at, &found));
                    let (Some(anchor), Some(randomizer), Some((key, leaf, pair))) =
                        (&self.anchor, randomizer, binding)
                    else {
                        let answer = self.holder.finish(at, randomizer).await;
                        self.reply(from, id, answer);
                        continue;
                    };
                    let (anchor, own) = (anchor.clone(), self.own.clone());
                    context.child("bind").spawn(move |_| async move {
                        let bound = anchor.bind_leaf(&key.to_bytes(), leaf, &pair).await;
                        let bound = bound.map_err(|error| error.to_string());
                        let _ = own.send(Message::Bound {
                            from,
                            id,
                            randomizer,
                            bound,
                        });
                    });
                }
                Message::Bound {
                    from,
                    id,
                    randomizer,
                    bound,
                } => {
                    let at = (&from, id);
                    let refusal = match bound {
                        Ok(true) => None,
                        Ok(false) => {
                            warn!(peer = ?from, "not opening the leaf: the anchor binds it to another message or randomizer");
                            Some(Refusal::Used)
                        }
                        Err(error) => {
                            warn!(peer = ?from, %error, "not opening the leaf: the anchor did not bind it");
                            Some(Refusal::Checks)
                        }
                    };
                    let answer = match refusal {
                        None => self.holder.finish(at, Some(randomizer)).await,
                        Some(refusal) => {
                            self.holder.forget(at);
                            Answer::Refused(refusal)
                        }
                    };
                    self.reply(from, id, answer);
                }
                Message::Sign {
                    ceremony,
                    message,
                    response,
                } => match self.job(ceremony, message).await {
                    Ok(job) => self.coordinate(job, response, &mut context),
                    Err(error) => {
                        let _ = response.send(Err(error));
                    }
                },
                Message::Vrf {
                    ceremony,
                    slot,
                    response,
                } => {
                    // Only a node that the state has as a holder of the key gives a proof.
                    let committed = self.executor.pq_ceremony(ceremony).await.ok().flatten();
                    let proof = match &committed {
                        Some(ceremony) => self.holder.node.vrf_proof(ceremony, slot).await,
                        None => None,
                    };
                    let _ = response.send(proof);
                }
            }
        }
    }

    /// Gives a coordinator this keyholder's answer.
    fn reply(&self, from: PublicKey, id: u64, answer: Answer) {
        if let Answer::Refused(refusal) = &answer {
            debug!(peer = ?from, %refusal, "leanXMSS signing step refused");
        }
        if from == self.identity {
            self.answers.dispatch(from, id, answer);
        } else {
            let answer = wire::Message::Signed { id, answer };
            let mut sender = self.sender.lock().expect("not poisoned");
            sender.send(Recipients::One(from), answer.encode(), false);
        }
    }

    /// This keyholder's answer to `step`. `None`: the answer comes later, to a `Commit` when
    /// this node's checks end ([`Message::Reserved`]), to an `Open` when its search ends
    /// ([`Message::Found`]).
    async fn answer(
        &mut self,
        from: &PublicKey,
        id: u64,
        step: Step,
        context: &mut E,
    ) -> Option<Answer> {
        Some(match step {
            Step::Commit { ceremony, message } => {
                let committed = self.executor.pq_assigned(ceremony, message).await;
                let Ok(Some((ceremony, Some(assigned)))) = committed else {
                    return Some(Answer::Refused(Refusal::NotAssigned));
                };
                let Assigned { leaf, duty } = assigned;
                let now = context.current();
                let (session, at) = ((from, id), (leaf, &message));
                let answer = self.holder.commit(session, &ceremony, at, now, context);
                let answer = answer.await;
                // A commitment is the start of a session that opens the leaf. First this node
                // checks the duty itself, as before a BLS partial (its clock, its restart
                // floor, the policy, the anchored marks), and its anchor record covers the duty
                // and the assignment. Otherwise the session is not held. The check may wait for
                // an anchor write: it runs beside the sessions, so the keeper covers the leaves
                // of every session waiting with one record ([`Message::Reserved`]).
                if let (Answer::Commitment(_), Some(keyholder)) = (&answer, &self.keyholder) {
                    use crate::dkg::actor::LeafRefusal;
                    let duty = ceremony.installed().filter(|_| duty).map(|(key, _)| {
                        let root = message[..32].try_into().expect("32 bytes");
                        (crate::pq::state::validator_key(&key), root)
                    });
                    let at = (ceremony.number, leaf);
                    let (keyholder, own, from) =
                        (keyholder.clone(), self.own.clone(), from.clone());
                    let name = ceremony.config.id.clone();
                    context.child("reserve").spawn(move |_| async move {
                        let refusal = match keyholder.reserve_leaf(at, duty).await {
                            Ok(()) => None,
                            Err(LeafRefusal::NotYet) => Some(Refusal::NotAssigned),
                            Err(LeafRefusal::Refused(why)) => {
                                warn!(ceremony = %name, leaf, %why, "not opening the leaf");
                                Some(Refusal::Checks)
                            }
                        };
                        let _ = own.send(Message::Reserved {
                            from,
                            id,
                            answer,
                            refusal,
                        });
                    });
                    return None;
                }
                answer
            }
            Step::Reveal { commitments } => self.holder.reveal((from, id), commitments),
            // The search runs beside the sessions: this actor goes on with the next step, and
            // records the leaf when the search ends.
            Step::Open { .. } if self.anchor.is_none() && !crate::hooks::pq_without_anchor() => {
                warn!(peer = ?from, "not opening the leaf: this node has no anchor (--anchor)");
                self.holder.forget((from, id));
                Answer::Refused(Refusal::Checks)
            }
            Step::Open { reveals } => match self.holder.prepare((from, id), &reveals) {
                Ok(search) => {
                    let (own, from) = (self.own.clone(), from.clone());
                    let task = context.child("search").shared(true);
                    task.spawn(move |_| async move {
                        let randomizer = search.run();
                        let _ = own.send(Message::Found {
                            from,
                            id,
                            randomizer,
                        });
                    });
                    return None;
                }
                Err(answer) => answer,
            },
        })
    }

    /// What this node's committed state and files give for the signature of `message`.
    async fn job(&mut self, id: CeremonyId, message: xmss::Message) -> Result<Job, SignError> {
        let committed = self.executor.pq_assigned(id.clone(), message).await;
        let (ceremony, leaf) = committed
            .map_err(|_| SignError::Stopped)?
            .ok_or(SignError::Unknown)?;
        let (key, _) = ceremony.installed().ok_or(SignError::NotInstalled)?;
        let leaf = leaf.ok_or(SignError::NotAssigned)?.leaf;
        let node = &self.holder.node;
        if !self.public.contains_key(&id) {
            let public = node.public_file(&id).await.ok_or(SignError::Files)?;
            self.public.insert(id.clone(), public);
        }
        let record = node.record(&id, leaf).await.ok_or(SignError::Files)?;
        let proof = self.public[&id].proof(leaf, &record);
        Ok(Job {
            ceremony: id,
            key,
            proof: proof.ok_or(SignError::Files)?,
            leaf,
            message,
            participants: ceremony.holders(),
            threshold: ceremony.config.threshold,
        })
    }

    /// Runs a session for `job` on a task of its own.
    fn coordinate(
        &self,
        job: Job,
        response: oneshot::Sender<Result<Signed, SignError>>,
        context: &mut E,
    ) {
        let id = context.next_u64();
        let (session, receiver) = mpsc::unbounded_channel();
        let answers = self.answers.clone();
        answers.0.lock().expect("not poisoned").insert(id, session);
        let (identity, own, sender) =
            (self.identity.clone(), self.own.clone(), self.sender.clone());
        let send = move |peer: &PublicKey, step: &Step| {
            let step = step.clone();
            if *peer == identity {
                let from = identity.clone();
                let _ = own.send(Message::Step { from, id, step });
            } else {
                let step = wire::Message::Sign { id, step };
                let mut sender = sender.lock().expect("not poisoned");
                sender.send(Recipients::One(peer.clone()), step.encode(), false);
            }
        };
        context.child("session").spawn(move |context| async move {
            let signature = coordinate(&context, &job, send, receiver).await;
            answers.0.lock().expect("not poisoned").remove(&id);
            if let Err(error) = &signature {
                warn!(ceremony = %job.ceremony, leaf = job.leaf, %error, "leanXMSS signature not made");
            }
            let leaf = job.leaf;
            let _ = response.send(signature.map(|signature| Signed { leaf, signature }));
        });
    }
}

/// Starts this node's signing actor: `node` reads the files the ceremonies left, `keyholder`
/// writes this node's anchor records, `anchor` binds the leaves, and `sender` is the leanXMSS
/// p2p channel. The caller routes `wire::Message::Sign` to the returned mailbox
/// and `wire::Message::Signed` to the returned [`Answers`].
pub fn start<E, S>(
    context: E,
    node: Node<E>,
    identity: PublicKey,
    executor: executor::Client,
    keyholder: Option<crate::dkg::actor::Client>,
    anchor: Option<Arc<AnchorStore>>,
    sender: S,
) -> (Handle<()>, mpsc::UnboundedSender<Message>, Answers)
where
    E: Storage + Spawner + Clock + CryptoRng,
    S: Sender<PublicKey = PublicKey>,
{
    let (own, mailbox) = mpsc::unbounded_channel();
    let answers = Answers::default();
    let actor = Actor {
        holder: Holder::new(node),
        identity,
        mailbox,
        own: own.clone(),
        executor,
        sender: Arc::new(Mutex::new(sender)),
        answers: answers.clone(),
        keyholder,
        anchor,
        public: BTreeMap::new(),
    };
    let handle = context.spawn(move |context| actor.run(context));
    (handle, own, answers)
}

impl Client {
    pub fn new(mailbox: mpsc::UnboundedSender<Message>, notes: super::actor::Notes) -> Self {
        Self {
            mailbox,
            notes,
            #[cfg(feature = "dev-api")]
            ceremonies: None,
        }
    }

    #[cfg(feature = "dev-api")]
    pub fn with_ceremonies(mut self, actor: mpsc::UnboundedSender<super::actor::Message>) -> Self {
        self.ceremonies = Some(actor);
        self
    }

    /// Development: whether `peer` answers a read on the leanXMSS channel (`None` if not), and
    /// whether it has the public file of `ceremony`.
    #[cfg(feature = "dev-api")]
    pub async fn read_from(&self, ceremony: CeremonyId, peer: PublicKey) -> Option<bool> {
        let (response, receiver) = oneshot::channel();
        let read = super::actor::Message::Read {
            ceremony,
            peer,
            response,
        };
        self.ceremonies.as_ref()?.send(read).ok()?;
        receiver.await.ok()?
    }

    /// Development: this node fetches the public file and `cpk` of `ceremony` from `peer`,
    /// checks them against the manifest and stores them.
    #[cfg(feature = "dev-api")]
    pub async fn fetch_from(&self, ceremony: Ceremony, peer: PublicKey) -> Result<(), String> {
        let (response, receiver) = oneshot::channel();
        let fetch = super::actor::Message::Fetch {
            ceremony,
            peer,
            response,
        };
        let stopped = || "the node is stopping".to_string();
        let actor = self.ceremonies.as_ref().ok_or_else(stopped)?;
        actor.send(fetch).map_err(|_| stopped())?;
        receiver.await.map_err(|_| stopped())?
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pq/signing.rs"]
mod tests;

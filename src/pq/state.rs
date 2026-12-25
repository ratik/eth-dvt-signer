//! The dealer ceremony of a threshold leanXMSS key in the replicated state: public data only.
//!
//! ```text
//! approved Start ──> each keyholder: Recipient (its key for this ceremony, signed)
//!                ──> the dealer, once it has all n keys: Manifest (signed)
//!                ──> each keyholder, once it checked and stored its share: Ready (signed)
//!                ──> with all n, if every quorum's signature at the first leaf verifies: the
//!                    key is installed, with its leaf counter
//! approved Sign  ──> the message has the next leaf of the installed key
//! approved Skip  ──> the key's leaves below one are passed over
//! approved Register ──> the key's proof of possession (EIP-8483) has its next leaf
//! ```
//!
//! The check of the key: with its acknowledgment a keyholder gives its opening of one message at
//! leaf 0 for every quorum it is in, and the dealer gives that leaf's record and path with the
//! manifest. With all n acknowledgments the state combines every quorum's signature; one that
//! does not verify fails the ceremony for good. It does not say which keyholder, or the
//! dealer, was wrong.
//!
//! Strict, as the BLS DKG is: every keyholder publishes a key and acknowledges, a keyholder's
//! first key and the dealer's first manifest stand, and nothing replaces them. A ceremony that
//! stops never installs a key; a new ceremony makes a new one.
//!
//! What this does not check: the dealer's attestation, which each keyholder checks before it
//! acknowledges (`node`).

use super::{
    dealing::{Manifest, RecipientPublic},
    leaves::Leaves,
    threshold::{self, LeafProof, MAX_LOG_LEAVES, Opening},
    tprf::{self, Parties},
    vrf, xmss,
};
use crate::{
    dkg::{CeremonyId, Faults, MAX_PARTICIPANTS},
    eth::duty::{DutyKind, ValidatorKey},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_cryptography::{
    Signer as _, Verifier as _,
    ed25519::{PrivateKey, PublicKey, Signature},
};
use commonware_utils::ordered::{Quorum as _, Set};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

const RECIPIENT_NAMESPACE: &[u8] = b"_ETH_DVT_SIGNER_PQ_RECIPIENT";
const MANIFEST_NAMESPACE: &[u8] = b"_ETH_DVT_SIGNER_PQ_MANIFEST";
const READY_NAMESPACE: &[u8] = b"_ETH_DVT_SIGNER_PQ_READY";

/// The leaf that the check of a new key signs at. The key's counter starts after it.
pub const CHECK_LEAF: u32 = 0;

fn tagged(tag: &[u8], manifest: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(tag)
        .chain_update(manifest)
        .finalize()
        .into()
}

/// The message every quorum signs at [`CHECK_LEAF`] to end the ceremony of `manifest` (its
/// digest).
///
/// A message of the ceremony's own, not the validator's preregistration: that is signed later,
/// when its format is fixed (docs/research/pq-validator-signatures.md, §6.4).
pub fn check_message(manifest: &[u8; 32]) -> xmss::Message {
    let mut message = [0; xmss::MESSAGE_LEN];
    message[..32].copy_from_slice(&tagged(b"eth-dvt-signer/pq/v1/check/message", manifest));
    message
}

/// The message a key signs for a 32-byte signing root given as 0x-hex: the root, then eight zero
/// bytes, as the `pq` branch of the consensus specs has it.
pub fn message_of(signing_root: &str) -> Option<xmss::Message> {
    let root: [u8; 32] = crate::import::unhex_array(signing_root)?;
    let mut message = [0; xmss::MESSAGE_LEN];
    message[..32].copy_from_slice(&root);
    Some(message)
}

/// The message a key signs for a duty's signing root.
pub fn message_of_root(root: &[u8; 32]) -> xmss::Message {
    let mut message = [0; xmss::MESSAGE_LEN];
    message[..32].copy_from_slice(root);
    message
}

/// What the proof of possession of EIP-8483 signs: the leanXMSS key `key` is registered for
/// the BLS validator key `validator` on the chain `chain_id`.
///
/// `keccak256(POP_DOMAIN ++ chain_id (32 bytes, big endian) ++ validator ++ key)`, then zero
/// bytes up to a message's length. The EIP's text of 2026-12-16 has the key of 36 bytes and
/// four zero bytes; the `pq` branch has 40 and eight since 2026-12-15, and so does this.
pub fn registration_message(
    key: &xmss::PublicKey,
    chain_id: u64,
    validator: &ValidatorKey,
) -> xmss::Message {
    let domain = xmss::keccak(&[b"leanXMSS registration proof of possession v1"]);
    let mut chain = [0; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    message_of_root(&xmss::keccak(&[
        &domain,
        &chain,
        validator,
        &key.to_bytes(),
    ]))
}

/// A leanXMSS key as a validator key, the 48 bytes a deposit names it by (`XMSS_DEPOSIT_PREFIX`
/// of the `pq` branch): eight zero bytes, then the key. A compressed BLS key starts with a
/// byte that is not zero.
pub fn validator_key(key: &xmss::PublicKey) -> ValidatorKey {
    let mut out = [0; 48];
    out[8..].copy_from_slice(&key.to_bytes());
    out
}

/// Whether a validator key is a leanXMSS key ([`validator_key`]).
pub fn is_validator_key(key: &ValidatorKey) -> bool {
    key[..8] == [0; 8]
}

/// Where the validator of the leanXMSS ceremony `number` stands for a ceremony round
/// (`slashing::Validator::round`): no round of a BLS ceremony is this large.
pub fn validator_round(number: u64) -> u64 {
    VALIDATOR_ROUNDS | number
}

/// The number of the leanXMSS ceremony of a validator's round, if it is one's.
pub fn ceremony_of_round(round: u64) -> Option<u64> {
    (round & VALIDATOR_ROUNDS != 0).then_some(round & !VALIDATOR_ROUNDS)
}

const VALIDATOR_ROUNDS: u64 = 1 << 63;

/// Whether a leanXMSS validator key signs duties of `kind`: those of the `pq` branch that
/// `eth::duty` has the signed object of (docs/research/pq-validator-signatures.md, §4.5).
pub fn signs(kind: DutyKind) -> bool {
    matches!(
        kind,
        DutyKind::BlockProposal
            | DutyKind::Attestation
            | DutyKind::PayloadAttestation
            | DutyKind::ExecutionPayloadEnvelope
            | DutyKind::ProposerPreferences
    )
}

/// Where each keyholder starts its search for the randomizer of [`check_message`]. The dealer
/// fixes it with the manifest; the dealer knows the whole key anyway.
pub fn check_base(manifest: &[u8; 32]) -> xmss::Digest {
    let mut base = [0; xmss::N];
    base.copy_from_slice(&tagged(b"eth-dvt-signer/pq/v1/check/base", manifest)[..xmss::N]);
    base
}

/// The quorums of a `t`-of-`n` key that the keyholder `index` is in, in the order it gives its
/// openings.
pub fn quorums_of(n: u8, t: u8, index: u8) -> impl Iterator<Item = Parties> {
    tprf::quorums(n, t).filter(move |quorum| quorum >> index & 1 == 1)
}

/// The key shapes a ceremony may have, `(keyholders, threshold)`: the hash-based threshold PRF
/// gives each keyholder 3 or 15 keys for these, and grows fast beyond.
pub const SHAPES: [(usize, u8); 2] = [(4, 3), (7, 5)];

/// What a ceremony is run with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub id: CeremonyId,
    /// Keyholders needed to sign.
    pub threshold: u8,
    /// The keyholders. A keyholder's share index is its position in this sorted set.
    pub participants: Set<PublicKey>,
    /// The keyholder that makes the key.
    pub dealer: PublicKey,
    /// The key signs at leaves `0..2^log_leaves`.
    pub log_leaves: u8,
    /// The withdrawal credentials the validator will preregister and deposit with. The key is
    /// made for them: to change them the validator makes a new key.
    pub withdrawal_credentials: [u8; 32],
    /// The depth of the VRF tree: [`vrf::DEPTH`] for a validator. A smaller tree is for tests,
    /// and its root is of no use on a chain.
    pub vrf_depth: u8,
}

impl Config {
    /// A ceremony of `participants` with the committee's threshold (`n - f`).
    pub fn new(
        id: CeremonyId,
        participants: Set<PublicKey>,
        dealer: PublicKey,
        log_leaves: u8,
        withdrawal_credentials: [u8; 32],
        vrf_depth: u8,
    ) -> Self {
        Self {
            id,
            threshold: participants.quorum::<Faults>() as u8,
            participants,
            dealer,
            log_leaves,
            withdrawal_credentials,
            vrf_depth,
        }
    }

    /// What the approvers of the ceremony's start read before they sign.
    pub fn describe(&self) -> String {
        let test = if u32::from(self.vrf_depth) == vrf::DEPTH {
            String::new()
        } else {
            format!(
                "; TEST ONLY: a VRF tree of depth {}, not a validator's",
                self.vrf_depth
            )
        };
        format!(
            "start the leanXMSS dealer ceremony {}: a new post-quantum validator key of 2^{} \
             leaves, {} of {} keyholders, for the withdrawal credentials 0x{} (they cannot be \
             changed for this key); node {} makes it and sees the whole key and the VRF seed \
             while it does, so its trusted execution environment is trusted for this key{test}",
            self.id,
            self.log_leaves,
            self.threshold,
            self.participants.len(),
            hex::encode(self.withdrawal_credentials),
            crate::admin::format_key(&self.dealer),
        )
    }

    /// Whether `committee` can run this ceremony.
    fn check(&self, committee: &Set<PublicKey>) -> Result<(), Refusal> {
        if &self.participants != committee {
            return Err(Refusal::Participants);
        }
        let shape = (self.participants.len(), self.threshold);
        if !SHAPES.contains(&shape) || u32::from(self.threshold) != committee.quorum::<Faults>() {
            return Err(Refusal::Shape);
        }
        if self.participants.index(&self.dealer).is_none() {
            return Err(Refusal::Dealer);
        }
        if self.log_leaves > MAX_LOG_LEAVES || u32::from(self.vrf_depth) > vrf::DEPTH {
            return Err(Refusal::Leaves);
        }
        Ok(())
    }

    /// What a keyholder's recipient key is signed for.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// The share index of `participant`, if it is a keyholder.
    pub fn index_of(&self, participant: &PublicKey) -> Option<u8> {
        Some(self.participants.index(participant)?.get() as u8)
    }
}

impl Write for Config {
    fn write(&self, buf: &mut impl BufMut) {
        self.id.write(buf);
        self.threshold.write(buf);
        self.participants.write(buf);
        self.dealer.write(buf);
        self.log_leaves.write(buf);
        buf.put_slice(&self.withdrawal_credentials);
        self.vrf_depth.write(buf);
    }
}

impl Read for Config {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            id: CeremonyId::read(buf)?,
            threshold: u8::read(buf)?,
            participants: Set::read_cfg(buf, &((1..=MAX_PARTICIPANTS.get() as usize).into(), ()))?,
            dealer: PublicKey::read(buf)?,
            log_leaves: u8::read(buf)?,
            withdrawal_credentials: <[u8; 32]>::read(buf)?,
            vrf_depth: u8::read(buf)?,
        })
    }
}

impl EncodeSize for Config {
    fn encode_size(&self) -> usize {
        self.id.encode_size() + 1 + self.participants.encode_size() + PublicKey::SIZE + 1 + 33
    }
}

/// A keyholder's key for the ceremony, signed with its consensus identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub ceremony: CeremonyId,
    pub key: RecipientPublic,
    pub participant: PublicKey,
    pub signature: Signature,
}

impl Recipient {
    fn message(config: &Config, key: &RecipientPublic) -> Vec<u8> {
        [config.digest(), key.digest()].concat()
    }

    pub fn sign(signer: &PrivateKey, config: &Config, key: RecipientPublic) -> Self {
        Self {
            ceremony: config.id.clone(),
            signature: signer.sign(RECIPIENT_NAMESPACE, &Self::message(config, &key)),
            key,
            participant: signer.public_key(),
        }
    }

    fn is_valid(&self, config: &Config) -> bool {
        let message = Self::message(config, &self.key);
        self.participant
            .verify(RECIPIENT_NAMESPACE, &message, &self.signature)
    }
}

/// The dealer's manifest, signed with its consensus identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedManifest {
    pub manifest: Manifest,
    pub signature: Signature,
    /// The record and the path of [`CHECK_LEAF`]: the state checks them against the key.
    pub first: LeafProof,
}

impl SignedManifest {
    pub fn sign(dealer: &PrivateKey, manifest: Manifest, first: LeafProof) -> Self {
        Self {
            signature: dealer.sign(MANIFEST_NAMESPACE, &manifest.digest()),
            manifest,
            first,
        }
    }
}

/// A keyholder's statement, signed with its consensus identity, that it checked the public file
/// and `cpk` against the manifest and opened and stored its share; with its openings of
/// [`check_message`] at [`CHECK_LEAF`], one for each quorum of [`quorums_of`] it.
#[derive(Clone, PartialEq, Eq)]
pub struct Ready {
    pub ceremony: CeremonyId,
    /// The digest of the manifest it acknowledges.
    pub manifest: [u8; 32],
    pub participant: PublicKey,
    pub openings: Vec<Opening>,
    pub signature: Signature,
}

impl Ready {
    pub fn sign(signer: &PrivateKey, manifest: &Manifest, openings: Vec<Opening>) -> Self {
        let digest = manifest.digest();
        Self {
            ceremony: manifest.ceremony.clone(),
            manifest: digest,
            participant: signer.public_key(),
            signature: signer.sign(READY_NAMESPACE, &Self::signed(&digest, &openings)),
            openings,
        }
    }

    /// What the signature is over: the manifest and the openings.
    fn signed(manifest: &[u8; 32], openings: &[Opening]) -> [u8; 32] {
        let mut hasher = Sha256::new().chain_update(manifest);
        for opening in openings {
            hasher.update(opening.as_flattened());
        }
        hasher.finalize().into()
    }
}

impl core::fmt::Debug for Ready {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ready")
            .field("ceremony", &self.ceremony)
            .field("participant", &self.participant)
            .field("openings", &self.openings.len())
            .finish_non_exhaustive()
    }
}

/// A command of the ceremony, ordered by consensus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Start a ceremony. Protected: it needs approvals.
    Start(Config),
    Recipient(Recipient),
    Manifest(SignedManifest),
    Ready(Ready),
    /// Give `message` the next leaf of the ceremony's installed key: the nodes then sign it at
    /// that leaf (`signing`). Protected: no rule of a validator's duties checks the message, so
    /// people do. A message that has a leaf keeps it.
    Sign {
        ceremony: CeremonyId,
        message: xmss::Message,
    },
    /// Give the proof of possession of EIP-8483 the next leaf of the ceremony's installed key
    /// ([`registration_message`]): the key is registered for the BLS validator key `validator`
    /// on the chain `chain_id`. Protected. The state makes the message from the key it holds,
    /// so the approvers approve a chain and a validator, not a hash.
    Register {
        ceremony: CeremonyId,
        chain_id: u64,
        validator: ValidatorKey,
    },
    /// Pass over the leaves of the ceremony's installed key below `leaf`: none of them signs.
    /// For a key whose leaves the anchor refuses after a rollback of the state (`anchor`): its
    /// keyholders open no leaf at or below their mark, and the state would give those out one
    /// duty at a time. Protected: it spends leaves.
    Skip {
        ceremony: CeremonyId,
        leaf: u32,
    },
}

impl Command {
    pub fn is_protected(&self) -> bool {
        !matches!(
            self,
            Self::Recipient(_) | Self::Manifest(_) | Self::Ready(_)
        )
    }

    /// Whether the command starts its ceremony.
    pub fn is_start(&self) -> bool {
        matches!(self, Self::Start(_))
    }

    /// The ceremony the command is for.
    pub fn ceremony(&self) -> &CeremonyId {
        match self {
            Self::Start(config) => &config.id,
            Self::Recipient(recipient) => &recipient.ceremony,
            Self::Manifest(signed) => &signed.manifest.ceremony,
            Self::Ready(ready) => &ready.ceremony,
            Self::Sign { ceremony, .. }
            | Self::Skip { ceremony, .. }
            | Self::Register { ceremony, .. } => ceremony,
        }
    }

    /// The message the command gives a leaf of `key`, the ceremony's installed key.
    pub fn message(&self, key: &xmss::PublicKey) -> Option<xmss::Message> {
        match self {
            Self::Sign { message, .. } => Some(*message),
            Self::Register {
                chain_id,
                validator,
                ..
            } => Some(registration_message(key, *chain_id, validator)),
            _ => None,
        }
    }
}

impl Write for Command {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Start(config) => {
                0u8.write(buf);
                config.write(buf);
            }
            Self::Recipient(recipient) => {
                1u8.write(buf);
                recipient.ceremony.write(buf);
                recipient.key.write(buf);
                recipient.participant.write(buf);
                recipient.signature.write(buf);
            }
            Self::Manifest(signed) => {
                2u8.write(buf);
                signed.manifest.write(buf);
                signed.signature.write(buf);
                signed.first.write(buf);
            }
            Self::Ready(ready) => {
                3u8.write(buf);
                ready.ceremony.write(buf);
                buf.put_slice(&ready.manifest);
                ready.participant.write(buf);
                write_openings(&ready.openings, buf);
                ready.signature.write(buf);
            }
            Self::Sign { ceremony, message } => {
                4u8.write(buf);
                ceremony.write(buf);
                buf.put_slice(message);
            }
            Self::Skip { ceremony, leaf } => {
                5u8.write(buf);
                ceremony.write(buf);
                leaf.write(buf);
            }
            Self::Register {
                ceremony,
                chain_id,
                validator,
            } => {
                6u8.write(buf);
                ceremony.write(buf);
                chain_id.write(buf);
                buf.put_slice(validator);
            }
        }
    }
}

/// The most openings a keyholder gives: the quorums of a 5-of-7 key it is in.
pub(super) const MAX_OPENINGS: usize = 15;

pub(super) fn write_openings(openings: &[Opening], buf: &mut impl BufMut) {
    buf.put_u8(openings.len() as u8);
    for opening in openings {
        buf.put_slice(opening.as_flattened());
    }
}

pub(super) fn read_openings(buf: &mut impl Buf) -> Result<Vec<Opening>, CodecError> {
    let count = usize::from(u8::read(buf)?);
    if count > MAX_OPENINGS {
        return Err(CodecError::InvalidLength(count));
    }
    (0..count).map(|_| Opening::read(buf)).collect()
}

pub(super) fn openings_size(openings: &[Opening]) -> usize {
    1 + openings.len() * xmss::V * xmss::N
}

impl Read for Command {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Start(Config::read(buf)?)),
            1 => Ok(Self::Recipient(Recipient {
                ceremony: CeremonyId::read(buf)?,
                key: RecipientPublic::read(buf)?,
                participant: PublicKey::read(buf)?,
                signature: Signature::read(buf)?,
            })),
            2 => Ok(Self::Manifest(SignedManifest {
                manifest: Manifest::read(buf)?,
                signature: Signature::read(buf)?,
                first: LeafProof::read(buf)?,
            })),
            3 => Ok(Self::Ready(Ready {
                ceremony: CeremonyId::read(buf)?,
                manifest: <[u8; 32]>::read(buf)?,
                participant: PublicKey::read(buf)?,
                openings: read_openings(buf)?,
                signature: Signature::read(buf)?,
            })),
            4 => Ok(Self::Sign {
                ceremony: CeremonyId::read(buf)?,
                message: xmss::Message::read(buf)?,
            }),
            5 => Ok(Self::Skip {
                ceremony: CeremonyId::read(buf)?,
                leaf: u32::read(buf)?,
            }),
            6 => Ok(Self::Register {
                ceremony: CeremonyId::read(buf)?,
                chain_id: u64::read(buf)?,
                validator: ValidatorKey::read(buf)?,
            }),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for Command {
    fn encode_size(&self) -> usize {
        let signed = PublicKey::SIZE + Signature::SIZE;
        1 + match self {
            Self::Start(config) => config.encode_size(),
            Self::Recipient(recipient) => {
                recipient.ceremony.encode_size() + RecipientPublic::SIZE + signed
            }
            Self::Manifest(signed) => {
                signed.manifest.encode_size() + Signature::SIZE + LeafProof::SIZE
            }
            Self::Ready(ready) => {
                ready.ceremony.encode_size() + 32 + signed + openings_size(&ready.openings)
            }
            Self::Sign { ceremony, .. } => ceremony.encode_size() + xmss::MESSAGE_LEN,
            Self::Skip { ceremony, .. } => ceremony.encode_size() + u32::SIZE,
            Self::Register { ceremony, .. } => ceremony.encode_size() + u64::SIZE + 48,
        }
    }
}

/// Where a key signs a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assigned {
    pub leaf: u32,
    /// Whether a validator's duty has the leaf, authorized under slashing protection, and not
    /// a message the approvers approved: a keyholder then checks the duty as it checks one
    /// before a BLS partial.
    pub duty: bool,
}

/// What a command did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Started,
    /// The keyholder of this index has its key in the state.
    Recipient(u8),
    /// The manifest is in the state: the keyholders check their shares.
    Manifest,
    /// The keyholder of this index acknowledged.
    Ready(u8),
    /// Every keyholder acknowledged and every quorum's signature verifies: the key is installed.
    Installed,
    /// Every keyholder acknowledged, and a quorum's signature does not verify: no key.
    Failed,
    /// The message has this leaf of the key.
    Assigned(u32),
    /// The key's next leaf is this one.
    Skipped(u32),
}

/// Why a command did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the keyholders must be the committee")]
    Participants,
    #[error("the key must be 3 of 4 or 5 of 7")]
    Shape,
    #[error("the dealer must be a keyholder")]
    Dealer,
    #[error("too many leaves")]
    Leaves,
    #[error("the ceremony, the keyholder's key or the manifest is already another one")]
    Conflict,
    #[error("no such ceremony")]
    Unknown,
    #[error("not a keyholder of the ceremony")]
    NotParticipant,
    #[error("the signature does not verify")]
    Signature,
    #[error("the ceremony is not at this step")]
    Step,
    #[error("the manifest does not match the ceremony or the keyholders' keys")]
    Manifest,
    #[error("not one opening for each quorum of the keyholder")]
    Openings,
    #[error("the ceremony has no installed key")]
    NotInstalled,
    #[error("every leaf of the key is used")]
    Exhausted,
}

/// What the check of the key needs until it is made.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Check {
    first: LeafProof,
    /// The randomizer of [`check_message`]: the first from [`check_base`] that gives a codeword.
    randomizer: xmss::Digest,
    /// Each keyholder's openings, by index.
    openings: Vec<Option<Vec<Opening>>>,
}

pub type Outcome = Result<Progress, Refusal>;

/// A ceremony and how far it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ceremony {
    /// Ceremonies are numbered in the order they start.
    pub number: u64,
    pub config: Config,
    /// The block that started it.
    pub height: u64,
    /// Each keyholder's key, by index.
    recipients: Vec<Option<RecipientPublic>>,
    manifest: Option<Manifest>,
    /// The keyholders that acknowledged, bit `i` for index `i`.
    ready: u16,
    /// From the manifest until the key is checked.
    check: Option<Box<Check>>,
    /// The check failed: this ceremony installs no key.
    failed: bool,
    /// The leaf counter of the installed key.
    leaves: Option<Leaves>,
}

impl Ceremony {
    /// Every keyholder's key, once all are in the state: what the dealer seals the shares to.
    pub fn recipients(&self) -> Option<Vec<&RecipientPublic>> {
        self.recipients.iter().map(Option::as_ref).collect()
    }

    /// The key of the keyholder `index`, once it is in the state.
    pub fn recipient(&self, index: u8) -> Option<&RecipientPublic> {
        self.recipients.get(usize::from(index))?.as_ref()
    }

    /// Whether the keyholder `index` acknowledged.
    pub fn is_ready(&self, index: u8) -> bool {
        self.ready & (1 << index) != 0
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// The ceremony as the API shows it (`GET /pq/status/{ceremony_id}`).
    pub fn status(&self) -> serde_json::Value {
        let config = &self.config;
        let installed = self.installed();
        serde_json::json!({
            "ceremony_id": config.id.to_string(),
            "number": self.number,
            "height": self.height,
            "threshold": config.threshold,
            "participants": config.participants.iter().map(crate::admin::format_key).collect::<Vec<_>>(),
            "dealer": crate::admin::format_key(&config.dealer),
            "log_leaves": config.log_leaves,
            "withdrawal_credentials": format!("0x{}", hex::encode(config.withdrawal_credentials)),
            "vrf_depth": config.vrf_depth,
            "vrf_root": self.manifest.as_ref().map(|manifest| format!("0x{}", hex::encode(manifest.vrf_root))),
            // By share index: who published its key, and who acknowledged its share.
            "recipients": self.recipients.iter().map(Option::is_some).collect::<Vec<_>>(),
            "manifest_digest": self.manifest.as_ref().map(|manifest| format!("0x{}", hex::encode(manifest.digest()))),
            "ready": (0..self.recipients.len() as u8).map(|index| self.is_ready(index)).collect::<Vec<_>>(),
            "failed": self.failed,
            "installed": installed.is_some(),
            "public_key": installed.map(|(key, _)| format!("0x{}", hex::encode(key.to_bytes()))),
            "leaves_remaining": installed.map(|(_, leaves)| leaves.remaining()),
            "next_leaf": installed.map(|(_, leaves)| leaves.next()),
        })
    }

    /// Whether the check of the key failed: the ceremony is over, without a key.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// The key and its leaf counter, once installed.
    pub fn installed(&self) -> Option<(xmss::PublicKey, &Leaves)> {
        Some((self.manifest.as_ref()?.key, self.leaves.as_ref()?))
    }

    fn publish(&mut self, recipient: &Recipient) -> Outcome {
        let index = self
            .config
            .index_of(&recipient.participant)
            .ok_or(Refusal::NotParticipant)?;
        if !recipient.is_valid(&self.config) {
            return Err(Refusal::Signature);
        }
        let slot = &mut self.recipients[usize::from(index)];
        match slot {
            Some(key) if *key != recipient.key => return Err(Refusal::Conflict),
            Some(_) => {}
            // The dealer may have sealed to the keys it saw: none is added after the manifest.
            None if self.manifest.is_some() => return Err(Refusal::Step),
            None => *slot = Some(recipient.key.clone()),
        }
        Ok(Progress::Recipient(index))
    }

    fn deal(&mut self, signed: &SignedManifest) -> Outcome {
        let manifest = &signed.manifest;
        let digest = manifest.digest();
        if !self
            .config
            .dealer
            .verify(MANIFEST_NAMESPACE, &digest, &signed.signature)
        {
            return Err(Refusal::Signature);
        }
        if let Some(stored) = &self.manifest {
            return if stored == manifest {
                Ok(Progress::Manifest)
            } else {
                Err(Refusal::Conflict)
            };
        }
        let Some(recipients) = self.recipients() else {
            return Err(Refusal::Step);
        };
        let members = self.config.participants.iter().zip(recipients);
        let matches = manifest.threshold == self.config.threshold
            && manifest.log_leaves == self.config.log_leaves
            && manifest.members.len() == self.config.participants.len()
            && manifest
                .members
                .iter()
                .zip(members)
                .all(|(member, (identity, key))| {
                    member.identity == *identity && member.recipient == key.digest()
                });
        if !matches {
            return Err(Refusal::Manifest);
        }
        // What the check of the key needs: the first leaf's record and path, which must be the
        // key's, and the randomizer every keyholder will find.
        let randomizer =
            manifest
                .key
                .grind(CHECK_LEAF, &check_base(&digest), &check_message(&digest));
        let (true, Some((randomizer, _))) =
            (signed.first.is_for(&manifest.key, CHECK_LEAF), randomizer)
        else {
            return Err(Refusal::Manifest);
        };
        self.check = Some(Box::new(Check {
            first: signed.first.clone(),
            randomizer,
            openings: vec![None; self.config.participants.len()],
        }));
        self.manifest = Some(manifest.clone());
        Ok(Progress::Manifest)
    }

    fn ready(&mut self, ready: &Ready) -> Outcome {
        let index = self
            .config
            .index_of(&ready.participant)
            .ok_or(Refusal::NotParticipant)?;
        let Some(manifest) = &self.manifest else {
            return Err(Refusal::Step);
        };
        if manifest.digest() != ready.manifest {
            return Err(Refusal::Manifest);
        }
        let signed = Ready::signed(&ready.manifest, &ready.openings);
        if !ready
            .participant
            .verify(READY_NAMESPACE, &signed, &ready.signature)
        {
            return Err(Refusal::Signature);
        }
        let (n, t) = (self.config.participants.len() as u8, self.config.threshold);
        if ready.openings.len() != quorums_of(n, t, index).count() {
            return Err(Refusal::Openings);
        }
        // A keyholder's first acknowledgment stands; after the check nothing changes.
        let Some(check) = &mut self.check else {
            return Ok(if self.failed {
                Progress::Failed
            } else {
                Progress::Installed
            });
        };
        check.openings[usize::from(index)].get_or_insert_with(|| ready.openings.clone());
        self.ready |= 1 << index;
        let Some(openings) = check.openings.iter().cloned().collect::<Option<Vec<_>>>() else {
            return Ok(Progress::Ready(index));
        };

        // Every quorum's signature, from the openings its keyholders gave for it.
        let message = check_message(&ready.manifest);
        let verifies = tprf::quorums(n, t).all(|quorum| {
            let of_quorum: Vec<Opening> = (0..n)
                .filter(|member| quorum >> member & 1 == 1)
                .map(|member| {
                    let at = quorums_of(n, t, member).position(|other| other == quorum);
                    openings[usize::from(member)][at.expect("the member is in the quorum")]
                })
                .collect();
            let (key, proof) = (&manifest.key, &check.first);
            threshold::combine_at(
                key,
                proof,
                CHECK_LEAF,
                &check.randomizer,
                &message,
                &of_quorum,
            )
            .is_some()
        });
        self.check = None;
        if !verifies {
            self.failed = true;
            return Ok(Progress::Failed);
        }
        let mut leaves = Leaves::new(1 << manifest.log_leaves);
        leaves.take();
        self.leaves = Some(leaves);
        Ok(Progress::Installed)
    }
}

fn write_option<T: Write>(value: &Option<T>, buf: &mut impl BufMut) {
    match value {
        Some(value) => {
            1u8.write(buf);
            value.write(buf);
        }
        None => 0u8.write(buf),
    }
}

fn read_option<T: Read<Cfg = ()>>(buf: &mut impl Buf) -> Result<Option<T>, CodecError> {
    match u8::read(buf)? {
        0 => Ok(None),
        1 => Ok(Some(T::read(buf)?)),
        tag => Err(CodecError::InvalidEnum(tag)),
    }
}

fn option_size<T: EncodeSize>(value: &Option<T>) -> usize {
    1 + value.as_ref().map_or(0, EncodeSize::encode_size)
}

impl Write for Ceremony {
    fn write(&self, buf: &mut impl BufMut) {
        self.number.write(buf);
        self.config.write(buf);
        self.height.write(buf);
        for recipient in &self.recipients {
            write_option(recipient, buf);
        }
        write_option(&self.manifest, buf);
        self.ready.write(buf);
        match &self.check {
            Some(check) => {
                1u8.write(buf);
                check.first.write(buf);
                buf.put_slice(&check.randomizer);
                for openings in &check.openings {
                    write_openings(openings.as_deref().unwrap_or_default(), buf);
                }
            }
            None => 0u8.write(buf),
        }
        self.failed.write(buf);
        write_option(&self.leaves, buf);
    }
}

impl Read for Ceremony {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let number = u64::read(buf)?;
        let config = Config::read(buf)?;
        Ok(Self {
            number,
            height: u64::read(buf)?,
            recipients: (0..config.participants.len())
                .map(|_| read_option(buf))
                .collect::<Result<_, _>>()?,
            manifest: read_option(buf)?,
            ready: u16::read(buf)?,
            check: match u8::read(buf)? {
                0 => None,
                1 => Some(Box::new(Check {
                    first: LeafProof::read(buf)?,
                    randomizer: xmss::Digest::read(buf)?,
                    // A keyholder that acknowledged gave at least one opening.
                    openings: (0..config.participants.len())
                        .map(|_| Ok(Some(read_openings(buf)?).filter(|given| !given.is_empty())))
                        .collect::<Result<_, CodecError>>()?,
                })),
                tag => return Err(CodecError::InvalidEnum(tag)),
            },
            failed: bool::read(buf)?,
            leaves: read_option(buf)?,
            config,
        })
    }
}

impl EncodeSize for Ceremony {
    fn encode_size(&self) -> usize {
        2 * u64::SIZE
            + self.config.encode_size()
            + self.recipients.iter().map(option_size).sum::<usize>()
            + option_size(&self.manifest)
            + u16::SIZE
            + 1
            + self.check.as_ref().map_or(0, |check| {
                let openings = check.openings.iter();
                LeafProof::SIZE
                    + xmss::N
                    + openings
                        .map(|given| openings_size(given.as_deref().unwrap_or_default()))
                        .sum::<usize>()
            })
            + bool::SIZE
            + option_size(&self.leaves)
    }
}

/// Every ceremony of the replicated state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct State {
    ceremonies: BTreeMap<CeremonyId, Ceremony>,
    /// Where each message of a key is signed, by the ceremony's number.
    assigned: BTreeMap<(u64, xmss::Message), Assigned>,
}

impl State {
    /// Applies `command` of the block `height`, with `committee` the consensus committee. After
    /// `Ok`, the ceremony of the command may have changed.
    pub fn apply(&mut self, command: &Command, committee: &Set<PublicKey>, height: u64) -> Outcome {
        if let Command::Start(config) = command {
            if let Some(existing) = self.ceremonies.get(&config.id) {
                return if existing.config == *config {
                    Ok(Progress::Started)
                } else {
                    Err(Refusal::Conflict)
                };
            }
            config.check(committee)?;
            let ceremony = Ceremony {
                number: self.ceremonies.len() as u64,
                config: config.clone(),
                height,
                recipients: vec![None; config.participants.len()],
                manifest: None,
                ready: 0,
                check: None,
                failed: false,
                leaves: None,
            };
            self.ceremonies.insert(config.id.clone(), ceremony);
            return Ok(Progress::Started);
        }
        let ceremony = self
            .ceremonies
            .get_mut(command.ceremony())
            .ok_or(Refusal::Unknown)?;
        match command {
            Command::Start(_) => unreachable!("handled above"),
            Command::Recipient(recipient) => ceremony.publish(recipient),
            Command::Manifest(signed) => ceremony.deal(signed),
            Command::Ready(ready) => ceremony.ready(ready),
            Command::Sign { .. } | Command::Register { .. } => {
                let (key, _) = ceremony.installed().ok_or(Refusal::NotInstalled)?;
                let message = command.message(&key).expect("a command that signs");
                let assigned = Self::assign(&mut self.assigned, ceremony, &message, false)?;
                Ok(Progress::Assigned(assigned.leaf))
            }
            Command::Skip { leaf, .. } => {
                let leaves = ceremony.leaves.as_mut().ok_or(Refusal::NotInstalled)?;
                leaves.skip_to(*leaf);
                Ok(Progress::Skipped(leaves.next()))
            }
        }
    }

    /// The leaf of `message`: the one it has, or the key's next.
    fn assign(
        assigned: &mut BTreeMap<(u64, xmss::Message), Assigned>,
        ceremony: &mut Ceremony,
        message: &xmss::Message,
        duty: bool,
    ) -> Result<Assigned, Refusal> {
        let at = (ceremony.number, *message);
        if let Some(assigned) = assigned.get(&at) {
            return Ok(*assigned);
        }
        let leaves = ceremony.leaves.as_mut().ok_or(Refusal::NotInstalled)?;
        let leaf = leaves.take().ok_or(Refusal::Exhausted)?;
        let new = Assigned { leaf, duty };
        assigned.insert(at, new);
        Ok(new)
    }

    /// The ceremony numbered `number`.
    pub fn by_number(&self, number: u64) -> Option<&Ceremony> {
        self.ceremonies
            .values()
            .find(|ceremony| ceremony.number == number)
    }

    /// Gives the duty message `message` of the validator of the ceremony `number` its leaf, as
    /// [`Command::Sign`] gives an approved message one: the block that authorizes the duty
    /// under slashing protection calls this. The ceremony, as it is after.
    pub fn assign_duty(
        &mut self,
        number: u64,
        message: &xmss::Message,
    ) -> Result<(Assigned, &Ceremony), Refusal> {
        let ceremony = self
            .ceremonies
            .values_mut()
            .find(|ceremony| ceremony.number == number)
            .ok_or(Refusal::Unknown)?;
        let assigned = Self::assign(&mut self.assigned, ceremony, message, true)?;
        Ok((assigned, ceremony))
    }

    /// Whether [`Self::assign_duty`] would give `message` a leaf.
    pub fn has_leaf_for(&self, number: u64, message: &xmss::Message) -> bool {
        self.assigned.contains_key(&(number, *message))
            || self
                .by_number(number)
                .and_then(|ceremony| ceremony.leaves.as_ref())
                .is_some_and(|leaves| leaves.remaining() > 0)
    }

    /// The leaf that the key of the ceremony `id` signs `message` at, if it has one.
    pub fn assigned(&self, id: &CeremonyId, message: &xmss::Message) -> Option<Assigned> {
        let number = self.ceremonies.get(id)?.number;
        self.assigned.get(&(number, *message)).copied()
    }

    /// Puts back an assignment read from disk.
    pub fn restore_assigned(&mut self, number: u64, message: xmss::Message, assigned: Assigned) {
        self.assigned.insert((number, message), assigned);
    }

    pub fn get(&self, id: &CeremonyId) -> Option<&Ceremony> {
        self.ceremonies.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Ceremony> {
        self.ceremonies.values()
    }

    /// Puts back a ceremony read from disk.
    pub fn restore(&mut self, ceremony: Ceremony) {
        self.ceremonies.insert(ceremony.config.id.clone(), ceremony);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pq/state.rs"]
pub(crate) mod tests;

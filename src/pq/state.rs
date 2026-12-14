//! The dealer ceremony of a threshold leanXMSS key in the replicated state: public data only.
//!
//! ```text
//! approved Start ──> each keyholder: Recipient (its key for this ceremony, signed)
//!                ──> the dealer, once it has all n keys: Manifest (signed)
//!                ──> each keyholder, once it checked and stored its share: Ready (signed)
//!                ──> with all n: the key is installed, with its leaf counter
//! ```
//!
//! Strict, as the BLS DKG is: every keyholder publishes a key and acknowledges, a keyholder's
//! first key and the dealer's first manifest stand, and nothing replaces them. A ceremony that
//! stops never installs a key; a new ceremony makes a new one.
//!
//! What this does not check, and later steps add (docs/research/pq-validator-signatures.md,
//! §5.1): the dealer's attestation, and a signature by the new key.

use super::{
    dealing::{Manifest, RecipientPublic},
    leaves::Leaves,
    threshold::MAX_LOG_LEAVES,
    xmss,
};
use crate::dkg::{CeremonyId, Faults, MAX_PARTICIPANTS};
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
}

impl Config {
    /// A ceremony of `participants` with the committee's threshold (`n - f`).
    pub fn new(
        id: CeremonyId,
        participants: Set<PublicKey>,
        dealer: PublicKey,
        log_leaves: u8,
    ) -> Self {
        Self {
            id,
            threshold: participants.quorum::<Faults>() as u8,
            participants,
            dealer,
            log_leaves,
        }
    }

    /// What the approvers of the ceremony's start read before they sign.
    pub fn describe(&self) -> String {
        format!(
            "start the leanXMSS dealer ceremony {}: a new post-quantum validator key of 2^{} \
             leaves, {} of {} keyholders; node {} makes it and sees the whole key while it \
             does, so its trusted execution environment is trusted for this key",
            self.id,
            self.log_leaves,
            self.threshold,
            self.participants.len(),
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
        if self.log_leaves > MAX_LOG_LEAVES {
            return Err(Refusal::Leaves);
        }
        Ok(())
    }

    /// What a keyholder's recipient key is signed for.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    fn index_of(&self, participant: &PublicKey) -> Option<u8> {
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
        })
    }
}

impl EncodeSize for Config {
    fn encode_size(&self) -> usize {
        self.id.encode_size() + 1 + self.participants.encode_size() + PublicKey::SIZE + 1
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
}

impl SignedManifest {
    pub fn sign(dealer: &PrivateKey, manifest: Manifest) -> Self {
        Self {
            signature: dealer.sign(MANIFEST_NAMESPACE, &manifest.digest()),
            manifest,
        }
    }
}

/// A keyholder's statement, signed with its consensus identity, that it checked the public file
/// and `cpk` against the manifest and opened and stored its share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    pub ceremony: CeremonyId,
    /// The digest of the manifest it acknowledges.
    pub manifest: [u8; 32],
    pub participant: PublicKey,
    pub signature: Signature,
}

impl Ready {
    pub fn sign(signer: &PrivateKey, manifest: &Manifest) -> Self {
        let digest = manifest.digest();
        Self {
            ceremony: manifest.ceremony.clone(),
            manifest: digest,
            participant: signer.public_key(),
            signature: signer.sign(READY_NAMESPACE, &digest),
        }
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
}

impl Command {
    pub fn is_protected(&self) -> bool {
        matches!(self, Self::Start(_))
    }

    /// The ceremony the command is for.
    pub fn ceremony(&self) -> &CeremonyId {
        match self {
            Self::Start(config) => &config.id,
            Self::Recipient(recipient) => &recipient.ceremony,
            Self::Manifest(signed) => &signed.manifest.ceremony,
            Self::Ready(ready) => &ready.ceremony,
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
            }
            Self::Ready(ready) => {
                3u8.write(buf);
                ready.ceremony.write(buf);
                buf.put_slice(&ready.manifest);
                ready.participant.write(buf);
                ready.signature.write(buf);
            }
        }
    }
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
            })),
            3 => Ok(Self::Ready(Ready {
                ceremony: CeremonyId::read(buf)?,
                manifest: <[u8; 32]>::read(buf)?,
                participant: PublicKey::read(buf)?,
                signature: Signature::read(buf)?,
            })),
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
            Self::Manifest(signed) => signed.manifest.encode_size() + Signature::SIZE,
            Self::Ready(ready) => ready.ceremony.encode_size() + 32 + signed,
        }
    }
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
    /// Every keyholder acknowledged: the key is installed.
    Installed,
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
            // By share index: who published its key, and who acknowledged its share.
            "recipients": self.recipients.iter().map(Option::is_some).collect::<Vec<_>>(),
            "manifest_digest": self.manifest.as_ref().map(|manifest| format!("0x{}", hex::encode(manifest.digest()))),
            "ready": (0..self.recipients.len() as u8).map(|index| self.is_ready(index)).collect::<Vec<_>>(),
            "installed": installed.is_some(),
            "public_key": installed.map(|(key, _)| format!("0x{}", hex::encode(key.to_bytes()))),
            "leaves_remaining": installed.map(|(_, leaves)| leaves.remaining()),
        })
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
        if !ready
            .participant
            .verify(READY_NAMESPACE, &ready.manifest, &ready.signature)
        {
            return Err(Refusal::Signature);
        }
        self.ready |= 1 << index;
        if self.ready.count_ones() as usize != self.config.participants.len() {
            return Ok(Progress::Ready(index));
        }
        self.leaves
            .get_or_insert_with(|| Leaves::new(1 << manifest.log_leaves));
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
            + option_size(&self.leaves)
    }
}

/// Every ceremony of the replicated state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct State {
    ceremonies: BTreeMap<CeremonyId, Ceremony>,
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
        }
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

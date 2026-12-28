//! One node's side of a dealer ceremony: what it does when the ceremony changes in the committed
//! state ([`Node::advance`]), and the files and the share it keeps.
//!
//! - A keyholder makes its key for the ceremony and publishes it.
//! - The dealer, once every key is published, makes the threshold key, writes the public file,
//!   `cpk` and one sealed share per keyholder, and publishes the manifest.
//! - A keyholder, once the manifest is committed, fetches the public file and `cpk` from a
//!   [`Source`] and checks them against the manifest, opens and stores its share, and
//!   acknowledges.
//! - With each share the dealer sends the seed of the validator's VRF tree, whose root is in
//!   the manifest. A keyholder builds the whole tree from the seed (minutes on every core but
//!   one, for a tree of depth 32), acknowledges only if the root is the manifest's, and keeps
//!   the seed with its share and the tree's upper levels.
//! - A sealed dealer attests the manifest: its platform's evidence for its identity with the
//!   manifest's digest as the nonce. A keyholder that has a policy ([`Trust`]) acknowledges only
//!   a manifest whose dealer shows such evidence, of an image and a configuration the policy
//!   allows. Without a policy it checks nothing.
//!
//! A keyholder's key for a ceremony lives in memory only. A node that restarts during a ceremony
//! cannot finish it ([`Error::Lost`]): the ceremony is run again.
//!
//! Not here: the link to the engine and the transport behind [`Source`]
//! (docs/research/pq-validator-signatures.md, §5.1).

use super::{
    dealing::{self, Manifest, Member, RecipientKey, Sealed},
    keyholder::Keyholder,
    state::{self, Ceremony, Command, Ready, Recipient, SignedManifest},
    threshold::{self, Dealing, Opening, Public, RECORD_LEN},
    tprf::Share,
    vrf,
};
use crate::{
    attestation::{
        Attester, Statement,
        check::{self, Policy, VcekCache},
        verify::{Jwks, fetch_google_jwks},
    },
    dkg::CeremonyId,
    vault::Cipher,
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_macros::select;
use commonware_runtime::{Blob as _, Clock, Spawner, Storage};
use commonware_utils::ordered::Quorum as _;
use rand_core::CryptoRng;
use std::{
    collections::BTreeMap,
    future::Future,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// Bytes of one read at most: what fits a p2p message with room to spare.
pub const PIECE: u32 = 512 * 1024;
const _: () = assert!(threshold::CHUNK_LEAVES * RECORD_LEN <= PIECE as usize);
/// `cpk` is synced every this many chunks (about 20 MB) as it is written. One sync of the whole
/// file at the end held every other sync on the disk, consensus's among them, for seconds.
const SYNC_CHUNKS: u64 = 64;
const SYNC_BYTES: u64 = SYNC_CHUNKS * (threshold::CHUNK_LEAVES * RECORD_LEN) as u64;
/// How long a keyholder waits for the dealer's `cpk` (about 1.3 GB at 2^18 leaves) before it
/// tries again at a later block.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a keyholder's step that takes seconds may wait: a write of a file, the opening of
/// the check leaf.
const STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// A file of a ceremony that a node serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum File {
    /// The encoded public file.
    Public,
    Cpk,
    /// The encoded sealed share of the keyholder of this index. Only the dealer has it.
    Sealed(u8),
    /// The dealer's attestation of the manifest: its [`Statement`] as JSON, `null` if the dealer
    /// is not a sealed node.
    Attestation,
}

impl File {
    fn name(self, ceremony: &CeremonyId) -> Vec<u8> {
        match self {
            Self::Public => name(ceremony, "public"),
            Self::Cpk => name(ceremony, "cpk"),
            Self::Sealed(index) => name(ceremony, &format!("sealed.{index}")),
            Self::Attestation => name(ceremony, "attestation"),
        }
    }
}

/// Where a keyholder gets the dealer's files.
pub trait Source {
    /// The bytes of `file` from `offset`: `len` of them, or fewer at the end of the file. `None`
    /// if the file or the offset is not there (yet).
    fn read(
        &self,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Option<Vec<u8>>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("this node has no key for the ceremony: it restarted, or the published key is not its")]
    Lost,
    #[error("the dealer's {0} is not available")]
    Missing(&'static str),
    #[error("{0} did not finish in time")]
    TimedOut(&'static str),
    #[error("the dealer's {0} does not match the manifest")]
    Dealer(&'static str),
    #[error("the dealer's attestation: {0}")]
    Attestation(String),
    #[error("the stored share cannot be read")]
    Share,
    #[error(transparent)]
    Dealing(#[from] dealing::Error),
    #[error("key generation: {0}")]
    Deal(#[from] std::io::Error),
    #[error("storage: {0}")]
    Storage(#[from] commonware_runtime::Error),
}

/// What a keyholder demands of a dealer's attestation.
pub struct Trust {
    pub policy: Policy,
    /// The issuer's key set for a `gcp-tdx` policy; without one, Google's is fetched.
    pub jwks: Option<Jwks>,
    vceks: VcekCache,
}

impl Trust {
    pub fn new(policy: Policy, jwks: Option<Jwks>) -> Self {
        Self {
            policy,
            jwks,
            vceks: VcekCache::default(),
        }
    }
}

pub struct Node<E: Storage + Spawner + Clock> {
    context: E,
    /// The partition of the files; `<partition>-openings` holds the keyholders' records.
    partition: String,
    signer: PrivateKey,
    /// The vault's cipher: with one, the share is sealed at rest.
    cipher: Option<Cipher>,
    /// This node's key for each ceremony it takes part in.
    keys: BTreeMap<CeremonyId, RecipientKey>,
    /// The manifests this node dealt.
    dealt: BTreeMap<CeremonyId, SignedManifest>,
    /// This node's openings for the check of each ceremony's key, once made.
    openings: BTreeMap<CeremonyId, Vec<Opening>>,
    /// As a dealer: what attests this node's manifests.
    attester: Option<Arc<Attester>>,
    /// As a keyholder: the policy for a dealer's attestation.
    trust: Option<Trust>,
}

fn name(ceremony: &CeremonyId, suffix: &str) -> Vec<u8> {
    format!("{ceremony}.{suffix}").into_bytes()
}

impl<E: Storage + Spawner + Clock> Node<E> {
    pub fn new(context: E, partition: String, signer: PrivateKey, cipher: Option<Cipher>) -> Self {
        Self {
            context,
            partition,
            signer,
            cipher,
            keys: BTreeMap::new(),
            dealt: BTreeMap::new(),
            openings: BTreeMap::new(),
            attester: None,
            trust: None,
        }
    }

    /// With this node's attester, for the manifests it deals, and its policy for the dealers
    /// whose manifests it acknowledges.
    pub fn attested(mut self, attester: Option<Arc<Attester>>, trust: Option<Trust>) -> Self {
        self.attester = attester;
        self.trust = trust;
        self
    }

    /// `future`, or [`Error::TimedOut`] once `limit` passes: the actor tries again at a later
    /// block.
    async fn within<T>(
        &self,
        step: &'static str,
        limit: Duration,
        future: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        select! {
            result = future => result,
            _ = self.context.sleep(limit) => {
                tracing::warn!(step, ?limit, "leanXMSS ceremony: a step did not finish in time");
                Err(Error::TimedOut(step))
            },
        }
    }

    async fn put(&self, name: &[u8], bytes: Vec<u8>) -> Result<(), Error> {
        let (blob, _) = self.context.open(&self.partition, name).await?;
        blob.resize(bytes.len() as u64).await?;
        blob.write_at(0, bytes, Default::default()).await?;
        blob.sync().await?;
        Ok(())
    }

    /// The bytes of a file from `offset`, `len` of them or fewer at its end; all of it without a
    /// range. `None` if the file or the offset is not there.
    async fn get(&self, name: &[u8], range: Option<(u64, usize)>) -> Option<Vec<u8>> {
        let (blob, size) = self.context.open(&self.partition, name).await.ok()?;
        let (offset, len) = range.unwrap_or((0, size as usize));
        let rest = size.checked_sub(offset).filter(|rest| *rest > 0)?;
        let len = len.min(usize::try_from(rest).unwrap_or(usize::MAX));
        let read = blob.read_at(offset, len, Default::default()).await.ok()?;
        Some(read.coalesce().as_ref().to_vec())
    }

    /// What this node submits next for `ceremony`, as committed: at most one command, and the
    /// same one again until the state shows it. `source` is where the dealer's files are; the
    /// dealer itself reads its own.
    ///
    /// The dealer's call returns when the key is made: the key is made off the calling task, on
    /// all cores but one, and `cpk` goes to the disk chunk by chunk, on the dealer and on a keyholder.
    pub async fn advance(
        &mut self,
        ceremony: &Ceremony,
        source: &impl Source,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<Command>, Error> {
        let config = &ceremony.config;
        let id = &config.id;
        let me = self.signer.public_key();
        let Some(index) = config.participants.index(&me) else {
            return Ok(None);
        };
        let index = index.get() as u8;
        if ceremony.installed().is_some() || ceremony.failed() {
            return Ok(None);
        }

        match (ceremony.recipient(index), self.keys.get(id)) {
            (None, None) => {
                self.keys.insert(id.clone(), RecipientKey::generate()?);
            }
            (None, Some(_)) => {}
            (Some(published), Some(key)) if published == key.public() => {}
            (Some(_), _) => return Err(Error::Lost),
        }
        let key = &self.keys[id];
        if ceremony.recipient(index).is_none() {
            let recipient = Recipient::sign(&self.signer, config, key.public().clone());
            return Ok(Some(Command::Recipient(recipient)));
        }

        let is_dealer = config.dealer == me;
        let Some(manifest) = ceremony.manifest() else {
            let recipients = ceremony.recipients();
            let (true, Some(recipients)) = (is_dealer, recipients) else {
                return Ok(None);
            };
            if let Some(signed) = self.dealt.get(id) {
                return Ok(Some(Command::Manifest(signed.clone())));
            }
            let shape = (config.participants.len() as u8, config.threshold);
            let mut dealing = Dealing::new(rng, shape.0, shape.1, config.log_leaves)?;
            let (partition, cpk) = (self.partition.clone(), name(id, "cpk"));
            let len = (RECORD_LEN as u64) << config.log_leaves;
            let made = self
                .context
                .child("deal")
                .dedicated()
                .spawn(move |context| async move {
                    let (blob, _) = context.open(&partition, &cpk).await?;
                    blob.resize(len).await?;
                    let mut offset = 0;
                    let mut first = Vec::new();
                    // One core stays free for the node's other work.
                    let threads = std::thread::available_parallelism().map_or(1, usize::from);
                    let threads = threads.saturating_sub(1).max(1);
                    loop {
                        let chunks = dealing.chunks(threads);
                        if chunks.is_empty() {
                            break;
                        }
                        for chunk in chunks {
                            if offset == 0 {
                                first = chunk[..RECORD_LEN].to_vec();
                            }
                            let next = offset + chunk.len() as u64;
                            blob.write_at(offset, chunk, Default::default()).await?;
                            offset = next;
                            if offset % SYNC_BYTES == 0 {
                                blob.sync().await?;
                            }
                        }
                    }
                    blob.sync().await?;
                    Ok::<_, commonware_runtime::Error>((dealing.finish(), first))
                });
            let (dealt, first) = made.await??;
            let mut seed = Zeroizing::new([0; 32]);
            rng.fill_bytes(&mut seed[..]);
            let tree = self.vrf_tree(&seed, config.vrf_depth).await?;
            self.put(&name(id, "vrf"), tree.to_bytes()).await?;
            let first: &[u8; RECORD_LEN] = first[..].try_into().expect("one record");
            let first = dealt.public.proof(state::CHECK_LEAF, first);
            let first = first.expect("the key has the leaf");
            let members = config.participants.iter().zip(&recipients);
            let members = members
                .map(|(identity, key)| Member {
                    identity: identity.clone(),
                    recipient: key.digest(),
                })
                .collect();
            let (threshold, root) = (config.threshold, tree.validator_root());
            let manifest = Manifest::new(id.clone(), threshold, members, &dealt.public, root);
            for (share, recipient) in dealt.shares.iter().zip(recipients) {
                let sealed = dealing::seal(share, &seed, &manifest, recipient)?;
                let name = name(id, &format!("sealed.{}", share.index()));
                self.put(&name, sealed.encode().to_vec()).await?;
            }
            self.put(&name(id, "public"), dealt.public.encode().to_vec())
                .await?;
            let statement = match &self.attester {
                Some(attester) => Some(attester.statement(&manifest.digest()).await),
                None => None,
            };
            let statement = statement.transpose().map_err(Error::Attestation)?;
            let statement = statement.filter(|statement| statement.evidence.is_some());
            let statement = serde_json::to_vec(&statement).expect("serializable");
            self.put(&File::Attestation.name(id), statement).await?;
            let signed = SignedManifest::sign(&self.signer, manifest, first);
            self.dealt.insert(id.clone(), signed.clone());
            return Ok(Some(Command::Manifest(signed)));
        };

        if ceremony.is_ready(index) {
            return Ok(None);
        }
        if self.get(&name(id, "share"), None).await.is_none() {
            let sealed = if is_dealer {
                self.read(id, File::Sealed(index), 0, PIECE).await
            } else {
                self.check_dealer(&config.dealer, manifest, source).await?;
                let fetch = self.fetch(manifest, source);
                self.within("the fetch of cpk", FETCH_TIMEOUT, fetch)
                    .await?;
                tracing::info!(ceremony = %id, "leanXMSS ceremony: the dealer's cpk is stored");
                source.read(id, File::Sealed(index), 0, PIECE).await
            };
            let sealed = sealed.ok_or(Error::Missing("sealed share"))?;
            let sealed = Sealed::decode(Copying(&sealed)).map_err(|_| Error::Dealer("share"))?;
            let (share, seed) = dealing::open(&sealed, manifest, index, key)?;
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the share opens");
            // The VRF tree of the seed must be the manifest's. The dealer has its tree already.
            // No limit on its build: at the validator's depth it takes hours.
            let tree = match self.get(&name(id, "vrf"), None).await {
                Some(bytes) => vrf::Tree::from_bytes(&bytes).ok_or(Error::Share)?,
                None => self.vrf_tree(&seed, config.vrf_depth).await?,
            };
            if tree.validator_root() != manifest.vrf_root {
                return Err(Error::Dealer("VRF seed"));
            }
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the VRF tree is the manifest's");
            let file = name(id, "vrf");
            let put = self.put(&file, tree.to_bytes());
            self.within("the write of the VRF tree", STEP_TIMEOUT, put)
                .await?;
            let plaintext = Zeroizing::new([&seed[..], &share.encode()].concat());
            let stored = match &self.cipher {
                Some(cipher) => cipher.seal(&self.share_aad(id), &plaintext),
                None => plaintext.to_vec(),
            };
            let file = name(id, "share");
            let put = self.put(&file, stored);
            self.within("the write of the share", STEP_TIMEOUT, put)
                .await?;
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the share is stored");
        }
        // This node's part of the check of the key: its opening of the ceremony's message at
        // the first leaf, for every quorum it is in.
        if !self.openings.contains_key(id) {
            let open = async {
                let keyholder = self.keyholder_of(id, manifest.key).await?;
                let mut keyholder = keyholder.ok_or(Error::Share)?;
                let digest = manifest.digest();
                let (base, message) = (state::check_base(&digest), state::check_message(&digest));
                let n = config.participants.len() as u8;
                let mut openings = Vec::new();
                for quorum in state::quorums_of(n, config.threshold, index) {
                    let opened = keyholder.open(quorum, state::CHECK_LEAF, &base, &message);
                    openings.push(opened.await.map_err(|_| Error::Share)?.1);
                }
                Ok(openings)
            };
            // Given up halfway, the leaf's record holds this same pair: the next try opens it again.
            let openings = self
                .within("the opening of the check leaf", STEP_TIMEOUT, open)
                .await?;
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the check leaf is opened");
            self.openings.insert(id.clone(), openings);
        }
        let ready = Ready::sign(&self.signer, manifest, self.openings[id].clone());
        Ok(Some(Command::Ready(ready)))
    }

    /// Fetches the public file and `cpk` from `source`, checks them against `manifest` and
    /// stores them.
    pub(super) async fn fetch(
        &self,
        manifest: &Manifest,
        source: &impl Source,
    ) -> Result<(), Error> {
        let id = &manifest.ceremony;
        let len = Public::encoded_len(manifest.log_leaves);
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let want = (len - bytes.len()).min(PIECE as usize);
            let piece = source.read(id, File::Public, bytes.len() as u64, want as u32);
            let piece = piece.await.ok_or(Error::Missing("public file"))?;
            if piece.len() != want {
                return Err(Error::Dealer("public file"));
            }
            bytes.extend_from_slice(&piece);
        }
        let public = Public::decode(Copying(&bytes)).map_err(|_| Error::Dealer("public file"))?;
        if !manifest.describes(&public) {
            return Err(Error::Dealer("public file"));
        }
        const CHUNK_LEN: usize = threshold::CHUNK_LEAVES * RECORD_LEN;
        let (blob, _) = self.context.open(&self.partition, &name(id, "cpk")).await?;
        blob.resize(u64::from(public.leaves()) * RECORD_LEN as u64)
            .await?;
        let mut offset = 0;
        for index in 0..public.chunks() {
            let chunk = source.read(id, File::Cpk, offset, CHUNK_LEN as u32);
            let chunk = chunk.await.ok_or(Error::Missing("cpk"))?;
            if !public.is_chunk(index, &chunk) {
                return Err(Error::Dealer("cpk"));
            }
            let next = offset + chunk.len() as u64;
            blob.write_at(offset, chunk, Default::default()).await?;
            offset = next;
            if offset % SYNC_BYTES == 0 {
                blob.sync().await?;
            }
        }
        blob.sync().await?;
        drop(blob);
        // The public file last: a node that has it has the whole `cpk`.
        self.put(&name(id, "public"), bytes).await
    }

    /// The VRF tree of `seed`, built on a thread of its own and on every core but one.
    async fn vrf_tree(&self, seed: &vrf::Seed, depth: u8) -> Result<vrf::Tree, Error> {
        let (seed, depth) = (Zeroizing::new(*seed), u32::from(depth));
        let built = self
            .context
            .child("vrf")
            .dedicated()
            .spawn(move |_| async move {
                let threads = std::thread::available_parallelism().map_or(1, usize::from);
                let threads = threads.saturating_sub(1).max(1);
                vrf::Tree::build(&seed, depth, depth.min(vrf::CUT), threads)
            });
        Ok(built.await?)
    }

    /// With a policy: fetches the dealer's attestation of `manifest` from `source`, checks it
    /// and stores it. Once stored it is not checked again: the token ages while `cpk` comes.
    async fn check_dealer(
        &self,
        dealer: &commonware_cryptography::ed25519::PublicKey,
        manifest: &Manifest,
        source: &impl Source,
    ) -> Result<(), Error> {
        let Some(trust) = &self.trust else {
            return Ok(());
        };
        let file = File::Attestation.name(&manifest.ceremony);
        if self.get(&file, None).await.is_some() {
            return Ok(());
        }
        let bytes = source.read(&manifest.ceremony, File::Attestation, 0, PIECE);
        let bytes = bytes.await.ok_or(Error::Missing("attestation"))?;
        let statement: Option<Statement> =
            serde_json::from_slice(&bytes).map_err(|_| Error::Dealer("attestation"))?;
        let (index, mut evidence) = statement
            .and_then(|statement| Some((statement.index, statement.evidence?)))
            .ok_or_else(|| Error::Attestation("the dealer is not a sealed node".into()))?;
        match check::attach_vcek(&mut evidence, &trust.policy, &trust.vceks).await {
            Ok(()) => {}
            // AMD's service may answer at a later block: the ceremony waits for it.
            Err(check::VcekError::Kds(error)) => {
                tracing::warn!(ceremony = %manifest.ceremony, %error, "the dealer's VCEK: AMD KDS gave none, trying again");
                return Err(Error::Missing("VCEK from AMD KDS"));
            }
            Err(error @ check::VcekError::Evidence(_)) => {
                return Err(Error::Attestation(error.to_string()));
            }
        }
        let jwks = match &trust.jwks {
            Some(jwks) => Some(jwks.clone()),
            None if trust.policy.needs_jwks() => {
                let fetched = fetch_google_jwks().await;
                Some(fetched.map_err(|_| Error::Missing("issuer's key set"))?)
            }
            None => None,
        };
        let now = self.context.current().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |now| now.as_secs());
        // The dealer says which node it is; the policy says which configurations that node has.
        let nonce = manifest.digest();
        let verified = check::verify(
            &evidence,
            &trust.policy,
            jwks.as_ref(),
            &nonce,
            now,
            Some(index),
        )
        .map_err(Error::Attestation)?;
        if verified.keys.identity != crate::import::hex0x(&dealer.encode()) {
            return Err(Error::Attestation("it attests another identity".into()));
        }
        tracing::info!(
            ceremony = %manifest.ceremony,
            dealer = verified.describe(),
            "the dealer's attestation of the manifest verifies"
        );
        self.put(&file, bytes).await
    }

    fn share_aad(&self, ceremony: &CeremonyId) -> Vec<u8> {
        format!("{}/{ceremony}.share", self.partition).into_bytes()
    }

    /// This node as a keyholder of the installed key of `ceremony`. `None` if the key is not
    /// installed or this node has no share of it.
    pub async fn keyholder(
        &self,
        ceremony: &Ceremony,
    ) -> Result<Option<Keyholder<E::Blob>>, Error> {
        let Some((key, _)) = ceremony.installed() else {
            return Ok(None);
        };
        self.keyholder_of(&ceremony.config.id, key).await
    }

    /// The validator's VRF proof for `slot`, its RANDAO reveal, from this node's seed and tree
    /// of the ceremony `id`. `None` if the node does not have them, or the tree not the slot.
    pub async fn vrf_proof(&self, id: &CeremonyId, slot: u64) -> Option<Vec<vrf::Node>> {
        let secrets = self.secrets(id).await.ok()??;
        let seed: &vrf::Seed = secrets.first_chunk()?;
        let tree = vrf::Tree::from_bytes(&self.get(&name(id, "vrf"), None).await?)?;
        tree.validator_proof(seed, slot)
    }

    /// What this node stored of the ceremony `id` in secret: the VRF seed, then its share.
    async fn secrets(&self, id: &CeremonyId) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let Some(stored) = self.get(&name(id, "share"), None).await else {
            return Ok(None);
        };
        Ok(Some(match &self.cipher {
            Some(cipher) => cipher
                .open(&self.share_aad(id), &stored)
                .ok_or(Error::Share)?,
            None => Zeroizing::new(stored),
        }))
    }

    /// This node as a keyholder of `key`, dealt in the ceremony `id`. `None` if it has no share.
    async fn keyholder_of(
        &self,
        id: &CeremonyId,
        key: super::xmss::PublicKey,
    ) -> Result<Option<Keyholder<E::Blob>>, Error> {
        let Some(secrets) = self.secrets(id).await? else {
            return Ok(None);
        };
        let share = secrets.get(size_of::<vrf::Seed>()..).ok_or(Error::Share)?;
        let share = Share::decode(Copying(share)).map_err(|_| Error::Share)?;
        let partition = format!("{}-openings", self.partition);
        Ok(Some(
            Keyholder::init(&self.context, &partition, key, share)
                .await
                .map_err(|error| match error {
                    super::keyholder::Error::Storage(error) => Error::Storage(error),
                    _ => Error::Share,
                })?,
        ))
    }

    /// The public file of `ceremony`, as this node stored it: what a combiner signs with.
    pub async fn public_file(&self, ceremony: &CeremonyId) -> Option<Public> {
        let bytes = self.get(&name(ceremony, "public"), None).await?;
        Public::decode(Copying(&bytes)).ok()
    }

    /// The record of `leaf` in this node's copy of `cpk`.
    pub async fn record(&self, ceremony: &CeremonyId, leaf: u32) -> Option<Box<[u8; RECORD_LEN]>> {
        let offset = u64::from(leaf) * RECORD_LEN as u64;
        let bytes = self
            .get(&name(ceremony, "cpk"), Some((offset, RECORD_LEN)))
            .await?;
        Some(Box::new(bytes.try_into().ok()?))
    }
}

/// A node serves what it stored: the dealer everything, a keyholder the public file and `cpk`.
impl<E: Storage + Spawner + Clock> Source for Node<E> {
    async fn read(
        &self,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        let range = (offset, len.min(PIECE) as usize);
        self.get(&file.name(ceremony), Some(range)).await
    }
}

/// No source: for the dealer, which reads its own files.
pub struct Nowhere;

impl Source for Nowhere {
    async fn read(&self, _: &CeremonyId, _: File, _: u64, _: u32) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pq/node.rs"]
pub(crate) mod tests;

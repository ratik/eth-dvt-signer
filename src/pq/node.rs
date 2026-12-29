//! One node's side of a dealer ceremony, and of the replacement of a keyholder of its key: what
//! it does when the ceremony changes in the committed state ([`Node::advance`]), and the files
//! and the share it keeps.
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
//! A replacement gives the share of a keyholder to a node that holds none of the key. One try
//! of it is an attempt (`state::Replace`):
//!
//! - The new keyholder fetches the public file and `cpk` from a helper, makes a key for the
//!   attempt and publishes it.
//! - A helper, a keyholder that the attempt names, gives its part only with its operator's
//!   approval, with the new keyholder's attestation if it has a policy, and once the anchor
//!   binds that node to the share. Then it seals its part of the share to that key, and gives
//!   its openings of the check message at the first leaf.
//! - The new keyholder reads every helper's part, makes the share of them and stores it, builds
//!   the VRF tree of the seed, and gives its openings. The state checks every quorum of it and
//!   the helpers.
//!
//! A node finds its secrets of a key in one way ([`Node::secrets`]), and erases those that the
//! state no longer has in use ([`Node::tidy`]).
//!
//! Not here: the link to the engine and the transport behind [`Source`]
//! (docs/research/pq-validator-signatures.md, §5.1).

use super::{
    dealing::{self, Manifest, Member, RecipientKey, Sealed},
    keyholder::Keyholder,
    state::{
        self, Attempt, Ceremony, Command, Entered, Entrant, Helped, Ready, Recipient, Replace,
        SignedManifest,
    },
    threshold::{self, Dealing, Opening, Public, RECORD_LEN},
    tprf::{Masks, Parties, Share},
    vrf, xmss,
};
use crate::{
    anchor::AnchorStore,
    attestation::{
        Attester, Statement,
        check::{self, Policy, VcekCache},
        verify::{Jwks, fetch_google_jwks},
    },
    dkg::{
        CeremonyId,
        approval::{Approvals, NotApproved},
    },
    vault::Cipher,
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_macros::select;
use commonware_runtime::{Blob as _, Clock, Spawner, Storage};
use commonware_utils::{
    TryCollect as _,
    ordered::{Quorum as _, Set},
};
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
    /// A keyholder's sealed part of a share that changes hands, for the attempt of this number
    /// and digest (`state::Replace::attempt`). The keyholder that gives the part has it.
    Part(u32, [u8; 32]),
    /// The new keyholder's attestation of the attempt of this number and digest, as
    /// [`File::Attestation`] is the dealer's of the manifest.
    Entrant(u32, [u8; 32]),
}

impl File {
    fn name(self, ceremony: &CeremonyId) -> Vec<u8> {
        match self {
            Self::Public => name(ceremony, "public"),
            Self::Cpk => name(ceremony, "cpk"),
            Self::Sealed(index) => name(ceremony, &format!("sealed.{index}")),
            Self::Attestation => name(ceremony, "attestation"),
            Self::Part(number, digest) => of_attempt(ceremony, number, &digest, PART),
            Self::Entrant(number, digest) => of_attempt(ceremony, number, &digest, ATTESTATION),
        }
    }
}

/// The kinds of a node's files of an attempt: a helper's sealed part and the new keyholder's
/// attestation, which are served; the mask keys a helper made, and the new keyholder's share,
/// which are secret.
const PART: &str = "part";
const ATTESTATION: &str = "attestation";
const MASKS: &str = "masks";
const SHARE: &str = "share";

/// The name of a file of the attempt `number` with `digest`. A number may come again after a
/// rollback of the state; a digest does not.
fn of_attempt(ceremony: &CeremonyId, number: u32, digest: &[u8; 32], kind: &str) -> Vec<u8> {
    let digest = hex::encode(digest);
    name(ceremony, &format!("attempt.{number}.{digest}.{kind}"))
}

/// The attempt's number and digest, and the kind, of a file that [`of_attempt`] named for
/// `ceremony`. A ceremony's name is shorter than a digest in hex, so no other ceremony's file
/// reads as one.
fn attempt_of<'a>(ceremony: &CeremonyId, file: &'a [u8]) -> Option<(u32, [u8; 32], &'a str)> {
    let file = std::str::from_utf8(file).ok()?;
    let rest = file.strip_prefix(&format!("{ceremony}.attempt."))?;
    let mut fields = rest.splitn(3, '.');
    let number = fields.next()?.parse().ok()?;
    let digest = hex::decode(fields.next()?).ok()?.try_into().ok()?;
    Some((number, digest, fields.next()?))
}

/// Where a node gets other nodes' files.
pub trait Source {
    /// The bytes of `file` of `peer` from `offset`: `len` of them, or fewer at the end of the
    /// file. `None` if the peer, the file or the offset is not there (yet).
    fn read(
        &self,
        peer: &PublicKey,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Option<Vec<u8>>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "this node has no key for the ceremony or the attempt: it restarted, or the published key \
         is not its"
    )]
    Lost,
    #[error("the {0} is not available")]
    Missing(&'static str),
    #[error("{0} did not finish in time")]
    TimedOut(&'static str),
    #[error("the {0} does not match the manifest")]
    Dealer(&'static str),
    #[error("{0}'s attestation: {1}")]
    Attestation(&'static str, String),
    #[error("the replacement is not approved here: {0}")]
    NotApproved(#[from] NotApproved),
    #[error("the anchor does not bind the new keyholder: {0}")]
    Anchor(String),
    #[error("the anchor has the new keyholder for another share of the key")]
    Bound,
    #[error("the keyholders' parts do not make the share: {0}")]
    Parts(&'static str),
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
    /// As a keyholder: the policy for a dealer's attestation, and for a new keyholder's.
    trust: Option<Trust>,
    /// As the new keyholder of a replacement: the replacement and this node's key for it.
    entering: BTreeMap<CeremonyId, (Replace, RecipientKey)>,
    /// What this node stated for the attempt of this digest, to state again until the state
    /// has it.
    stated: BTreeMap<CeremonyId, ([u8; 32], Command)>,
    /// As a helper: the operator's approvals of new keyholders (`--approved-reshares`).
    approvals: Approvals,
    /// As a helper: where a new keyholder is bound to its share before it gets a part.
    anchor: Option<Arc<AnchorStore>>,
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
            entering: BTreeMap::new(),
            stated: BTreeMap::new(),
            approvals: Approvals::default(),
            anchor: None,
        }
    }

    /// With what a helper of a replacement needs: the operator's approvals, without which it
    /// gives no part, and the anchor. Without an anchor a new keyholder is bound to its share by
    /// the replicated state only.
    pub fn guarded(mut self, approvals: Approvals, anchor: Option<Arc<AnchorStore>>) -> Self {
        self.approvals = approvals;
        self.anchor = anchor;
        self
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

    fn aad(&self, name: &[u8]) -> Vec<u8> {
        [self.partition.as_bytes(), b"/", name].concat()
    }

    /// Stores a secret: sealed at rest if the node has the vault's cipher.
    async fn seal(&self, name: &[u8], plaintext: &Zeroizing<Vec<u8>>) -> Result<(), Error> {
        let stored = match &self.cipher {
            Some(cipher) => cipher.seal(&self.aad(name), plaintext),
            None => plaintext.to_vec(),
        };
        self.put(name, stored).await
    }

    /// What [`Self::seal`] stored under `name`. `None` if there is no such file. A file has one
    /// handle at a time: while another task of this node reads it, this is an error of the
    /// storage, to try again, and not a file that is not there.
    async fn unseal(&self, name: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let (blob, size) = self.context.open(&self.partition, name).await?;
        if size == 0 {
            return Ok(None);
        }
        let stored = blob.read_at(0, size as usize, Default::default()).await?;
        let stored = stored.coalesce().as_ref().to_vec();
        Ok(Some(match &self.cipher {
            Some(cipher) => cipher.open(&self.aad(name), &stored).ok_or(Error::Share)?,
            None => Zeroizing::new(stored),
        }))
    }

    /// The seed and the share that [`Self::seal`] stored in `file`. `None` if the file is not
    /// there, or does not open: a write that failed left it, and the caller makes it again.
    async fn stored(&self, file: &[u8]) -> Result<Option<(Zeroizing<vrf::Seed>, Share)>, Error> {
        match self.unseal(file).await {
            Ok(stored) => Ok(stored.and_then(|stored| secrets_of(&stored).ok())),
            Err(Error::Share) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Makes sure that this node's file has the VRF tree of `seed`, which must be the tree of
    /// `root`, the manifest's: `false` if the seed is of another tree. A tree the node kept is
    /// taken if its root is `root` and the seed's first proof leads to it: the root is made of
    /// every node of the file, and the proof of the seed. Another file, one that was not
    /// written whole among them, is built again.
    async fn keep_tree(
        &self,
        config: &state::Config,
        seed: &vrf::Seed,
        root: &vrf::Node,
    ) -> Result<bool, Error> {
        let file = name(&config.id, "vrf");
        let kept = self.get(&file, None).await;
        let kept = kept.and_then(|bytes| vrf::Tree::from_bytes(&bytes));
        // The proof alone does not read the node above its own slot.
        let kept = kept.filter(|tree| tree.validator_root() == *root);
        let proof = kept.and_then(|tree| tree.validator_proof(seed, 0));
        if proof.is_some_and(|proof| vrf::verify(root, 0, &proof)) {
            return Ok(true);
        }
        // No limit on its build: at the validator's depth it takes minutes on every core.
        let tree = self.vrf_tree(seed, config.vrf_depth).await?;
        if tree.validator_root() != *root {
            return Ok(false);
        }
        let put = self.put(&file, tree.to_bytes());
        self.within("the write of the VRF tree", STEP_TIMEOUT, put)
            .await?;
        tracing::info!(ceremony = %config.id, "leanXMSS key: the VRF tree is the manifest's");
        Ok(true)
    }

    /// Erases a file: zeros over it, then it is removed. As far as it goes: what the file
    /// system or a backup kept is out of reach.
    async fn erase(&self, name: &[u8]) -> Result<(), Error> {
        let (blob, len) = self.context.open(&self.partition, name).await?;
        blob.write_at(0, vec![0; len as usize], Default::default())
            .await?;
        blob.sync().await?;
        drop(blob);
        Ok(self.context.remove(&self.partition, Some(name)).await?)
    }

    /// This node's attestation of `nonce` as a file: its [`Statement`] as JSON, `null` if it is
    /// not a sealed node.
    async fn attest(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let statement = match &self.attester {
            Some(attester) => Some(attester.statement(nonce).await),
            None => None,
        };
        let statement = statement.transpose();
        let statement = statement.map_err(|error| Error::Attestation("this node", error))?;
        let statement = statement.filter(|statement| statement.evidence.is_some());
        Ok(serde_json::to_vec(&statement).expect("serializable"))
    }

    /// What this node submits next for `ceremony`, as committed: at most one command, and the
    /// same one again until the state shows it. `source` is where the other nodes' files are;
    /// the dealer reads its own. Once the key is installed, the steps are those of a replacement
    /// of a keyholder ([`Self::replace`]).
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
        if ceremony.installed().is_some() {
            return self.replace(ceremony, source, rng).await;
        }
        let me = self.signer.public_key();
        let Some(index) = config.participants.index(&me) else {
            return Ok(None);
        };
        let index = index.get() as u8;
        if ceremony.failed() {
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
            let statement = self.attest(&manifest.digest()).await?;
            self.put(&File::Attestation.name(id), statement).await?;
            let signed = SignedManifest::sign(&self.signer, manifest, first);
            self.dealt.insert(id.clone(), signed.clone());
            return Ok(Some(Command::Manifest(signed)));
        };

        if ceremony.is_ready(index) {
            return Ok(None);
        }
        // A share file that does not open is none: the share is taken from the dealer again.
        if self.stored(&name(id, SHARE)).await?.is_none() {
            let dealer = &config.dealer;
            let sealed = if is_dealer {
                self.read(&me, id, File::Sealed(index), 0, PIECE).await
            } else {
                let attestation = (File::Attestation, manifest.digest());
                self.check_attestation("the dealer", dealer, id, attestation, source)
                    .await?;
                let fetch = self.fetch(manifest, source, dealer);
                self.within("the fetch of cpk", FETCH_TIMEOUT, fetch)
                    .await?;
                tracing::info!(ceremony = %id, "leanXMSS ceremony: the dealer's cpk is stored");
                source.read(dealer, id, File::Sealed(index), 0, PIECE).await
            };
            let sealed = sealed.ok_or(Error::Missing("sealed share"))?;
            let sealed = Sealed::decode(Copying(&sealed)).map_err(|_| Error::Dealer("share"))?;
            let (share, seed) = dealing::open(&sealed, manifest, index, key)?;
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the share opens");
            // The dealer has its tree already.
            if !self.keep_tree(config, &seed, &manifest.vrf_root).await? {
                return Err(Error::Dealer("VRF seed"));
            }
            let plaintext = Zeroizing::new([&seed[..], &share.encode()].concat());
            let file = name(id, SHARE);
            let seal = self.seal(&file, &plaintext);
            self.within("the write of the share", STEP_TIMEOUT, seal)
                .await?;
            tracing::info!(ceremony = %id, "leanXMSS ceremony: the share is stored");
        }
        // This node's part of the check of the key: its opening of the ceremony's message at
        // the first leaf, for every quorum it is in.
        if !self.openings.contains_key(id) {
            let open = async {
                let keyholder = self.keyholder_of(ceremony, manifest.key).await?;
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

    /// Fetches the public file and `cpk` of `peer` from `source`, checks them against `manifest`
    /// and stores them.
    pub(super) async fn fetch(
        &self,
        manifest: &Manifest,
        source: &impl Source,
        peer: &PublicKey,
    ) -> Result<(), Error> {
        let id = &manifest.ceremony;
        let len = Public::encoded_len(manifest.log_leaves);
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let want = (len - bytes.len()).min(PIECE as usize);
            let piece = source.read(peer, id, File::Public, bytes.len() as u64, want as u32);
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
            let chunk = source.read(peer, id, File::Cpk, offset, CHUNK_LEN as u32);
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

    /// With a policy: reads `peer`'s attestation, the `file` of the ceremony `id`, of `nonce`,
    /// checks it and stores it. Once stored it is not checked again: the token ages while `cpk`
    /// comes. `who` is what the peer is here: the dealer of a manifest, or the new keyholder of
    /// an attempt.
    async fn check_attestation(
        &self,
        who: &'static str,
        peer: &PublicKey,
        id: &CeremonyId,
        (file, nonce): (File, [u8; 32]),
        source: &impl Source,
    ) -> Result<(), Error> {
        let Some(trust) = &self.trust else {
            return Ok(());
        };
        let refused = |error: String| Error::Attestation(who, error);
        let stored = file.name(id);
        if self.get(&stored, None).await.is_some() {
            return Ok(());
        }
        let bytes = source.read(peer, id, file, 0, PIECE);
        let bytes = bytes.await.ok_or(Error::Missing("attestation"))?;
        let statement: Option<Statement> =
            serde_json::from_slice(&bytes).map_err(|_| Error::Dealer("attestation"))?;
        let (index, mut evidence) = statement
            .and_then(|statement| Some((statement.index, statement.evidence?)))
            .ok_or_else(|| refused(format!("{who} is not a sealed node")))?;
        match check::attach_vcek(&mut evidence, &trust.policy, &trust.vceks).await {
            Ok(()) => {}
            // AMD's service may answer at a later block: the step waits for it.
            Err(check::VcekError::Kds(error)) => {
                tracing::warn!(ceremony = %id, %error, "the VCEK of {who}: AMD KDS gave none, trying again");
                return Err(Error::Missing("VCEK from AMD KDS"));
            }
            Err(error @ check::VcekError::Evidence(_)) => {
                return Err(refused(error.to_string()));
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
        // The peer says which node it is; the policy says which configurations that node has.
        let verified = check::verify(
            &evidence,
            &trust.policy,
            jwks.as_ref(),
            &nonce,
            now,
            Some(index),
        )
        .map_err(refused)?;
        if verified.keys.identity != crate::import::hex0x(&peer.encode()) {
            return Err(refused("it attests another identity".into()));
        }
        let of = match file {
            File::Attestation => "the manifest",
            _ => "the attempt",
        };
        tracing::info!(
            ceremony = %id,
            node = verified.describe(),
            "{who}'s attestation of {of} verifies"
        );
        self.put(&stored, bytes).await
    }

    /// This node's next step of the open attempt of `ceremony`, whose key is installed: a helper
    /// gives its part, the new keyholder takes the share. No other node has a step.
    async fn replace(
        &mut self,
        ceremony: &Ceremony,
        source: &impl Source,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<Command>, Error> {
        let me = self.signer.public_key();
        let Some(attempt) = ceremony.attempt().filter(|attempt| !attempt.failed()) else {
            return Ok(None);
        };
        if attempt.replace.new == me {
            return self.enter(ceremony, attempt, source).await;
        }
        match ceremony.holds(&me) {
            Some(index) if attempt.helpers >> index & 1 == 1 => {
                self.help(ceremony, attempt, index, source, rng).await
            }
            _ => Ok(None),
        }
    }

    /// What this node made for the attempt `digest` of the ceremony `id` before, to submit again.
    fn stated(&self, id: &CeremonyId, digest: &[u8; 32]) -> Option<Command> {
        let (of, command) = self.stated.get(id)?;
        (of == digest).then(|| command.clone())
    }

    /// A helper's step: this node holds the share `index` and the attempt names it.
    async fn help(
        &mut self,
        ceremony: &Ceremony,
        attempt: &Attempt,
        index: u8,
        source: &impl Source,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<Command>, Error> {
        let config = &ceremony.config;
        let (id, number) = (&config.id, attempt.replace.number);
        // Until the new keyholder's key is in the state there is nothing to seal to.
        let (Some(to), Some(digest)) = (attempt.key(), attempt.digest(config)) else {
            return Ok(None);
        };
        if attempt.has_helped(index) {
            return Ok(None);
        }
        if let Some(command) = self.stated(id, &digest) {
            return Ok(Some(command));
        }
        let manifest = ceremony.manifest().ok_or(Error::Share)?;
        let (seed, mut share) = self.secrets(ceremony).await?.ok_or(Error::Share)?;
        // The part's file is written last: a node that has it whole passed every gate before.
        let part_file = File::Part(number, digest).name(id);
        let stored = self.get(&part_file, None).await;
        let mut whole = stored.is_some_and(|bytes| Sealed::decode(Copying(&bytes)).is_ok());
        if !whole {
            self.gates(ceremony, attempt, &digest, source).await?;
        }
        // The mask keys of the pair: this node's own. If it has none, new ones, in a file of
        // the attempt that is synced before anything made of them leaves the node. The new
        // keyholder reads no part before this node's statement is in the state, so a file that
        // is not whole is made anew, and the part with it.
        if share.masks(attempt.index).is_none() {
            let masks_file = of_attempt(id, number, &digest, MASKS);
            let kept = self.unseal(&masks_file).await.ok().flatten();
            let kept = kept.and_then(|bytes| Masks::decode(Copying(&bytes[..])).ok());
            let masks = match kept {
                Some(masks) => masks,
                None => {
                    let masks = Masks::fresh(rng);
                    let bytes = Zeroizing::new(masks.encode().to_vec());
                    self.seal(&masks_file, &bytes).await?;
                    whole = false;
                    masks
                }
            };
            share.set_masks(attempt.index, &masks);
        }
        if !whole {
            let part = share.part(attempt.index).ok_or(Error::Share)?;
            let sealed = dealing::seal_part(&part, &seed, &manifest.digest(), &digest, to)?;
            self.put(&part_file, sealed.encode().to_vec()).await?;
            tracing::info!(ceremony = %id, attempt = number, "leanXMSS replacement: this node's part is sealed to the new keyholder");
        }
        let openings = self.check_openings(ceremony, attempt, share).await?;
        let helped = Helped::sign(&self.signer, id.clone(), digest, openings);
        let command = Command::Helped(helped);
        self.stated.insert(id.clone(), (digest, command.clone()));
        Ok(Some(command))
    }

    /// What a helper demands before it gives its part: its operator's approval of the key's
    /// holders after the replacement; with a policy, the new keyholder's attestation of the
    /// attempt; and that the anchor binds the new keyholder to this share, the anchor's write
    /// last. A node that is bound to another share gets nothing: it would have had two.
    async fn gates(
        &self,
        ceremony: &Ceremony,
        attempt: &Attempt,
        digest: &[u8; 32],
        source: &impl Source,
    ) -> Result<(), Error> {
        let (id, new) = (&ceremony.config.id, &attempt.replace.new);
        let (key, _) = ceremony.installed().ok_or(Error::Share)?;
        let mut after = ceremony.holders();
        after[usize::from(attempt.index)] = new.clone();
        let after: Set<PublicKey> = after.into_iter().try_collect().map_err(|_| Error::Share)?;
        self.approvals.check(&state::validator_key(&key), &after)?;
        let attestation = (File::Entrant(attempt.replace.number, *digest), *digest);
        self.check_attestation("the new keyholder", new, id, attestation, source)
            .await?;
        if let Some(anchor) = &self.anchor {
            let key = key.to_bytes();
            let bound = anchor.bind_holder(&key, new, attempt.index).await;
            if !bound.map_err(|error| Error::Anchor(error.to_string()))? {
                return Err(Error::Bound);
            }
        }
        Ok(())
    }

    /// The new keyholder's step: the attempt names this node.
    async fn enter(
        &mut self,
        ceremony: &Ceremony,
        attempt: &Attempt,
        source: &impl Source,
    ) -> Result<Option<Command>, Error> {
        let (config, replace) = (&ceremony.config, &attempt.replace);
        let (id, number) = (&config.id, replace.number);
        let manifest = ceremony.manifest().ok_or(Error::Share)?;
        let (n, holders) = (config.participants.len() as u8, ceremony.holders());
        let helpers = (0..n).filter(|index| attempt.helpers >> index & 1 == 1);
        let helpers: Vec<(u8, &PublicKey)> = helpers
            .map(|index| (index, &holders[usize::from(index)]))
            .collect();

        // The public file and `cpk`, from the first helper that gives them. No secret yet. A
        // file that was not written whole is not the manifest's, and is fetched again.
        let stored = self.public_file(id).await;
        if !stored.is_some_and(|public| manifest.describes(&public)) {
            let mut fetched = Err(Error::Missing("public file"));
            for (_, helper) in &helpers {
                let fetch = self.fetch(manifest, source, helper);
                fetched = self.within("the fetch of cpk", FETCH_TIMEOUT, fetch).await;
                if fetched.is_ok() {
                    break;
                }
            }
            fetched?;
            tracing::info!(ceremony = %id, "leanXMSS replacement: the key's cpk is stored");
        }

        // This node's key for the attempt, in memory only, and its attestation of the attempt.
        let Some(digest) = attempt.digest(config) else {
            if self.entering.get(id).is_none_or(|(of, _)| of != replace) {
                let key = RecipientKey::generate()?;
                let digest = replace.attempt(config, key.public());
                let statement = self.attest(&digest).await?;
                self.put(&File::Entrant(number, digest).name(id), statement)
                    .await?;
                self.entering.insert(id.clone(), (replace.clone(), key));
            }
            let key = self.entering[id].1.public().clone();
            let entrant = Entrant::sign(&self.signer, config, replace, key);
            return Ok(Some(Command::Entrant(entrant)));
        };
        if attempt.has_entered() {
            return Ok(None);
        }
        if let Some(command) = self.stated(id, &digest) {
            return Ok(Some(command));
        }

        // The share: from its file, or from every helper's part once the state has each
        // helper's statement.
        let share_file = of_attempt(id, number, &digest, SHARE);
        // A file that does not open is no share yet. Without the attempt's key that is
        // `Error::Lost`, below.
        let (seed, share) = match self.stored(&share_file).await? {
            Some(secrets) => secrets,
            None => {
                let mine = self.entering.get(id).filter(|(of, _)| of == replace);
                let mine = mine.filter(|(_, key)| Some(key.public()) == attempt.key());
                let (_, key) = mine.ok_or(Error::Lost)?;
                if helpers.iter().any(|(index, _)| !attempt.has_helped(*index)) {
                    return Ok(None);
                }
                let (mut parts, mut seed) = (Vec::new(), None);
                for (index, helper) in &helpers {
                    let part = source.read(helper, id, File::Part(number, digest), 0, PIECE);
                    let part = part.await.ok_or(Error::Missing("part of a keyholder"))?;
                    let sealed = Sealed::decode(Copying(&part));
                    let sealed = sealed.map_err(|_| Error::Parts("a part is not whole"))?;
                    let opened =
                        dealing::open_part(&sealed, &manifest.digest(), &digest, *index, key);
                    let (part, its) = opened.map_err(|_| Error::Parts("a part does not open"))?;
                    if *seed.get_or_insert_with(|| its.clone()) != its {
                        return Err(Error::Parts("two VRF seeds"));
                    }
                    parts.push(part);
                }
                let share = Share::assemble(attempt.index, n, config.threshold, &parts);
                let share = share.ok_or(Error::Parts("a key is missing, or has two values"))?;
                let seed = seed.ok_or(Error::Parts("no part"))?;
                let plaintext = Zeroizing::new([&seed[..], &share.encode()].concat());
                let seal = self.seal(&share_file, &plaintext);
                self.within("the write of the share", STEP_TIMEOUT, seal)
                    .await?;
                // The key for the attempt is not needed again.
                self.entering.remove(id);
                tracing::info!(ceremony = %id, attempt = number, "leanXMSS replacement: the share is stored");
                (seed, share)
            }
        };

        if !self.keep_tree(config, &seed, &manifest.vrf_root).await? {
            self.erase(&share_file).await?;
            return Err(Error::Dealer("VRF seed"));
        }

        // The first leaf, in this node's own record of openings, with the ceremony's pair.
        let openings = self.check_openings(ceremony, attempt, share).await?;
        let record = self.record(id, state::CHECK_LEAF).await;
        let record = record.ok_or(Error::Missing("cpk"))?;
        let public = self.public_file(id).await;
        let public = public.ok_or(Error::Missing("public file"))?;
        let first = public.proof(state::CHECK_LEAF, &record);
        let first = first.ok_or(Error::Dealer("cpk"))?;
        let entered = Entered::sign(&self.signer, id.clone(), digest, first, openings);
        let command = Command::Entered(entered);
        self.stated.insert(id.clone(), (digest, command.clone()));
        Ok(Some(command))
    }

    /// This node's openings of the check message at the first leaf, under the randomizer of the
    /// ceremony's check, for the quorums of the attempt's check that `share` is in, in their
    /// order. No other pair is ever opened at that leaf, so no leaf is spent.
    ///
    /// The new keyholder's record of openings is new, and takes the pair. A helper's record has
    /// it since the ceremony, or since the node took its share, and the node's signing actor
    /// may hold that record open: a record has one handle. So a helper opens from its share and
    /// writes nothing.
    async fn check_openings(
        &self,
        ceremony: &Ceremony,
        attempt: &Attempt,
        share: Share,
    ) -> Result<Vec<Opening>, Error> {
        let config = &ceremony.config;
        let (manifest, randomizer) = (ceremony.manifest(), ceremony.check_randomizer());
        let (Some(manifest), Some(randomizer)) = (manifest, randomizer) else {
            return Err(Error::Share);
        };
        let (n, t, index) = (
            config.participants.len() as u8,
            config.threshold,
            share.index(),
        );
        let (key, message) = (manifest.key, state::check_message(&manifest.digest()));
        let own: Vec<Parties> = state::quorums_of(n, t, index).collect();
        let openings = if index == attempt.index {
            let mut keyholder = self.keyholder_with(key, share).await?;
            let open = async {
                let opened = keyholder.open_with(state::CHECK_LEAF, randomizer, &message);
                opened.await.map_err(|_| Error::Share)
            };
            self.within("the opening of the check leaf", STEP_TIMEOUT, open)
                .await?
        } else {
            let leaf = state::CHECK_LEAF;
            let open = |quorum: &Parties| {
                threshold::open(&share, &key, *quorum, leaf, randomizer, &message)
            };
            let opened: Option<Vec<Opening>> = own.iter().map(open).collect();
            opened.ok_or(Error::Share)?
        };
        // One for every quorum the share is in. The check has those of the new keyholder and
        // helpers only.
        let of_check: Vec<Parties> =
            state::check_quorums(n, t, attempt.index, attempt.helpers).collect();
        Ok(own
            .iter()
            .zip(openings)
            .filter(|(quorum, _)| of_check.contains(quorum))
            .map(|(_, opening)| opening)
            .collect())
    }

    /// Erases this node's secret files of the key of `ceremony` that the state no longer has in
    /// use, and its files of attempts that are over. Called at a start and at every change of
    /// the key in the state: nothing about an attempt is kept in memory only, but the new
    /// keyholder's key for it.
    ///
    /// In use: the share that made this node the holder it is now (the dealt one, or that of an
    /// installed attempt), the mask keys it made as a helper of installed attempts after that,
    /// and the VRF tree while it holds a share or takes one. The public file, `cpk`, the dealer's
    /// attestation and the record of openings are never erased.
    ///
    /// A file is erased only when the state has decided its attempt: one whose number the state
    /// has not reached stays, so a node that applies the blocks again from an earlier state has
    /// its share when the state reaches the attempt.
    pub async fn tidy(&self, ceremony: &Ceremony) -> Result<(), Error> {
        let (config, attempts) = (&ceremony.config, ceremony.attempts());
        if ceremony.installed().is_none() || attempts == 0 {
            return Ok(());
        }
        let (id, me) = (&config.id, self.signer.public_key());
        let installed = ceremony.installed_attempts();
        let held = ceremony.holds(&me);
        // The attempt that made this node the holder it is now.
        let base = held.and_then(|index| installed.iter().rfind(|at| at.index == index));
        let open = ceremony.attempt().filter(|attempt| !attempt.failed());
        let entering = open.is_some_and(|attempt| attempt.replace.new == me);

        let files = match self.context.scan(&self.partition).await {
            Ok(files) => files,
            // A node that stored nothing has no partition.
            Err(commonware_runtime::Error::PartitionMissing(_)) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let (mut stale, mut ahead) = (Vec::new(), false);
        for file in &files {
            let Some((number, digest, kind)) = attempt_of(id, file) else {
                continue;
            };
            if number >= attempts {
                ahead |= kind == SHARE;
                continue;
            }
            let of = installed
                .iter()
                .find(|at| (at.number, at.digest) == (number, digest));
            let in_use = match (of, open) {
                (Some(_), _) if kind == SHARE => base.is_some_and(|base| base.number == number),
                (Some(of), _) if kind == MASKS => {
                    let helped = held.is_some_and(|index| of.helpers >> index & 1 == 1);
                    helped && base.is_none_or(|base| base.number < number)
                }
                (Some(_), _) => false,
                // Before the new keyholder's key is in the state the attempt has no digest.
                (None, Some(open)) if open.replace.number == number => {
                    open.digest(config).is_none_or(|open| open == digest)
                }
                (None, _) => false,
            };
            if !in_use {
                stale.push(file.clone());
            }
        }
        // The dealt share, once an attempt gave its share to a node: this one after its return
        // too, which has the share of that attempt.
        let dealt = config.index_of(&me);
        if dealt.is_some_and(|index| installed.iter().any(|at| at.index == index)) {
            stale.push(name(id, SHARE));
        }
        if held.is_none() && !entering && !ahead {
            stale.push(name(id, "vrf"));
        }
        for file in stale.iter().filter(|file| files.contains(file)) {
            self.erase(file).await?;
            let file = String::from_utf8_lossy(file).into_owned();
            tracing::info!(ceremony = %id, file, "leanXMSS key: a file that is not in use is erased");
        }
        Ok(())
    }

    pub fn identity(&self) -> PublicKey {
        self.signer.public_key()
    }

    /// This node's share of the key of `ceremony`, as the state has it now. `None` if it holds
    /// none.
    pub async fn share(&self, ceremony: &Ceremony) -> Result<Option<Share>, Error> {
        Ok(self.secrets(ceremony).await?.map(|(_, share)| share))
    }

    /// This node as a keyholder of the installed key of `ceremony`. `None` if the key is not
    /// installed or this node holds no share of it now.
    pub async fn keyholder(
        &self,
        ceremony: &Ceremony,
    ) -> Result<Option<Keyholder<E::Blob>>, Error> {
        let Some((key, _)) = ceremony.installed() else {
            return Ok(None);
        };
        self.keyholder_of(ceremony, key).await
    }

    /// The validator's VRF proof for `slot`, its RANDAO reveal, from this node's seed and tree
    /// of the key of `ceremony`. `None` if the node holds no share of the key now, or the tree
    /// has not the slot.
    pub async fn vrf_proof(&self, ceremony: &Ceremony, slot: u64) -> Option<Vec<vrf::Node>> {
        let (seed, _) = self.secrets(ceremony).await.ok()??;
        let tree = self.get(&name(&ceremony.config.id, "vrf"), None).await?;
        vrf::Tree::from_bytes(&tree)?.validator_proof(&seed, slot)
    }

    /// This node's secrets of the key of `ceremony`, if the state has it as the holder of a
    /// share: the VRF seed and the share. The one way to them, for a signature and for a VRF
    /// proof.
    ///
    /// The share is the one that made this node the holder it is now: the dealt one, or that of
    /// the last installed attempt for its share. Over it go the mask keys this node made as a
    /// helper of the installed attempts after that, in their order.
    async fn secrets(
        &self,
        ceremony: &Ceremony,
    ) -> Result<Option<(Zeroizing<vrf::Seed>, Share)>, Error> {
        let id = &ceremony.config.id;
        let Some(index) = ceremony.holds(&self.signer.public_key()) else {
            return Ok(None);
        };
        let installed = ceremony.installed_attempts();
        let base = installed.iter().rposition(|at| at.index == index);
        let file = match base {
            Some(at) => of_attempt(id, installed[at].number, &installed[at].digest, SHARE),
            None => name(id, SHARE),
        };
        let Some(stored) = self.unseal(&file).await? else {
            return Ok(None);
        };
        let (seed, mut share) = secrets_of(&stored)?;
        if share.index() != index {
            return Err(Error::Share);
        }
        let later = &installed[base.map_or(0, |at| at + 1)..];
        for of in later.iter().filter(|of| of.helpers >> index & 1 == 1) {
            let file = of_attempt(id, of.number, &of.digest, MASKS);
            if let Some(masks) = self.unseal(&file).await? {
                let masks = Masks::decode(Copying(&masks[..])).map_err(|_| Error::Share)?;
                share.set_masks(of.index, &masks);
            }
        }
        Ok(Some((seed, share)))
    }

    /// This node as a keyholder of `key`, the key of `ceremony`. `None` if it holds no share.
    async fn keyholder_of(
        &self,
        ceremony: &Ceremony,
        key: xmss::PublicKey,
    ) -> Result<Option<Keyholder<E::Blob>>, Error> {
        let Some((_, share)) = self.secrets(ceremony).await? else {
            return Ok(None);
        };
        Ok(Some(self.keyholder_with(key, share).await?))
    }

    /// The keyholder of `key` with `share`, over this node's record of openings of the key.
    async fn keyholder_with(
        &self,
        key: xmss::PublicKey,
        share: Share,
    ) -> Result<Keyholder<E::Blob>, Error> {
        let partition = format!("{}-openings", self.partition);
        let keyholder = Keyholder::init(&self.context, &partition, key, share).await;
        keyholder.map_err(|error| match error {
            super::keyholder::Error::Storage(error) => Error::Storage(error),
            _ => Error::Share,
        })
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

/// A secret file of a share: the VRF seed, then the share.
fn secrets_of(stored: &[u8]) -> Result<(Zeroizing<vrf::Seed>, Share), Error> {
    let (seed, share) = stored.split_first_chunk().ok_or(Error::Share)?;
    let share = Share::decode(Copying(share)).map_err(|_| Error::Share)?;
    Ok((Zeroizing::new(*seed), share))
}

/// A node serves what it stored, whoever is named: the dealer everything, a keyholder the public
/// file and `cpk`, a helper its sealed part, a new keyholder its attestation.
impl<E: Storage + Spawner + Clock> Source for Node<E> {
    async fn read(
        &self,
        _: &PublicKey,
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
    async fn read(
        &self,
        _: &PublicKey,
        _: &CeremonyId,
        _: File,
        _: u64,
        _: u32,
    ) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pq/node.rs"]
pub(crate) mod tests;

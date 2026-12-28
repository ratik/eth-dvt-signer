//! The anchor's storage: an object store (S3, GCS, a local directory) where each node's records
//! live under `<prefix>/<cluster>/<node>/<sequence>`, written only if absent (docs/anchor.md).
//! The leaves of leanXMSS keys are bound there too, each to the one message it opens.
//!
//! Retention (WORM) is the bucket's: the node cannot set it per object through `object_store`.

use super::{acknowledgment::AcknowledgmentDocument, record::SignedRecord};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{ed25519::PublicKey, sha256::Digest};
use futures::{StreamExt as _, TryStreamExt as _};
use object_store::{
    ObjectStore, ObjectStoreExt as _, PutMode, PutOptions, PutPayload,
    aws::{AmazonS3Builder, AmazonS3ConfigKey},
    gcp::{GoogleCloudStorageBuilder, GoogleConfigKey},
    local::LocalFileSystem,
    memory::InMemory,
    path::Path,
};
use std::sync::Arc;

/// Where the approvers' acknowledgments of rollbacks live, under the cluster's root.
const ACKNOWLEDGMENTS: &str = "acknowledgments";

/// Where the leaves of leanXMSS keys are bound, one object per leaf: `leaves/<key>/<leaf>`.
const LEAVES: &str = "leaves";

/// Where the nodes that took a share of a leanXMSS key from its keyholders are bound to that
/// share, one object per key and node: `holders/<key>/<node>`.
const HOLDERS: &str = "holders";

/// Largest acknowledgment document read: at most [crate::types::MAX_APPROVALS] approvals take a
/// few KiB, so a larger object is a faulty writer's.
pub const MAX_ACKNOWLEDGMENT_BYTES: u64 = 64 * 1024;

/// `<20 digits>-<64 lowercase hex>`, the form of `AcknowledgmentDocument::name`.
fn acknowledgment_name(name: &str) -> bool {
    let Some((generation, hash)) = name.split_once('-') else {
        return false;
    };
    generation.len() == 20
        && generation.bytes().all(|b| b.is_ascii_digit())
        && hash.len() == 64
        && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Why the anchor could not be opened, read or written.
#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error(
        "anchor location {0}: expected s3://bucket/prefix, gs://bucket/prefix or file:///directory"
    )]
    Location(String),
    #[error("anchor store: {0}")]
    Store(#[from] object_store::Error),
    #[error("anchor record {path} is not a valid record of its place: {reason}")]
    Malformed { path: String, reason: String },
    #[error(
        "anchor record {path} exists already: another process writes as this node (a clone, or \
         an older copy of it)"
    )]
    Exists { path: String },
    #[error("anchor directory {0}: {1}")]
    Directory(String, std::io::Error),
    #[error("anchor: node {0}'s records did not arrive in time")]
    NodeTimeout(String),
    #[error("the anchor does not answer (test hook)")]
    Unreachable,
}

/// An anchor location, opened.
#[derive(Clone, Debug)]
pub struct AnchorStore {
    store: Arc<dyn ObjectStore>,
    /// `<prefix>/<cluster>`.
    root: Path,
    location: String,
}

fn bucket_and_prefix(rest: &str) -> (&str, &str) {
    rest.split_once('/').unwrap_or((rest, ""))
}

impl AnchorStore {
    /// The anchor at `location` for `cluster`. S3 and GCS take their credentials from the
    /// environment (`AWS_*`, `GOOGLE_*`), and `options` (config keys of `object_store`, for tests
    /// against a fake service) on top.
    pub fn open(
        location: &str,
        cluster: &Digest,
        options: &[(String, String)],
    ) -> Result<Self, AnchorError> {
        let invalid = || AnchorError::Location(location.to_string());
        let (scheme, rest) = location.split_once("://").ok_or_else(invalid)?;
        let (store, prefix): (Arc<dyn ObjectStore>, &str) = match scheme {
            "s3" => {
                let (bucket, prefix) = bucket_and_prefix(rest);
                // An Object Lock bucket refuses a PUT without a checksum.
                let mut builder = AmazonS3Builder::from_env()
                    .with_bucket_name(bucket)
                    .with_config(AmazonS3ConfigKey::Checksum, "sha256");
                for (key, value) in options {
                    let key = key.parse().map_err(|_| invalid())?;
                    builder = builder.with_config(key, value);
                }
                (Arc::new(builder.build()?), prefix)
            }
            "gs" => {
                let (bucket, prefix) = bucket_and_prefix(rest);
                let mut builder = GoogleCloudStorageBuilder::from_env().with_bucket_name(bucket);
                for (key, value) in options {
                    let key: GoogleConfigKey = key.parse().map_err(|_| invalid())?;
                    builder = builder.with_config(key, value);
                }
                (Arc::new(builder.build()?), prefix)
            }
            "file" => {
                if !rest.starts_with('/') {
                    return Err(invalid());
                }
                std::fs::create_dir_all(rest)
                    .map_err(|err| AnchorError::Directory(rest.to_string(), err))?;
                (Arc::new(LocalFileSystem::new_with_prefix(rest)?), "")
            }
            _ => return Err(invalid()),
        };
        Ok(Self::with_store(store, prefix, cluster, location))
    }

    /// An anchor in memory (unit tests).
    pub fn in_memory(cluster: &Digest) -> Self {
        Self::with_store(Arc::new(InMemory::new()), "", cluster, "memory://")
    }

    fn with_store(
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        cluster: &Digest,
        location: &str,
    ) -> Self {
        Self {
            store,
            root: Path::from(prefix).join(hex::encode(cluster).as_str()),
            location: location.to_string(),
        }
    }

    pub fn location(&self) -> &str {
        &self.location
    }

    fn node_path(&self, node: &PublicKey) -> Path {
        self.root.clone().join(hex::encode(node.encode()).as_str())
    }

    /// Where `node`'s record `sequence` is, for messages.
    pub fn place(&self, node: &PublicKey, sequence: u64) -> String {
        self.record_path(node, sequence).to_string()
    }

    fn record_path(&self, node: &PublicKey, sequence: u64) -> Path {
        self.node_path(node)
            .join(format!("{sequence:020}").as_str())
    }

    /// Write `record` at its place, only if nothing is there.
    pub async fn put(&self, record: &SignedRecord) -> Result<(), AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        let path = self.record_path(&record.record.node, record.record.sequence);
        let options = PutOptions {
            mode: PutMode::Create,
            ..Default::default()
        };
        match self
            .store
            .put_opts(&path, PutPayload::from(record.encode().to_vec()), options)
            .await
        {
            Ok(_) => Ok(()),
            Err(object_store::Error::AlreadyExists { .. }) => Err(AnchorError::Exists {
                path: path.to_string(),
            }),
            Err(err) => Err(err.into()),
        }
    }

    fn acknowledgment_path(&self, name: &str) -> Path {
        self.root.clone().join(ACKNOWLEDGMENTS).join(name)
    }

    /// Write the approvers' acknowledgment `document` (already verified), only if nothing is at
    /// its place.
    ///
    /// `Ok(None)`: written. `Ok(Some(there))`: a document carrying the same acknowledgment was
    /// there already, and is returned, because its own approvals are not checked here and anyone
    /// who can write to the anchor can put it there. A node must therefore take the
    /// acknowledgment from the document it verified itself, never from the store (the caller
    /// does: `engine::read_anchor`), and the operator should hear that the place was taken.
    /// `Err(Exists)`: another acknowledgment is at that place.
    pub async fn put_acknowledgment(
        &self,
        document: &AcknowledgmentDocument,
    ) -> Result<Option<AcknowledgmentDocument>, AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        let name = document.name().map_err(|reason| AnchorError::Malformed {
            path: ACKNOWLEDGMENTS.into(),
            reason,
        })?;
        let path = self.acknowledgment_path(&name);
        let options = PutOptions {
            mode: PutMode::Create,
            ..Default::default()
        };
        let bytes = document.to_json().into_bytes();
        match self
            .store
            .put_opts(&path, PutPayload::from(bytes), options)
            .await
        {
            Ok(_) => Ok(None),
            Err(object_store::Error::AlreadyExists { .. }) => {
                let bytes = self.store.get(&path).await?.bytes().await?;
                let there = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| AcknowledgmentDocument::from_json(text).ok())
                    .filter(|there| there.acknowledgment() == document.acknowledgment());
                match there {
                    Some(there) => Ok(Some(there)),
                    None => Err(AnchorError::Exists {
                        path: path.to_string(),
                    }),
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    fn leaf_path(&self, key: &[u8], leaf: u32) -> Path {
        self.root
            .clone()
            .join(LEAVES)
            .join(hex::encode(key).as_str())
            .join(format!("{leaf:010}").as_str())
    }

    /// Binds `leaf` of the leanXMSS key `key` to `pair`, what a keyholder opens there, unless the
    /// leaf is bound already. `Ok(true)`: the leaf is bound to `pair`, by this call or an earlier
    /// one (another keyholder of the session, a retry). `Ok(false)`: to something else.
    ///
    /// The object is not signed: whoever can write to the anchor can bind a leaf first, which
    /// costs the leaf and opens nothing. Retention keeps a binding from being undone.
    pub async fn bind_leaf(&self, key: &[u8], leaf: u32, pair: &[u8]) -> Result<bool, AnchorError> {
        self.bind(&self.leaf_path(key, leaf), pair).await
    }

    /// Binds the node `node` to the share `index` of the leanXMSS key `key`, unless the node is
    /// bound for that key already. `Ok(true)`: it is bound to that share, by this call or an
    /// earlier one (another keyholder, a retry, an earlier attempt for the same share).
    /// `Ok(false)`: to another share.
    ///
    /// A keyholder calls this before it gives the node its part of the share: a node that had
    /// key material of one share takes no other, whatever the replicated state remembers of it
    /// after a rollback. The object is not signed, as a leaf's is not: whoever can write to the
    /// anchor can bind a node first, which costs the node for this key and gives no key.
    pub async fn bind_holder(
        &self,
        key: &[u8],
        node: &PublicKey,
        index: u8,
    ) -> Result<bool, AnchorError> {
        let path = self
            .root
            .clone()
            .join(HOLDERS)
            .join(hex::encode(key).as_str())
            .join(hex::encode(node.encode()).as_str());
        self.bind(&path, &[index]).await
    }

    /// Writes `bytes` at `path` unless an object is there. `Ok(true)`: `bytes` are there, by
    /// this write or an earlier one. `Ok(false)`: something else is.
    async fn bind(&self, path: &Path, bytes: &[u8]) -> Result<bool, AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        let options = PutOptions {
            mode: PutMode::Create,
            ..Default::default()
        };
        let put = self
            .store
            .put_opts(path, PutPayload::from(bytes.to_vec()), options)
            .await;
        let Err(put) = put else {
            return Ok(true);
        };
        // Taken (or, on S3, a create racing another: 409): what is there decides.
        let there = match self.store.get(path).await {
            Ok(there) => there,
            Err(object_store::Error::NotFound { .. }) => return Err(put.into()),
            Err(err) => return Err(err.into()),
        };
        if there.meta.size != bytes.len() as u64 {
            return Ok(false);
        }
        Ok(there.bytes().await?.as_ref() == bytes)
    }

    /// Every acknowledgment document in the anchor, by name, unverified (a faulty writer's
    /// included): what does not parse, is not named `<generation>-<hash>`, is larger than
    /// [MAX_ACKNOWLEDGMENT_BYTES] is left out. Read 16 at a time.
    pub async fn acknowledgments(&self) -> Result<Vec<AcknowledgmentDocument>, AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        let prefix = self.root.clone().join(ACKNOWLEDGMENTS);
        let listed = self.store.list_with_delimiter(Some(&prefix)).await?;
        let reads = listed
            .objects
            .into_iter()
            .filter(|object| {
                object.size <= MAX_ACKNOWLEDGMENT_BYTES
                    && object.location.filename().is_some_and(acknowledgment_name)
            })
            .map(|object| async move {
                let bytes = match self.store.get(&object.location).await {
                    Ok(result) => result.bytes().await?,
                    Err(object_store::Error::NotFound { .. }) => return Ok(None),
                    Err(err) => return Err(AnchorError::from(err)),
                };
                Ok(std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| AcknowledgmentDocument::from_json(text).ok()))
            });
        let read: Vec<Option<AcknowledgmentDocument>> = futures::stream::iter(reads)
            .buffer_unordered(16)
            .try_collect()
            .await?;
        Ok(read.into_iter().flatten().collect())
    }

    /// Every node with records in the anchor (under the cluster's root), whoever it is.
    pub async fn nodes(&self) -> Result<Vec<PublicKey>, AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        let listed = self.store.list_with_delimiter(Some(&self.root)).await?;
        Ok(listed
            .common_prefixes
            .iter()
            .filter_map(|prefix| prefix.filename())
            .filter_map(|name| hex::decode(name).ok())
            .filter_map(|bytes| PublicKey::decode(commonware_codec::Copying(bytes.as_slice())).ok())
            .collect())
    }

    /// Write raw `bytes` at `node`'s place `sequence` (unit tests: what a faulty writer could).
    #[cfg(test)]
    pub(crate) async fn put_raw(&self, node: &PublicKey, sequence: u64, bytes: Vec<u8>) {
        self.store
            .put(&self.record_path(node, sequence), PutPayload::from(bytes))
            .await
            .expect("in-memory put");
    }

    /// Write raw `bytes` as `name` under `acknowledgments/` (unit tests: what a faulty writer
    /// could).
    #[cfg(test)]
    pub(crate) async fn put_raw_acknowledgment(&self, name: &str, bytes: Vec<u8>) {
        let path = self.root.clone().join(ACKNOWLEDGMENTS).join(name);
        self.store
            .put(&path, PutPayload::from(bytes))
            .await
            .expect("in-memory put");
    }

    async fn exists(&self, node: &PublicKey, sequence: u64) -> Result<bool, AnchorError> {
        if crate::hooks::anchor_unreachable() {
            return Err(AnchorError::Unreachable);
        }
        match self.store.head(&self.record_path(node, sequence)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// `node`'s record `sequence`, checked against its place (node, sequence) and signature.
    pub async fn get(
        &self,
        node: &PublicKey,
        sequence: u64,
    ) -> Result<Option<SignedRecord>, AnchorError> {
        let path = self.record_path(node, sequence);
        let bytes = match self.store.get(&path).await {
            Ok(result) => result.bytes().await?,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let malformed = |reason: &str| AnchorError::Malformed {
            path: path.to_string(),
            reason: reason.to_string(),
        };
        let record = SignedRecord::decode(bytes).map_err(|_| malformed("undecodable"))?;
        if record.record.node != *node || record.record.sequence != sequence {
            return Err(malformed("written at another node's or sequence's place"));
        }
        if !record.verify() {
            return Err(malformed("its writer's signature does not verify"));
        }
        Ok(Some(record))
    }

    /// The highest sequence `node` wrote, if any: records are contiguous from 0, so an
    /// exponential search then a binary search over existence finds it in O(log n) requests.
    pub async fn latest_sequence(&self, node: &PublicKey) -> Result<Option<u64>, AnchorError> {
        if !self.exists(node, 0).await? {
            return Ok(None);
        }
        // `low` exists, `high` does not. The probe doubles at most 64 times, a sequence being a
        // `u64`, and a record at `u64::MAX` ends the search: doubling saturates there, so taking
        // it as another step to double would ask for that one place for ever (a faulty writer
        // only has to put something there).
        let (mut low, mut high) = (0u64, 1u64);
        while self.exists(node, high).await? {
            low = high;
            if high == u64::MAX {
                return Ok(Some(u64::MAX));
            }
            high = high.saturating_mul(2);
        }
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if self.exists(node, middle).await? {
                low = middle;
            } else {
                high = middle;
            }
        }
        Ok(Some(low))
    }

    /// `node`'s latest record, checked: its signature, and its link to the one before.
    pub async fn latest(&self, node: &PublicKey) -> Result<Option<SignedRecord>, AnchorError> {
        let Some(sequence) = self.latest_sequence(node).await? else {
            return Ok(None);
        };
        let path = self.record_path(node, sequence).to_string();
        let latest = self
            .get(node, sequence)
            .await?
            .ok_or(AnchorError::Malformed {
                path: path.clone(),
                reason: "listed, then not found".into(),
            })?;
        if sequence > 0 {
            let previous = self.get(node, sequence - 1).await?;
            if previous.map(|previous| previous.hash()) != Some(latest.record.previous) {
                return Err(AnchorError::Malformed {
                    path,
                    reason: "it does not name the record before it".into(),
                });
            }
        }
        Ok(Some(latest))
    }
}

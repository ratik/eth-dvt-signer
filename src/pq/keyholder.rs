//! A keyholder of a threshold leanXMSS key: its key share and the durable record of what it has
//! opened at each leaf.
//!
//! Openings of two different digests at one leaf let anyone forge at that leaf, so a keyholder
//! opens one `(message, randomizer)` pair per leaf, for ever. It writes the pair to its record
//! and syncs the record before the opening leaves [`Keyholder::open`]. A second request at the
//! leaf gets the same opening if the pair is the same, and a refusal otherwise.
//!
//! The record is one blob per key: leaf `e` is the [`RECORD_LEN`] bytes at `e * RECORD_LEN`, zero
//! while the leaf is free. A record that is neither zero nor the requested pair refuses, so an
//! interrupted write costs the leaf and never opens it twice.
//!
//! The randomizer is not the caller's choice: the keyholder searches from the session's base and
//! takes the first randomizer that gives a codeword, as the reference signer does.

use super::{
    threshold,
    tprf::{Parties, Share},
    xmss::{Digest, MESSAGE_LEN, Message, N, PublicKey, V},
};
use commonware_runtime::{Blob, Storage};

/// Bytes of a leaf's record: `1 | message | randomizer`.
const RECORD_LEN: usize = 1 + MESSAGE_LEN + N;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the keyholder is not in the quorum")]
    Quorum,
    #[error("no randomizer gives a codeword")]
    NoCodeword,
    #[error("leaf {0} has opened another message or randomizer")]
    Used(u32),
    #[error("the record of openings: {0}")]
    Storage(#[from] commonware_runtime::Error),
}

pub struct Keyholder<B: Blob> {
    share: Share,
    key: PublicKey,
    record: B,
    /// Bytes of `record`.
    len: u64,
}

impl<B: Blob> Keyholder<B> {
    /// The keyholder of `key` with `share`, its record the blob of `partition` named by the key.
    pub async fn init(
        storage: &impl Storage<Blob = B>,
        partition: &str,
        key: PublicKey,
        share: Share,
    ) -> Result<Self, Error> {
        let (record, len) = storage.open(partition, &key.to_bytes()).await?;
        Ok(Self {
            share,
            key,
            record,
            len,
        })
    }

    /// Opens `message` at `leaf` for `quorum`: the randomizer, the first from `base` that gives a
    /// codeword, and this keyholder's opening under it (`threshold::combine` takes the openings of
    /// the whole quorum). The pair is durable in the record before this returns.
    ///
    /// The search is about 130,000 hashes on the calling task.
    pub async fn open(
        &mut self,
        quorum: Parties,
        leaf: u32,
        base: &Digest,
        message: &Message,
    ) -> Result<(Digest, [Digest; V]), Error> {
        if !self.share.in_quorum(quorum) {
            return Err(Error::Quorum);
        }
        let (randomizer, _) = self
            .key
            .grind(leaf, base, message)
            .ok_or(Error::NoCodeword)?;
        let opening = threshold::open(&self.share, &self.key, quorum, leaf, &randomizer, message)
            .ok_or(Error::Quorum)?;
        self.claim(leaf, message, &randomizer).await?;
        Ok((randomizer, opening))
    }

    /// Makes `(message, randomizer)` the pair of `leaf`, durably, unless the leaf has another.
    async fn claim(
        &mut self,
        leaf: u32,
        message: &Message,
        randomizer: &Digest,
    ) -> Result<(), Error> {
        let mut pair = [1; RECORD_LEN];
        pair[1..=MESSAGE_LEN].copy_from_slice(message);
        pair[1 + MESSAGE_LEN..].copy_from_slice(randomizer);

        let at = u64::from(leaf) * RECORD_LEN as u64;
        let end = at + RECORD_LEN as u64;
        if end > self.len {
            // Zeros up to the end of this record; what an interrupted write left stays.
            self.record.resize(end).await?;
            self.len = end;
        }
        let stored = self
            .record
            .read_at(at, RECORD_LEN, Default::default())
            .await?
            .coalesce();
        if stored.as_ref() == pair {
            return Ok(());
        }
        if stored.as_ref() != [0; RECORD_LEN] {
            return Err(Error::Used(leaf));
        }
        self.record
            .write_at(at, pair.to_vec(), Default::default())
            .await?;
        self.record.sync().await?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pq/keyholder.rs"]
mod tests;

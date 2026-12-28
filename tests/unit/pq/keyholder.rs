//! Unit tests of `crate::pq::keyholder`: a child module of it (`#[path]` in
//! `src/pq/keyholder.rs`), so private items are in scope.

use super::*;
use crate::pq::{threshold, xmss};
use commonware_runtime::{Runner as _, deterministic};
use rand::{SeedableRng as _, rngs::StdRng};

impl<B: Blob> Keyholder<B> {
    /// The bytes of the record of openings.
    pub(crate) fn record_len(&self) -> u64 {
        self.len
    }

    /// The record of openings as an older copy of the storage has it: `leaf` is free.
    pub(crate) async fn put_back(&mut self, leaf: u32) {
        let at = u64::from(leaf) * RECORD_LEN as u64;
        let free = vec![0; RECORD_LEN];
        let written = self.record.write_at(at, free, Default::default()).await;
        written.unwrap();
    }
}

const PARTITION: &str = "pq-openings";
const MESSAGE: Message = [0x42; MESSAGE_LEN];
const OTHER: Message = [0x43; MESSAGE_LEN];
const BASE: Digest = [9; N];

type Holder = Keyholder<<deterministic::Context as Storage>::Blob>;

/// The same 3-of-4 key of two leaves every time, and its `cpk`.
fn dealt() -> (threshold::Dealt, Vec<u8>) {
    let mut cpk = Vec::new();
    let dealt = threshold::deal(&mut StdRng::seed_from_u64(7), 4, 3, 1, &mut cpk).unwrap();
    (dealt, cpk)
}

/// The keyholders of the key, each with its own record.
async fn keyholders(context: &deterministic::Context) -> (threshold::Dealt, Vec<Holder>, Vec<u8>) {
    let (mut dealt, cpk) = dealt();
    let key = dealt.public.key;
    let mut holders = Vec::new();
    for share in dealt.shares.drain(..) {
        let partition = format!("{PARTITION}-{}", share.index());
        holders.push(
            Keyholder::init(context, &partition, key, share)
                .await
                .unwrap(),
        );
    }
    (dealt, holders, cpk)
}

#[test]
fn a_quorum_of_keyholders_signs() {
    deterministic::Runner::default().start(|context| async move {
        let (dealt, mut holders, cpk) = keyholders(&context).await;
        let mut openings = Vec::new();
        let mut randomizer = [0; N];
        for holder in &mut holders[1..] {
            let (ground, opening) = holder.open(0b1110, 1, &BASE, &MESSAGE).await.unwrap();
            randomizer = ground;
            openings.push(opening);
        }
        let record = cpk[threshold::RECORD_LEN..].try_into().unwrap();
        let signature =
            threshold::combine(&dealt.public, record, 1, &randomizer, &MESSAGE, &openings).unwrap();
        assert!(xmss::verify(&dealt.public.key, &MESSAGE, &signature));
    });
}

#[test]
fn a_keyholder_opens_for_all_its_quorums_and_gives_them_again() {
    deterministic::Runner::default().start(|context| async move {
        let (dealt, mut holders, cpk) = keyholders(&context).await;
        assert_eq!(holders[0].opened(1, &MESSAGE).await.unwrap(), None);
        let mut opened = Vec::new();
        for holder in &mut holders {
            let (randomizer, openings) = holder.open_all(1, &BASE, &MESSAGE).await.unwrap();
            assert_eq!(openings.len(), 3);
            let again = holder.opened(1, &MESSAGE).await.unwrap();
            assert_eq!(again, Some((randomizer, openings.clone())));
            assert!(matches!(
                holder.opened(1, &OTHER).await,
                Err(Error::Used(1))
            ));
            opened.push((randomizer, openings));
        }
        // The quorum of keyholders 1 to 3 is the last one of each of them.
        let randomizer = opened[1].0;
        let openings: Vec<_> = opened[1..].iter().map(|(_, all)| all[2]).collect();
        let record = cpk[threshold::RECORD_LEN..].try_into().unwrap();
        let signature =
            threshold::combine(&dealt.public, record, 1, &randomizer, &MESSAGE, &openings).unwrap();
        assert!(xmss::verify(&dealt.public.key, &MESSAGE, &signature));
    });
}

#[test]
fn a_leaf_opens_one_message_and_randomizer() {
    deterministic::Runner::default().start(|context| async move {
        let (_, mut holders, _) = keyholders(&context).await;
        let holder = &mut holders[0];
        let first = holder.open(0b0111, 0, &BASE, &MESSAGE).await.unwrap();

        // The same pair again, also for another quorum.
        assert_eq!(
            holder.open(0b0111, 0, &BASE, &MESSAGE).await.unwrap(),
            first
        );
        let other_quorum = holder.open(0b1011, 0, &BASE, &MESSAGE).await.unwrap();
        assert_eq!(other_quorum.0, first.0);
        assert_ne!(other_quorum.1, first.1);

        // Another message, or the same message under another randomizer.
        assert!(matches!(
            holder.open(0b0111, 0, &BASE, &OTHER).await,
            Err(Error::Used(0))
        ));
        assert!(matches!(
            holder.open(0b0111, 0, &[8; N], &MESSAGE).await,
            Err(Error::Used(0))
        ));

        // Another leaf is free.
        holder.open(0b0111, 1, &BASE, &OTHER).await.unwrap();
    });
}

#[test]
fn the_record_survives_a_restart() {
    deterministic::Runner::default().start(|context| async move {
        let (_, mut holders, _) = keyholders(&context).await;
        let first = holders[0].open(0b0111, 0, &BASE, &MESSAGE).await.unwrap();
        drop(holders);

        let (_, mut holders, _) = keyholders(&context).await;
        let holder = &mut holders[0];
        assert!(matches!(
            holder.open(0b0111, 0, &BASE, &OTHER).await,
            Err(Error::Used(0))
        ));
        assert_eq!(
            holder.open(0b0111, 0, &BASE, &MESSAGE).await.unwrap(),
            first
        );
    });
}

#[test]
fn a_refused_request_takes_no_leaf() {
    deterministic::Runner::default().start(|context| async move {
        let (_, mut holders, _) = keyholders(&context).await;
        let holder = &mut holders[0];
        // Keyholder 0 is not in this quorum.
        assert!(matches!(
            holder.open(0b1110, 0, &BASE, &MESSAGE).await,
            Err(Error::Quorum)
        ));
        holder.open(0b0111, 0, &BASE, &OTHER).await.unwrap();
    });
}

/// A record that an interrupted write left in part is neither free nor any pair: the leaf is
/// lost, and it is not opened.
#[test]
fn a_partial_record_refuses() {
    deterministic::Runner::default().start(|context| async move {
        let (_, mut holders, _) = keyholders(&context).await;
        let holder = &mut holders[0];
        holder.open(0b0111, 1, &BASE, &MESSAGE).await.unwrap();
        holder
            .record
            .write_at(0, vec![1, 0x42], Default::default())
            .await
            .unwrap();
        assert!(matches!(
            holder.open(0b0111, 0, &BASE, &MESSAGE).await,
            Err(Error::Used(0))
        ));
    });
}

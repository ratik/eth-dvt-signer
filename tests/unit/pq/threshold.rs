//! Unit tests of `crate::pq::threshold`: a child module of it (`#[path]` in
//! `src/pq/threshold.rs`), so private items are in scope.

use super::*;
use rand::{SeedableRng as _, rngs::StdRng};

const MESSAGE: Message = [0x42; xmss::MESSAGE_LEN];

struct Key {
    dealt: Dealt,
    cpk: Vec<u8>,
}

impl Key {
    fn new(n: u8, t: u8, log_leaves: u8) -> Self {
        let mut cpk = Vec::new();
        let dealt = deal(&mut StdRng::seed_from_u64(7), n, t, log_leaves, &mut cpk).unwrap();
        assert_eq!(cpk.len(), RECORD_LEN << log_leaves);
        assert_eq!(dealt.public.leaves(), 1 << log_leaves);
        Self { dealt, cpk }
    }

    fn randomizer(&self, leaf: u32) -> Digest {
        self.dealt
            .public
            .key
            .grind(leaf, &[9; N], &MESSAGE)
            .unwrap()
            .0
    }

    fn openings(&self, quorum: Parties, leaf: u32, randomizer: &Digest) -> Vec<[Digest; V]> {
        let key = &self.dealt.public.key;
        self.dealt
            .shares
            .iter()
            .filter_map(|share| open(share, key, quorum, leaf, randomizer, &MESSAGE))
            .collect()
    }

    fn combine(
        &self,
        leaf: u32,
        randomizer: &Digest,
        openings: &[[Digest; V]],
    ) -> Option<Signature> {
        let record = self.cpk[leaf as usize * RECORD_LEN..][..RECORD_LEN]
            .try_into()
            .unwrap();
        combine(
            &self.dealt.public,
            record,
            leaf,
            randomizer,
            &MESSAGE,
            openings,
        )
    }
}

#[test]
fn every_quorum_signs_at_every_leaf() {
    let key = Key::new(4, 3, 2);
    for leaf in 0..4 {
        let randomizer = key.randomizer(leaf);
        let mut signatures = [0b0111, 0b1011, 0b1101, 0b1110].map(|quorum| {
            let openings = key.openings(quorum, leaf, &randomizer);
            assert_eq!(openings.len(), 3);
            key.combine(leaf, &randomizer, &openings).unwrap()
        });
        assert!(xmss::verify(
            &key.dealt.public.key,
            &MESSAGE,
            &signatures[0]
        ));
        // One message and randomizer at a leaf: one signature, whoever opens it.
        signatures.reverse();
        assert!(signatures.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

#[test]
fn a_wrong_opening_fails_and_another_quorum_signs() {
    let key = Key::new(4, 3, 1);
    let randomizer = key.randomizer(1);

    let mut openings = key.openings(0b0111, 1, &randomizer);
    // Every chain: a chain that opens at its end takes no share.
    for chain in &mut openings[2] {
        chain[0] ^= 1;
    }
    assert!(key.combine(1, &randomizer, &openings).is_none());
    openings.pop();
    assert!(key.combine(1, &randomizer, &openings).is_none());

    let openings = key.openings(0b1011, 1, &randomizer);
    assert!(key.combine(1, &randomizer, &openings).is_some());
}

#[test]
fn nothing_opens_without_a_codeword_or_outside_the_key() {
    let key = Key::new(4, 3, 1);
    let public = &key.dealt.public.key;
    // A randomizer that was not ground: almost never a codeword.
    assert!(open(&key.dealt.shares[0], public, 0b0111, 0, &[9; N], &MESSAGE).is_none());

    let randomizer = public.grind(2, &[9; N], &MESSAGE).unwrap().0;
    let openings = key.openings(0b0111, 2, &randomizer);
    let record = [0; RECORD_LEN];
    assert!(
        combine(
            &key.dealt.public,
            &record,
            2,
            &randomizer,
            &MESSAGE,
            &openings
        )
        .is_none()
    );

    assert!(
        deal(
            &mut StdRng::seed_from_u64(7),
            4,
            3,
            MAX_LOG_LEAVES + 1,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(deal(&mut StdRng::seed_from_u64(7), 4, 5, 0, &mut Vec::new()).is_err());
}

/// Five of seven, a key of one leaf. With `PQ_VECTOR` set, writes the public key, the message and
/// the signature to that file, for `tests/fixtures/pq/reference.py check`.
#[test]
fn five_of_seven_signs() {
    let key = Key::new(7, 5, 0);
    let randomizer = key.randomizer(0);
    let openings = key.openings(0b101_1011, 0, &randomizer);
    let signature = key.combine(0, &randomizer, &openings).unwrap();
    if let Some(path) = std::env::var_os("PQ_VECTOR") {
        let lines = [
            hex::encode(key.dealt.public.key.to_bytes()),
            hex::encode(MESSAGE),
            hex::encode(signature.to_bytes()),
        ];
        std::fs::write(path, lines.join("\n")).unwrap();
    }
}

/// A measurement, not a check: makes a key of the default size as the dealer does, `cpk` to a
/// file, and prints the time and this process's peak memory (Linux).
/// `cargo test --release --features pq --lib key_generation_at_full_size -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: minutes, and 1 GB in TMPDIR"]
fn key_generation_at_full_size() {
    use std::io::Write as _;
    let path = std::env::temp_dir().join("pq-bench.cpk");
    let mut file = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let start = std::time::Instant::now();
    let mut dealing = Dealing::new(&mut StdRng::seed_from_u64(7), 7, 5, 18).unwrap();
    let threads = std::thread::available_parallelism().map_or(1, usize::from) - 1;
    loop {
        let made = dealing.chunks(threads.max(1));
        if made.is_empty() {
            break;
        }
        made.iter().for_each(|chunk| file.write_all(chunk).unwrap());
    }
    file.flush().unwrap();
    let chunks = start.elapsed();
    let dealt = dealing.finish();
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let peak = status.lines().find(|line| line.starts_with("VmHWM"));
    println!(
        "5 of 7, 2^18 leaves, {threads} threads: chunks {chunks:?}, with the tree {:?}; cpk {} bytes, public file {} bytes; {}",
        start.elapsed(),
        std::fs::metadata(&path).unwrap().len(),
        dealt.public.encode_size(),
        peak.unwrap_or("VmHWM unknown"),
    );
    std::fs::remove_file(path).unwrap();
}

/// A signing root's signature verifies as the Web3Signer validator key's (what the gateway
/// checks); another root, a changed byte or a short signature do not.
#[test]
fn a_signature_of_a_root_verifies_as_the_validator_keys() {
    let root = [0x24; 32];
    let (key, signature) = test_signature(&root);
    let (key, signature) = (crate::pq::state::validator_key(&key), signature.to_bytes());
    let verify = crate::eth::web3signer::verify_signature;
    assert!(verify(&key, &root, &signature));
    assert!(!verify(&key, &[0x25; 32], &signature));
    let mut changed = signature;
    changed[100] ^= 1;
    assert!(!verify(&key, &root, &changed));
    assert!(!verify(&key, &root, &signature[..96]));
}

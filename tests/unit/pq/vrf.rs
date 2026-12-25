//! Unit tests of `crate::pq::vrf`: a child module of it (`#[path]` in `src/pq/vrf.rs`), so
//! private items are in scope.

use super::*;

/// The root, then the proof of slot 2500, of the tree of depth 12 of the seed `07..07`, from the
/// spec's functions (`tests/fixtures/pq/vrf_reference.py 0707..07 12 2500`).
const REFERENCE: &str = include_str!("../../fixtures/pq/vrf_depth12_slot2500.hex");
const SEED: Seed = [7; 32];

#[test]
fn the_tree_is_the_specs_whatever_part_of_it_is_kept() {
    let mut reference = REFERENCE.lines().map(|line| {
        let value: Node = hex::decode(line).unwrap().try_into().unwrap();
        value
    });
    let root = reference.next().unwrap();
    let proof: Vec<Node> = reference.collect();
    assert_eq!(proof.len(), 13);

    // Slot 2500 is in the third batch of secrets.
    for (cut, threads) in [(0, 3), (5, 1), (5, 4), (12, 2)] {
        let tree = Tree::build(&SEED, 12, cut, threads);
        assert_eq!(tree.root(), root, "cut {cut}");
        assert_eq!(tree.proof(&SEED, 2500).unwrap(), proof, "cut {cut}");
        assert!(tree.proof(&SEED, 4096).is_none());
        assert_eq!(Tree::from_bytes(&tree.to_bytes()), Some(tree));
    }
    assert_eq!(secret(&SEED, 2500), proof[0]);
}

#[test]
fn a_proof_is_of_its_slot_and_its_secret() {
    let tree = Tree::build(&SEED, 8, 3, 2);
    let root = tree.root();
    for slot in [0, 1, 100, 255] {
        let proof = tree.proof(&SEED, slot).unwrap();
        assert!(verify(&root, slot, &proof));
        assert!(!verify(&root, slot ^ 1, &proof));
        for at in 0..proof.len() {
            let mut changed = proof.clone();
            changed[at][0] ^= 1;
            assert!(!verify(&root, slot, &changed), "value {at}");
        }
    }
    assert!(!verify(&root, 0, &[]));
    let bytes = tree.to_bytes();
    assert!(Tree::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    assert!(Tree::from_bytes(&[33, 16]).is_none());
    assert_ne!(Tree::build(&[8; 32], 8, 3, 2).root(), root);
}

/// A test's small tree gives a root and proofs of the validator's depth.
#[test]
fn a_smaller_tree_is_the_start_of_a_whole_one() {
    let tree = Tree::build(&SEED, 8, 3, 2);
    let root = tree.validator_root();
    let proof = tree.validator_proof(&SEED, 100).unwrap();
    assert_eq!(proof.len(), 1 + DEPTH as usize);
    assert!(verify(&root, 100, &proof));
    assert!(!verify(&root, 100 + 256, &proof));
    assert!(tree.validator_proof(&SEED, 256).is_none());
}

/// A measurement, not a check: the validator's whole tree.
/// `cargo test --release --features pq --lib the_whole_tree_at_full_size -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: minutes on every core"]
fn the_whole_tree_at_full_size() {
    let threads = std::thread::available_parallelism().map_or(1, usize::from) - 1;
    let start = std::time::Instant::now();
    let tree = Tree::build(&SEED, DEPTH, CUT, threads.max(1));
    let built = start.elapsed();
    let slot = 3_000_000_000;
    let start = std::time::Instant::now();
    let proof = tree.proof(&SEED, slot).unwrap();
    println!(
        "2^32 leaves, {threads} threads: built in {built:?}; a proof in {:?}; kept {} bytes",
        start.elapsed(),
        tree.levels.iter().map(Vec::len).sum::<usize>() * NODE_LEN,
    );
    assert!(verify(&tree.root(), slot, &proof));
}

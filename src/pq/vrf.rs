//! The validator's VRF tree of the consensus-specs `pq` branch (`validator.md`, "VRF tree";
//! `beacon-chain.md`, `compute_vrf_leaf`, `is_valid_vrf_proof`): a Merkle tree of SHAKE256
//! (40-byte output) with one leaf per slot, derived from a 32-byte seed. Its root goes into the
//! deposit and never changes; the proof for a slot is the proposer's RANDAO reveal.
//!
//! The tree has 2^32 leaves. [`Tree`] keeps the nodes from [`CUT`] levels above the leaves up
//! (4.7 MB) and makes the part of a proof below that again from the seed (2^16 leaves).
//!
//! Not threshold: who has the seed makes every proof (docs/research/pq-validator-signatures.md,
//! "VRF seed").

use sha3::{
    Shake256,
    digest::{ExtendableOutput as _, Update as _},
};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const NODE_LEN: usize = 40;
pub type Node = [u8; NODE_LEN];
pub type Seed = [u8; 32];
/// `VRF_TREE_DEPTH`.
pub const DEPTH: u32 = 32;
/// The levels below this one are not kept.
pub const CUT: u32 = 16;
/// `VRF_SECRET_BATCH_SIZE`: the secrets of this many leaves come from one SHAKE256 output.
const BATCH: u64 = 1024;

fn shake<const LEN: usize>(parts: &[&[u8]]) -> [u8; LEN] {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; LEN];
    hasher.finalize_xof_into(&mut out);
    out
}

/// The secrets of the leaves of `batch`, one after another.
fn secrets(seed: &Seed, batch: u64) -> Box<[u8; NODE_LEN * BATCH as usize]> {
    let mut hasher = Shake256::default();
    hasher.update(b"VRF_SECRET");
    hasher.update(seed);
    hasher.update(&batch.to_le_bytes());
    let mut out = Box::new([0; NODE_LEN * BATCH as usize]);
    hasher.finalize_xof_into(&mut out[..]);
    out
}

/// `compute_vrf_secret`.
pub fn secret(seed: &Seed, index: u64) -> Node {
    let at = NODE_LEN * (index % BATCH) as usize;
    secrets(seed, index / BATCH)[at..at + NODE_LEN]
        .try_into()
        .expect("a secret")
}

/// `compute_vrf_leaf`.
fn leaf(secret: &Node, index: u64) -> Node {
    shake(&[b"VRF_LEAF", secret, &index.to_le_bytes()])
}

fn parent(left: &Node, right: &Node) -> Node {
    shake(&[left, right])
}

/// The level above `level`.
fn above(level: &[Node]) -> Vec<Node> {
    let pairs = level.as_chunks::<2>().0.iter();
    pairs.map(|[left, right]| parent(left, right)).collect()
}

/// The levels of the subtree whose root is the node `index` at `height`: its leaves first, its
/// root last.
fn subtree(seed: &Seed, height: u32, index: u64) -> Vec<Vec<Node>> {
    let first = index << height;
    let mut batch = (u64::MAX, secrets(seed, 0));
    let leaves: Vec<Node> = (first..first + (1 << height))
        .map(|at| {
            if batch.0 != at / BATCH {
                batch = (at / BATCH, secrets(seed, at / BATCH));
            }
            let secret = &batch.1[NODE_LEN * (at % BATCH) as usize..][..NODE_LEN];
            leaf(secret.try_into().expect("a secret"), at)
        })
        .collect();
    let mut levels = vec![leaves];
    for _ in 0..height {
        levels.push(above(&levels[levels.len() - 1]));
    }
    levels
}

/// The kept part of a VRF tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    cut: u32,
    /// The nodes `cut` levels above the leaves first, the root last.
    levels: Vec<Vec<Node>>,
}

impl Tree {
    /// The tree of `seed` with `2^depth` leaves, on `threads` threads. With [`DEPTH`] and
    /// [`CUT`] it is the validator's; smaller ones are for tests.
    pub fn build(seed: &Seed, depth: u32, cut: u32, threads: usize) -> Self {
        assert!(cut <= depth && depth <= DEPTH && threads > 0);
        // The threads take the next subtree from a shared counter: with equal parts fixed in
        // advance, a thread that has a core to itself ends early and the core idles.
        let count = 1usize << (depth - cut);
        let next = AtomicUsize::new(0);
        let made: Vec<Vec<(usize, Node)>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut made = Vec::new();
                        loop {
                            let at = next.fetch_add(1, Ordering::Relaxed);
                            if at >= count {
                                break made;
                            }
                            let root = subtree(seed, cut, at as u64).pop().expect("a root")[0];
                            made.push((at, root));
                        }
                    })
                })
                .collect();
            let made = workers.into_iter().map(|worker| worker.join());
            made.map(|made| made.expect("the tree does not panic"))
                .collect()
        });
        let mut nodes = vec![[0; NODE_LEN]; count];
        for (at, node) in made.into_iter().flatten() {
            nodes[at] = node;
        }
        let mut levels = vec![nodes];
        for _ in cut..depth {
            levels.push(above(&levels[levels.len() - 1]));
        }
        Self { cut, levels }
    }

    /// The file a node keeps: `depth | cut | the nodes cut levels above the leaves`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let depth = self.cut + self.levels.len() as u32 - 1;
        let mut bytes = vec![depth as u8, self.cut as u8];
        bytes.extend_from_slice(self.levels[0].as_flattened());
        bytes
    }

    /// The tree of [`Self::to_bytes`]. `None` for other bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&[depth, cut], nodes) = bytes.split_first_chunk::<2>()?;
        let (depth, cut) = (u32::from(depth), u32::from(cut));
        let (nodes, rest) = nodes.as_chunks::<NODE_LEN>();
        let whole = cut <= depth && depth <= DEPTH && depth - cut <= DEPTH - CUT;
        if !whole || !rest.is_empty() || nodes.len() != 1 << (depth - cut) {
            return None;
        }
        let mut levels = vec![nodes.to_vec()];
        for _ in cut..depth {
            levels.push(above(&levels[levels.len() - 1]));
        }
        Some(Self { cut, levels })
    }

    /// `compute_vrf_root`.
    pub fn root(&self) -> Node {
        self.levels[self.levels.len() - 1][0]
    }

    /// `compute_vrf_proof`: the secret of `slot`, then its leaf's branch. `None` for a slot the
    /// tree does not have.
    pub fn proof(&self, seed: &Seed, slot: u64) -> Option<Vec<Node>> {
        if slot >> self.cut >= self.levels[0].len() as u64 {
            return None;
        }
        let below = subtree(seed, self.cut, slot >> self.cut);
        let local = slot & ((1 << self.cut) - 1);
        let mut proof = vec![secret(seed, slot)];
        proof.extend(
            (0..self.cut).map(|height| below[height as usize][(local >> height ^ 1) as usize]),
        );
        let kept = self
            .levels
            .iter()
            .take(self.levels.len() - 1)
            .zip(self.cut..);
        proof.extend(kept.map(|(level, height)| level[(slot >> height ^ 1) as usize]));
        Some(proof)
    }
}

impl Tree {
    /// The levels between this tree's root and [`DEPTH`].
    fn missing(&self) -> usize {
        DEPTH as usize + 1 - self.cut as usize - self.levels.len()
    }

    /// The validator's VRF root: this tree's, or for a test's smaller tree the root of a tree of
    /// [`DEPTH`] whose first slots are this tree's and whose other nodes are zero, so that a
    /// devnet's chain takes it.
    pub fn validator_root(&self) -> Node {
        (0..self.missing()).fold(self.root(), |node, _| parent(&node, &[0; NODE_LEN]))
    }

    /// The proof of `slot` under [`Self::validator_root`].
    pub fn validator_proof(&self, seed: &Seed, slot: u64) -> Option<Vec<Node>> {
        let mut proof = self.proof(seed, slot)?;
        proof.extend(std::iter::repeat_n([0; NODE_LEN], self.missing()));
        Some(proof)
    }
}

/// `is_valid_vrf_proof` against `root`, for a tree as deep as the proof's branch.
pub fn verify(root: &Node, slot: u64, proof: &[Node]) -> bool {
    root_of(slot, proof).as_ref() == Some(root)
}

/// The root that `proof` leads to from the leaf of `slot`. `None` for an empty proof.
pub fn root_of(slot: u64, proof: &[Node]) -> Option<Node> {
    let (secret, branch) = proof.split_first()?;
    let mut value = leaf(secret, slot);
    for (height, sibling) in branch.iter().enumerate() {
        value = if slot >> height & 1 == 1 {
            parent(sibling, &value)
        } else {
            parent(&value, sibling)
        };
    }
    Some(value)
}

#[cfg(test)]
#[path = "../../tests/unit/pq/vrf.rs"]
mod tests;

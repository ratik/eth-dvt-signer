//! Threshold leanXMSS after PRAWNS (ePrint 2026/2142, §3): the dealer's key generation, a
//! keyholder's opening shares, and the combiner.
//!
//! The start of every chain is the threshold PRF at `(leaf, chain, 0)`. The combiner's public
//! key `cpk` holds, for every leaf, each chain's values at positions 1 and 2 xored with the PRF
//! at that point, and the chain's end in clear. To sign, each keyholder of a quorum sends its PRF
//! share at the position the message digest opens, with the digest as the context; the combiner
//! xors the shares and unmasks.
//!
//! What this module does not do, and its caller must (docs/research/pq-validator-signatures.md,
//! §4.4): a keyholder writes `(leaf, message, randomizer)` durably before it calls [`open`], and
//! never opens a second message or randomizer at a leaf.

use super::{
    tprf::{self, Master, Parties, Point, Share},
    xmss::{self, Digest, HEIGHT, LAST, Message, N, PublicKey, Signature, V, chain_step, codeword},
};
use rand_core::CryptoRng;
use std::io::{self, Write};

/// Bytes of one leaf's record in `cpk`: for each chain, its values at positions 1, 2 and 3.
pub const RECORD_LEN: usize = V * LAST as usize * N;
/// The largest key: 2^20 leaves. The tree of the key's leaves is held in memory.
pub const MAX_LOG_LEAVES: u8 = 20;

/// Where the value of `chain` at `position` (1 to 3) is in a record.
fn slot(chain: usize, position: u8) -> core::ops::Range<usize> {
    let at = (chain * usize::from(LAST) + usize::from(position) - 1) * N;
    at..at + N
}

/// The public tree of a dealt key: what the combiner needs for a signature's path.
pub struct Public {
    pub key: PublicKey,
    /// The nodes above the key's leaves: `levels[0]` the leaves, the last level one node.
    levels: Vec<Vec<Digest>>,
    /// The sibling of that one node's ancestor at each level above: surrogate nodes, random
    /// values in place of the subtrees the key does not have.
    surrogates: Vec<Digest>,
}

impl Public {
    /// How many leaves the key has: it signs at leaves `0..leaves`.
    pub fn leaves(&self) -> u32 {
        self.levels[0].len() as u32
    }

    fn path(&self, leaf: u32) -> Option<[Digest; HEIGHT]> {
        if leaf >= self.leaves() {
            return None;
        }
        let real = self.levels.len() - 1;
        Some(core::array::from_fn(|level| {
            if level < real {
                self.levels[level][(leaf as usize >> level) ^ 1]
            } else {
                self.surrogates[level - real]
            }
        }))
    }
}

/// What key generation gives: the public tree, and each party's key share, to send to it.
pub struct Dealt {
    pub public: Public,
    pub shares: Vec<Share>,
}

/// Makes a key of `2^log_leaves` leaves for `t` of `n` parties, and writes `cpk` to `cpk`, one
/// record of [`RECORD_LEN`] bytes per leaf, in order. The master key exists only inside this call.
///
/// shortcut: one thread, about 288 PRF evaluations per leaf; split the leaf range over threads
/// when keygen time is measured.
pub fn deal(
    rng: &mut impl CryptoRng,
    n: u8,
    t: u8,
    log_leaves: u8,
    cpk: &mut impl Write,
) -> io::Result<Dealt> {
    let invalid = |what| io::Error::new(io::ErrorKind::InvalidInput, what);
    if log_leaves > MAX_LOG_LEAVES {
        return Err(invalid("too many leaves"));
    }
    let master = Master::generate(rng, n, t).ok_or_else(|| invalid("threshold or parties"))?;
    let mut param = [0; N];
    rng.fill_bytes(&mut param);

    let mut leaves = Vec::with_capacity(1 << log_leaves);
    let mut record = [0; RECORD_LEN];
    for leaf in 0..1u32 << log_leaves {
        let mut ends = [[0; N]; V];
        for (chain, end) in ends.iter_mut().enumerate() {
            let point = |position| Point {
                leaf,
                chain: chain as u8,
                position,
            };
            let mut value = master.eval(point(0));
            for position in 1..=LAST {
                value = chain_step(&param, leaf, chain, position - 1, &value);
                let stored = &mut record[slot(chain, position)];
                stored.copy_from_slice(&value);
                if position < LAST {
                    for (byte, mask) in stored.iter_mut().zip(master.eval(point(position))) {
                        *byte ^= mask;
                    }
                }
            }
            *end = value;
        }
        cpk.write_all(&record)?;
        leaves.push(xmss::leaf_hash(&param, leaf, &ends));
    }

    let mut levels = vec![leaves];
    for level in 1..=usize::from(log_leaves) {
        let below = &levels[level - 1];
        let nodes = below
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
            .map(|(index, [left, right])| xmss::node(&param, level, index as u32, left, right))
            .collect();
        levels.push(nodes);
    }
    let surrogates: Vec<Digest> = (usize::from(log_leaves)..HEIGHT)
        .map(|_| {
            let mut node = [0; N];
            rng.fill_bytes(&mut node);
            node
        })
        .collect();
    let top = levels[usize::from(log_leaves)][0];
    let root = xmss::fold(&param, log_leaves.into(), 0, top, &surrogates);

    Ok(Dealt {
        public: Public {
            key: PublicKey { root, param },
            levels,
            surrogates,
        },
        shares: (0..n).map(|index| master.share(index)).collect(),
    })
}

/// A keyholder's opening of `message` at `leaf` under `randomizer`, for `quorum`: its share of
/// each chain's PRF value at the position the digest opens (zeros for a chain that opens at its
/// end, which is public). `None` if the digest is not a codeword or the keyholder is not in
/// `quorum`.
///
/// The caller has recorded `(leaf, message, randomizer)` durably and opens nothing else at
/// `leaf`: openings of two digests at one leaf let anyone forge at that leaf.
pub fn open(
    share: &Share,
    key: &PublicKey,
    quorum: Parties,
    leaf: u32,
    randomizer: &Digest,
    message: &Message,
) -> Option<[Digest; V]> {
    let digest = key.digest(leaf, randomizer, message);
    let digits = codeword(&digest)?;
    let mut out = [[0; N]; V];
    for (chain, position) in digits.into_iter().enumerate() {
        if position < LAST {
            let point = Point {
                leaf,
                chain: chain as u8,
                position,
            };
            out[chain] = share.eval(quorum, point, &digest)?;
        }
    }
    Some(out)
}

/// The signature of `message` at `leaf` under `randomizer`, from the openings of all keyholders
/// of one quorum and the leaf's record of `cpk`. `None` if the result does not verify: a wrong
/// opening, openings of different quorums, or a wrong record.
pub fn combine(
    public: &Public,
    record: &[u8; RECORD_LEN],
    leaf: u32,
    randomizer: &Digest,
    message: &Message,
    openings: &[[Digest; V]],
) -> Option<Signature> {
    let digits = codeword(&public.key.digest(leaf, randomizer, message))?;
    let chains = core::array::from_fn(|chain| {
        let position = digits[chain];
        let mut value = [0; N];
        if position < LAST {
            value = tprf::combine(openings.iter().map(|opening| &opening[chain]));
        }
        if position > 0 {
            for (byte, stored) in value.iter_mut().zip(&record[slot(chain, position)]) {
                *byte ^= stored;
            }
        }
        value
    });
    let signature = Signature {
        leaf,
        randomizer: *randomizer,
        chains,
        path: public.path(leaf)?,
    };
    xmss::verify(&public.key, message, &signature).then_some(signature)
}

#[cfg(test)]
#[path = "../../tests/unit/pq/threshold.rs"]
mod tests;

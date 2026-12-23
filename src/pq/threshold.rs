//! Threshold leanXMSS after PRAWNS (ePrint 2026/2142, §3): the dealer's key generation, a
//! keyholder's opening shares, and the combiner.
//!
//! The start of every chain is the threshold PRF at `(leaf, chain, 0)`. The combiner's public
//! key `cpk` holds, for every leaf, each chain's values at positions 1 and 2 xored with the PRF
//! at that point, and the chain's end in clear. To sign, each keyholder of a quorum sends its PRF
//! share at the position the message digest opens, with the digest as the context; the combiner
//! xors the shares and unmasks.
//!
//! A keyholder opens through `keyholder::Keyholder` only, which records `(leaf, message,
//! randomizer)` durably first and never opens a second pair at a leaf
//! (docs/research/pq-validator-signatures.md, §4.4).

use super::{
    tprf::{self, Master, Parties, Point, Share},
    xmss::{self, Digest, HEIGHT, LAST, Message, N, PublicKey, Signature, V, chain_step, codeword},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};
use std::io;

/// Bytes of one leaf's record in `cpk`: for each chain, its values at positions 1, 2 and 3.
pub const RECORD_LEN: usize = V * LAST as usize * N;
/// The largest key: 2^20 leaves. The tree of the key's leaves is held in memory.
pub const MAX_LOG_LEAVES: u8 = 20;
/// Leaves of one chunk of `cpk`, the unit a node fetches and checks: about 300 KB.
pub const CHUNK_LEAVES: usize = 64;

/// Where the value of `chain` at `position` (1 to 3) is in a record.
fn slot(chain: usize, position: u8) -> core::ops::Range<usize> {
    let at = (chain * usize::from(LAST) + usize::from(position) - 1) * N;
    at..at + N
}

/// The public part of a dealt key: the tree, for a signature's path, and the hash of every chunk
/// of `cpk`, for a node that fetches it. Its encoding is the file the dealer publishes.
#[derive(Debug, PartialEq, Eq)]
pub struct Public {
    pub key: PublicKey,
    /// The nodes above the key's leaves: `levels[0]` the leaves, the last level one node.
    levels: Vec<Vec<Digest>>,
    /// The sibling of that one node's ancestor at each level above: surrogate nodes, random
    /// values in place of the subtrees the key does not have.
    surrogates: Vec<Digest>,
    /// SHA-256 of each [`CHUNK_LEAVES`] records of `cpk`, in order; the last chunk may be shorter.
    chunks: Vec<[u8; 32]>,
}

impl Public {
    /// The tree over `leaves`, a power of two of them, under `param`.
    fn build(
        param: Digest,
        leaves: Vec<Digest>,
        surrogates: Vec<Digest>,
        chunks: Vec<[u8; 32]>,
    ) -> Self {
        let mut levels = vec![leaves];
        while levels[levels.len() - 1].len() > 1 {
            let level = levels.len();
            let nodes = levels[level - 1]
                .as_chunks::<2>()
                .0
                .iter()
                .enumerate()
                .map(|(index, [left, right])| xmss::node(&param, level, index as u32, left, right))
                .collect();
            levels.push(nodes);
        }
        let top = levels.len() - 1;
        let root = xmss::fold(&param, top, 0, levels[top][0], &surrogates);
        Self {
            key: PublicKey { root, param },
            levels,
            surrogates,
            chunks,
        }
    }

    /// Bytes of the encoded public file of a key of `2^log_leaves` leaves.
    pub fn encoded_len(log_leaves: u8) -> usize {
        let leaves = 1usize << log_leaves.min(MAX_LOG_LEAVES);
        xmss::PUBLIC_KEY_LEN
            + 1
            + (leaves + HEIGHT - usize::from(log_leaves.min(MAX_LOG_LEAVES))) * N
            + leaves.div_ceil(CHUNK_LEAVES) * 32
    }

    /// How many leaves the key has: it signs at leaves `0..leaves`.
    pub fn leaves(&self) -> u32 {
        self.levels[0].len() as u32
    }

    /// `log2` of [`Self::leaves`].
    pub fn log_leaves(&self) -> u8 {
        (self.levels.len() - 1) as u8
    }

    /// How many chunks `cpk` has.
    pub fn chunks(&self) -> usize {
        self.chunks.len()
    }

    /// Whether `bytes` are chunk `index` of this key's `cpk`: its length and hash are the
    /// dealer's, and the chain ends of every record hash to the record's leaf. The masked values
    /// of a record cannot be checked without opening its leaf.
    pub fn is_chunk(&self, index: usize, bytes: &[u8]) -> bool {
        let first = index * CHUNK_LEAVES;
        let Some(leaves) = self.levels[0].get(first..) else {
            return false;
        };
        let leaves = &leaves[..leaves.len().min(CHUNK_LEAVES)];
        let (records, rest) = bytes.as_chunks::<RECORD_LEN>();
        rest.is_empty()
            && records.len() == leaves.len()
            && self.chunks.get(index) == Some(&Sha256::digest(bytes).into())
            && records
                .iter()
                .zip(leaves)
                .enumerate()
                .all(|(at, (record, leaf))| {
                    let ends = core::array::from_fn(|chain| {
                        record[slot(chain, LAST)].try_into().expect("a hash value")
                    });
                    xmss::leaf_hash(&self.key.param, (first + at) as u32, &ends) == *leaf
                })
    }

    /// What combines a signature at `leaf` without this file, from the leaf's `record` of `cpk`.
    pub fn proof(&self, leaf: u32, record: &[u8; RECORD_LEN]) -> Option<LeafProof> {
        Some(LeafProof {
            record: Box::new(*record),
            path: Box::new(self.path(leaf)?),
        })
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

/// `key | log2(leaves) | leaves | surrogates | chunk hashes`.
impl Write for Public {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.key.to_bytes());
        buf.put_u8((self.levels.len() - 1) as u8);
        buf.put_slice(self.levels[0].as_flattened());
        buf.put_slice(self.surrogates.as_flattened());
        buf.put_slice(self.chunks.as_flattened());
    }
}

impl EncodeSize for Public {
    fn encode_size(&self) -> usize {
        xmss::PUBLIC_KEY_LEN
            + 1
            + (self.levels[0].len() + self.surrogates.len()) * N
            + self.chunks.len() * 32
    }
}

/// Rebuilds the tree: a file whose leaves and surrogates do not give the key's root is refused.
impl Read for Public {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let key = PublicKey::from_bytes(&<[u8; xmss::PUBLIC_KEY_LEN]>::read(buf)?);
        let log_leaves = u8::read(buf)?;
        if log_leaves > MAX_LOG_LEAVES {
            return Err(CodecError::Invalid("Public", "too many leaves"));
        }
        let leaves = 1usize << log_leaves;
        let mut hashes = |count: usize| -> Result<Vec<Digest>, CodecError> {
            (0..count).map(|_| <Digest>::read(buf)).collect()
        };
        let leaves_hashes = hashes(leaves)?;
        let surrogates = hashes(HEIGHT - usize::from(log_leaves))?;
        let chunks = (0..leaves.div_ceil(CHUNK_LEAVES))
            .map(|_| <[u8; 32]>::read(buf))
            .collect::<Result<_, _>>()?;
        let public = Self::build(key.param, leaves_hashes, surrogates, chunks);
        if public.key != key {
            return Err(CodecError::Invalid(
                "Public",
                "the tree does not give the root",
            ));
        }
        Ok(public)
    }
}

/// One leaf's part of the public material: its record of `cpk` and its path to the root.
#[derive(Clone, PartialEq, Eq)]
pub struct LeafProof {
    pub record: Box<[u8; RECORD_LEN]>,
    pub path: Box<[Digest; HEIGHT]>,
}

impl LeafProof {
    /// Whether the record's chain ends and the path give the root of `key` at `leaf`. The masked
    /// values of the record cannot be checked without opening the leaf.
    pub fn is_for(&self, key: &PublicKey, leaf: u32) -> bool {
        let ends = core::array::from_fn(|chain| {
            self.record[slot(chain, LAST)]
                .try_into()
                .expect("a hash value")
        });
        let hash = xmss::leaf_hash(&key.param, leaf, &ends);
        xmss::fold(&key.param, 0, leaf, hash, &self.path[..]) == key.root
    }
}

impl core::fmt::Debug for LeafProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LeafProof")
    }
}

impl Write for LeafProof {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.record[..]);
        buf.put_slice(self.path.as_flattened());
    }
}

impl Read for LeafProof {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            record: Box::new(<[u8; RECORD_LEN]>::read(buf)?),
            path: Box::new(<[Digest; HEIGHT]>::read(buf)?),
        })
    }
}

impl FixedSize for LeafProof {
    const SIZE: usize = RECORD_LEN + HEIGHT * N;
}

/// A keyholder's opening: its share of each chain's value ([`open`]).
pub type Opening = [Digest; V];

/// What key generation gives: the public tree, and each party's key share, to send to it.
pub struct Dealt {
    pub public: Public,
    pub shares: Vec<Share>,
}

/// Key generation in steps, so that `cpk` never has to be in memory whole: [`Self::chunks`]
/// until it gives nothing, then [`Self::finish`]. The master key exists only inside this value.
pub struct Dealing {
    master: Master,
    n: u8,
    param: Digest,
    surrogates: Vec<Digest>,
    log_leaves: u8,
    leaves: Vec<Digest>,
    chunks: Vec<[u8; 32]>,
}

impl Dealing {
    /// Starts a key of `2^log_leaves` leaves for `t` of `n` parties: all its randomness is drawn
    /// here.
    pub fn new(rng: &mut impl CryptoRng, n: u8, t: u8, log_leaves: u8) -> io::Result<Self> {
        let invalid = |what| io::Error::new(io::ErrorKind::InvalidInput, what);
        if log_leaves > MAX_LOG_LEAVES {
            return Err(invalid("too many leaves"));
        }
        let master = Master::generate(rng, n, t).ok_or_else(|| invalid("threshold or parties"))?;
        let mut random = || {
            let mut value = [0; N];
            rng.fill_bytes(&mut value);
            value
        };
        let param = random();
        let surrogates = (usize::from(log_leaves)..HEIGHT)
            .map(|_| random())
            .collect();
        Ok(Self {
            master,
            n,
            param,
            surrogates,
            log_leaves,
            leaves: Vec::with_capacity(1 << log_leaves),
            chunks: Vec::new(),
        })
    }

    /// The records of the leaves `first..end` of `cpk`, and the leaves' hashes.
    fn records(&self, first: usize, end: usize) -> (Vec<u8>, Vec<Digest>) {
        let (master, param) = (&self.master, &self.param);
        let mut bytes = vec![0; (end - first) * RECORD_LEN];
        let mut leaves = Vec::with_capacity(end - first);
        for (leaf, record) in (first as u32..).zip(bytes.as_chunks_mut::<RECORD_LEN>().0) {
            let mut ends = [[0; N]; V];
            for (chain, end) in ends.iter_mut().enumerate() {
                let point = |position| Point {
                    leaf,
                    chain: chain as u8,
                    position,
                };
                let mut value = master.eval(point(0));
                for position in 1..=LAST {
                    value = chain_step(param, leaf, chain, position - 1, &value);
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
            leaves.push(xmss::leaf_hash(param, leaf, &ends));
        }
        (bytes, leaves)
    }

    /// The next chunks of `cpk`, in order, `count` of them or fewer at the end: each is
    /// [`CHUNK_LEAVES`] records of [`RECORD_LEN`] bytes, and each is made on a thread of its own.
    /// Empty after the last.
    pub fn chunks(&mut self, count: usize) -> Vec<Vec<u8>> {
        let (first, leaves) = (self.leaves.len(), 1usize << self.log_leaves);
        let this = &*self;
        let made: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (first..leaves)
                .step_by(CHUNK_LEAVES)
                .take(count)
                .map(|at| scope.spawn(move || this.records(at, (at + CHUNK_LEAVES).min(leaves))))
                .collect();
            let made = threads.into_iter().map(|thread| thread.join());
            made.map(|chunk| chunk.expect("key generation does not panic"))
                .collect()
        });
        made.into_iter()
            .map(|(bytes, leaves)| {
                self.leaves.extend(leaves);
                self.chunks.push(Sha256::digest(&bytes).into());
                bytes
            })
            .collect()
    }

    /// The key, once every chunk is made.
    pub fn finish(self) -> Dealt {
        assert_eq!(self.leaves.len(), 1 << self.log_leaves, "chunks remain");
        Dealt {
            shares: (0..self.n).map(|index| self.master.share(index)).collect(),
            public: Public::build(self.param, self.leaves, self.surrogates, self.chunks),
        }
    }
}

/// Makes a key of `2^log_leaves` leaves for `t` of `n` parties, and writes `cpk` to `cpk`.
pub fn deal(
    rng: &mut impl CryptoRng,
    n: u8,
    t: u8,
    log_leaves: u8,
    cpk: &mut impl io::Write,
) -> io::Result<Dealt> {
    let mut dealing = Dealing::new(rng, n, t, log_leaves)?;
    loop {
        let chunks = dealing.chunks(4);
        if chunks.is_empty() {
            return Ok(dealing.finish());
        }
        for chunk in chunks {
            cpk.write_all(&chunk)?;
        }
    }
}

/// A keyholder's opening of `message` at `leaf` under `randomizer`, for `quorum`: its share of
/// each chain's PRF value at the position the digest opens (zeros for a chain that opens at its
/// end, which is public). `None` if the digest is not a codeword or the keyholder is not in
/// `quorum`.
///
/// Not public: openings of two digests at one leaf let anyone forge at that leaf, and
/// `keyholder::Keyholder::open` is what prevents them.
pub(super) fn open(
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
    openings: &[Opening],
) -> Option<Signature> {
    let proof = public.proof(leaf, record)?;
    combine_at(&public.key, &proof, leaf, randomizer, message, openings)
}

/// [`combine`] with the leaf's proof in place of the public file and the record.
pub fn combine_at(
    key: &PublicKey,
    proof: &LeafProof,
    leaf: u32,
    randomizer: &Digest,
    message: &Message,
    openings: &[Opening],
) -> Option<Signature> {
    let record = &proof.record;
    let digits = codeword(&key.digest(leaf, randomizer, message))?;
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
        path: *proof.path,
    };
    xmss::verify(key, message, &signature).then_some(signature)
}

/// For tests outside this module (the gateway's fake nodes): one key of four leaves, 3 of 4, and
/// its signature at leaf 0 of a signing root's message, as the keyholders would make it.
#[cfg(test)]
pub(crate) fn test_signature(root: &[u8; 32]) -> (PublicKey, Signature) {
    use rand::{SeedableRng as _, rngs::StdRng};
    static KEY: std::sync::OnceLock<(Dealt, Vec<u8>)> = std::sync::OnceLock::new();
    let (dealt, cpk) = KEY.get_or_init(|| {
        let mut cpk = Vec::new();
        let dealt = deal(&mut StdRng::seed_from_u64(7), 4, 3, 2, &mut cpk).unwrap();
        (dealt, cpk)
    });
    let message = super::state::message_of_root(root);
    let key = &dealt.public.key;
    let randomizer = key.grind(0, &[9; N], &message).unwrap().0;
    let openings: Vec<_> = dealt.shares[..3]
        .iter()
        .map(|share| open(share, key, 0b0111, 0, &randomizer, &message).unwrap())
        .collect();
    let record = cpk[..RECORD_LEN].try_into().unwrap();
    let signature = combine(&dealt.public, record, 0, &randomizer, &message, &openings).unwrap();
    (*key, signature)
}

#[cfg(test)]
#[path = "../../tests/unit/pq/threshold.rs"]
mod tests;

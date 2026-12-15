//! `F_hash`, the hash-based context-aware threshold PRF of PRAWNS (ePrint 2026/2142, §5 and
//! §5.1), with SHAKE256 as both the PRF `F` and the mask hash `H`.
//!
//! The master key is one key `k_S` for every set `S` of `t - 1` parties, and the PRF is the xor
//! of `F(k_S, x)` over all of them. A party holds every `k_S` whose set it is not in, so `t - 1`
//! parties lack one key and any `t` have them all. Each ordered pair of parties also shares a
//! mask key; the masks bind a share to its context and quorum, so shares made for different
//! contexts do not combine.

use super::xmss::{Digest, N};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};
use rand_core::CryptoRng;
use sha3::{
    Shake256,
    digest::{ExtendableOutput as _, Update as _},
};
use zeroize::Zeroize as _;

/// Parties at most: a quorum and a key's set are bit masks.
pub const MAX_PARTIES: u8 = 16;

type Key = [u8; 32];
/// A set of parties, bit `i` for party `i`.
pub type Parties = u16;

// Equal lengths, so no `F` input is an `H` input.
const TAG_F: &[u8; 22] = b"eth-dvt-signer/pq/v1/F";
const TAG_H: &[u8; 22] = b"eth-dvt-signer/pq/v1/H";

/// Where the PRF is evaluated: a position of a chain of a leaf's one-time key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub leaf: u32,
    pub chain: u8,
    pub position: u8,
}

impl Point {
    fn bytes(&self) -> [u8; 6] {
        let mut out = [0; 6];
        out[..4].copy_from_slice(&self.leaf.to_be_bytes());
        out[4] = self.chain;
        out[5] = self.position;
        out
    }
}

fn shake(parts: &[&[u8]]) -> Digest {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; N];
    hasher.finalize_xof_into(&mut out);
    out
}

fn xor(into: &mut Digest, value: &Digest) {
    for (a, b) in into.iter_mut().zip(value) {
        *a ^= b;
    }
}

/// `F(k_S, x)`.
fn prf(key: &Key, point: Point) -> Digest {
    shake(&[TAG_F, key, &point.bytes()])
}

/// `H(k, x, ec, J)`.
fn mask(key: &Key, point: Point, context: &[u8; 32], quorum: Parties) -> Digest {
    shake(&[TAG_H, key, &point.bytes(), context, &quorum.to_be_bytes()])
}

/// The sets of `size` parties out of `n`, in increasing order of their masks.
fn sets(n: u8, size: u8) -> impl Iterator<Item = Parties> {
    (0..=Parties::MAX >> (MAX_PARTIES - n)).filter(move |set| set.count_ones() == u32::from(size))
}

/// Every quorum of a `t`-of-`n` key, in a fixed order: each a set of `t` parties.
pub fn quorums(n: u8, t: u8) -> impl Iterator<Item = Parties> {
    sets(n, t)
}

/// The whole key, as the dealer holds it during key generation.
pub struct Master {
    n: u8,
    t: u8,
    /// `k_S` for every set of `t - 1` parties, in the order of [`sets`].
    keys: Vec<Key>,
    /// Mask key `k_{i,j}` at `i * n + j`.
    pairs: Vec<Key>,
}

impl Master {
    /// A fresh key for `t` of `n` parties. `None` unless `2 <= t <= n <= MAX_PARTIES`.
    pub fn generate(rng: &mut impl CryptoRng, n: u8, t: u8) -> Option<Self> {
        if !(2 <= t && t <= n && n <= MAX_PARTIES) {
            return None;
        }
        let mut key = || {
            let mut key = [0; 32];
            rng.fill_bytes(&mut key);
            key
        };
        Some(Self {
            n,
            t,
            keys: sets(n, t - 1).map(|_| key()).collect(),
            pairs: (0..usize::from(n).pow(2)).map(|_| key()).collect(),
        })
    }

    /// The PRF at `point`.
    pub fn eval(&self, point: Point) -> Digest {
        let mut out = [0; N];
        for key in &self.keys {
            xor(&mut out, &prf(key, point));
        }
        out
    }

    /// The key share of party `index`.
    pub fn share(&self, index: u8) -> Share {
        assert!(index < self.n, "party {index} of {}", self.n);
        let n = usize::from(self.n);
        let i = usize::from(index);
        Share {
            index,
            n: self.n,
            t: self.t,
            keys: sets(self.n, self.t - 1)
                .zip(&self.keys)
                .filter(|(set, _)| set & (1 << index) == 0)
                .map(|(set, key)| (set, *key))
                .collect(),
            to: (0..n).map(|j| self.pairs[i * n + j]).collect(),
            from: (0..n).map(|j| self.pairs[j * n + i]).collect(),
        }
    }
}

impl Drop for Master {
    fn drop(&mut self) {
        self.keys.zeroize();
        self.pairs.zeroize();
    }
}

/// One party's key share.
pub struct Share {
    index: u8,
    n: u8,
    t: u8,
    /// `k_S` and its set, for every set this party is not in.
    keys: Vec<(Parties, Key)>,
    /// `k_{index,j}` at `j`.
    to: Vec<Key>,
    /// `k_{j,index}` at `j`.
    from: Vec<Key>,
}

/// Without the keys.
impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Share({} of {} of {})", self.index, self.t, self.n)
    }
}

impl Share {
    pub fn index(&self) -> u8 {
        self.index
    }

    /// The parties and the threshold of the key: `(n, t)`.
    pub fn shape(&self) -> (u8, u8) {
        (self.n, self.t)
    }

    /// Whether `quorum` is `t` of the `n` parties and this party is one of them.
    pub fn in_quorum(&self, quorum: Parties) -> bool {
        quorum.count_ones() == u32::from(self.t)
            && u32::from(quorum) >> self.n == 0
            && quorum & (1 << self.index) != 0
    }

    /// This party's share of the PRF at `point`, for `quorum` and `context` only: the shares of
    /// the `t` parties of `quorum` under one context xor to the PRF, and shares made under
    /// different contexts or quorums xor to noise. `None` if [`Self::in_quorum`] is false.
    pub fn eval(&self, quorum: Parties, point: Point, context: &[u8; 32]) -> Option<Digest> {
        if !self.in_quorum(quorum) {
            return None;
        }
        let mut out = [0; N];
        // Each `k_S` is used by one party of the quorum: the lowest that is not in `S`.
        for (set, key) in &self.keys {
            if (quorum & !set).trailing_zeros() == u32::from(self.index) {
                xor(&mut out, &prf(key, point));
            }
        }
        for j in (0..self.n).filter(|j| *j != self.index && quorum & (1 << j) != 0) {
            xor(
                &mut out,
                &mask(&self.to[usize::from(j)], point, context, quorum),
            );
            xor(
                &mut out,
                &mask(&self.from[usize::from(j)], point, context, quorum),
            );
        }
        Some(out)
    }
}

/// `index | n | t | k_S for every set without index, in the order of the sets | k_{index,j} |
/// k_{j,index}`. The sets are not written: `n`, `t` and `index` give them.
impl Write for Share {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&[self.index, self.n, self.t]);
        let keys = self.keys.iter().map(|(_, key)| key);
        for key in keys.chain(&self.to).chain(&self.from) {
            buf.put_slice(key);
        }
    }
}

impl EncodeSize for Share {
    fn encode_size(&self) -> usize {
        3 + 32 * (self.keys.len() + self.to.len() + self.from.len())
    }
}

impl Read for Share {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let [index, n, t] = <[u8; 3]>::read(buf)?;
        if !(2 <= t && t <= n && n <= MAX_PARTIES && index < n) {
            return Err(CodecError::Invalid("Share", "index, parties or threshold"));
        }
        let mut share = Self {
            index,
            n,
            t,
            keys: Vec::new(),
            to: Vec::new(),
            from: Vec::new(),
        };
        // Into `share` at once, so that an error drops, and so zeroizes, what was read.
        for set in sets(n, t - 1).filter(|set| set & (1 << index) == 0) {
            share.keys.push((set, Key::read(buf)?));
        }
        for _ in 0..n {
            share.to.push(Key::read(buf)?);
        }
        for _ in 0..n {
            share.from.push(Key::read(buf)?);
        }
        Ok(share)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        for (_, key) in &mut self.keys {
            key.zeroize();
        }
        self.to.zeroize();
        self.from.zeroize();
    }
}

/// The PRF value from the shares of a quorum: their xor.
pub fn combine<'a>(shares: impl IntoIterator<Item = &'a Digest>) -> Digest {
    let mut out = [0; N];
    for share in shares {
        xor(&mut out, share);
    }
    out
}

#[cfg(test)]
#[path = "../../tests/unit/pq/tprf.rs"]
mod tests;

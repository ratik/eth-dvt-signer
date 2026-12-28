//! `F_hash`, the hash-based context-aware threshold PRF of PRAWNS (ePrint 2026/2142, §5 and
//! §5.1), with SHAKE256 as both the PRF `F` and the mask hash `H`.
//!
//! The master key is one key `k_S` for every set `S` of `t - 1` parties, and the PRF is the xor
//! of `F(k_S, x)` over all of them. A party holds every `k_S` whose set it is not in, so `t - 1`
//! parties lack one key and any `t` have them all. Each ordered pair of parties also shares a
//! mask key; the masks bind a share to its context and quorum, so shares made for different
//! contexts do not combine.
//!
//! A share can be rebuilt without the dealer: every `k_S` of a party is held by the other parties
//! outside `S`, and each mask key by the other party of its pair. A party gives its [`Part`] of
//! another's share, and [`Share::assemble`] makes the share from the parts.
//! A pair of parties may have no mask keys: one of the two was rebuilt while the other took no
//! part. Then neither gives anything for a quorum with both ([`Share::eval`]).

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
/// In a share, the mask keys of a pair that has none. A key the dealer made is never this.
const NO_KEY: Key = [0; 32];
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
    /// `k_{index,j}` at `j`; [`NO_KEY`] with `from` if the pair has no mask keys.
    to: Vec<Key>,
    /// `k_{j,index}` at `j`.
    from: Vec<Key>,
}

/// The two mask keys of a pair of parties, as one of the two holds them: `to` is its key towards
/// the other, `from` the other's towards it.
#[derive(Clone, PartialEq, Eq)]
pub struct Masks {
    to: Key,
    from: Key,
}

impl Masks {
    /// New mask keys for a pair that has none.
    pub fn fresh(rng: &mut impl CryptoRng) -> Self {
        let mut masks = Self {
            to: NO_KEY,
            from: NO_KEY,
        };
        rng.fill_bytes(&mut masks.to);
        rng.fill_bytes(&mut masks.from);
        masks
    }

    /// The same keys as the other party of the pair holds them.
    fn turned(&self) -> Self {
        Self {
            to: self.from,
            from: self.to,
        }
    }

    fn is_none(&self) -> bool {
        self.to == NO_KEY && self.from == NO_KEY
    }
}

/// Without the keys.
impl core::fmt::Debug for Masks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Masks")
    }
}

impl Write for Masks {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.to);
        buf.put_slice(&self.from);
    }
}

impl EncodeSize for Masks {
    fn encode_size(&self) -> usize {
        64
    }
}

impl Read for Masks {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let mut masks = Self {
            to: NO_KEY,
            from: NO_KEY,
        };
        masks.to = Key::read(buf)?;
        masks.from = Key::read(buf)?;
        if masks.is_none() {
            return Err(CodecError::Invalid("Masks", "no keys"));
        }
        Ok(masks)
    }
}

impl Drop for Masks {
    fn drop(&mut self) {
        self.to.zeroize();
        self.from.zeroize();
    }
}

/// What a party gives to rebuild the share of another, `of`: its copies of that share's `k_S`,
/// and the mask keys of the pair of the two.
pub struct Part {
    /// The party that gives it.
    giver: u8,
    of: u8,
    n: u8,
    t: u8,
    /// `k_S` and its set, for every set without the giver and without `of`.
    keys: Vec<(Parties, Key)>,
    /// The pair's mask keys as `of` holds them; none if the giver has none.
    masks: Option<Masks>,
}

/// Without the keys.
impl core::fmt::Debug for Part {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Part({} of the share {})", self.giver, self.of)
    }
}

impl Part {
    /// The party that gives the part.
    pub fn giver(&self) -> u8 {
        self.giver
    }

    /// Whether the part has the mask keys of its pair. If not, the giver makes them
    /// ([`Masks::fresh`]), keeps them and puts them in ([`Part::set_masks`]).
    pub fn has_masks(&self) -> bool {
        self.masks.is_some()
    }

    /// Puts in `masks`, the pair's mask keys as the giver holds them.
    pub fn set_masks(&mut self, masks: &Masks) {
        self.masks = Some(masks.turned());
    }
}

/// `giver | of | n | t | k_S for every set without both, in the order of the sets | 1 and the
/// two mask keys, or 0`.
impl Write for Part {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&[self.giver, self.of, self.n, self.t]);
        for (_, key) in &self.keys {
            buf.put_slice(key);
        }
        match &self.masks {
            Some(masks) => {
                buf.put_u8(1);
                masks.write(buf);
            }
            None => buf.put_u8(0),
        }
    }
}

impl EncodeSize for Part {
    fn encode_size(&self) -> usize {
        5 + 32 * self.keys.len() + self.masks.as_ref().map_or(0, EncodeSize::encode_size)
    }
}

impl Read for Part {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let [giver, of, n, t] = <[u8; 4]>::read(buf)?;
        if !(2 <= t && t <= n && n <= MAX_PARTIES && giver < n && of < n && giver != of) {
            return Err(CodecError::Invalid("Part", "parties or threshold"));
        }
        let mut part = Self {
            giver,
            of,
            n,
            t,
            keys: Vec::new(),
            masks: None,
        };
        // Into `part` at once, so that an error drops, and so zeroizes, what was read.
        let both = 1 << giver | 1 << of;
        for set in sets(n, t - 1).filter(|set| set & both == 0) {
            part.keys.push((set, Key::read(buf)?));
        }
        part.masks = match u8::read(buf)? {
            0 => None,
            1 => Some(Masks::read(buf)?),
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        Ok(part)
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        for (_, key) in &mut self.keys {
            key.zeroize();
        }
    }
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

    /// Whether the pair of this party and `other`, another party, has mask keys.
    fn has_masks(&self, other: u8) -> bool {
        let at = usize::from(other);
        other != self.index && other < self.n && (self.to[at] != NO_KEY || self.from[at] != NO_KEY)
    }

    /// The mask keys of the pair of this party and `other`, if the pair has any.
    pub fn masks(&self, other: u8) -> Option<Masks> {
        let at = usize::from(other);
        self.has_masks(other).then(|| Masks {
            to: self.to[at],
            from: self.from[at],
        })
    }

    /// Makes `masks` the mask keys of the pair of this party and `other`. The other party must
    /// hold the same two, turned. Nothing changes if `other` is not another party.
    pub fn set_masks(&mut self, other: u8, masks: &Masks) {
        if other < self.n && other != self.index {
            self.to[usize::from(other)] = masks.to;
            self.from[usize::from(other)] = masks.from;
        }
    }

    /// This party's part of the share of the party `of`. `None` if `of` is not another party.
    pub fn part(&self, of: u8) -> Option<Part> {
        if of >= self.n || of == self.index {
            return None;
        }
        let keys = self.keys.iter().filter(|(set, _)| set & (1 << of) == 0);
        Some(Part {
            giver: self.index,
            of,
            n: self.n,
            t: self.t,
            keys: keys.copied().collect(),
            masks: self.masks(of).map(|masks| masks.turned()),
        })
    }

    /// The share of the party `index` of a `t`-of-`n` key from the parts the others give. `None`
    /// unless every part is of that share and of a party of its own, every `k_S` of the share
    /// is in a part, and the parts that have one `k_S` have the same.
    ///
    /// At least `t` parts are needed: fewer leave a set `S` of `t - 1` parties that has them all,
    /// and nobody else but `index` holds `k_S`. The share has no mask keys for a party that gave
    /// no part, or whose part had none.
    pub fn assemble(index: u8, n: u8, t: u8, parts: &[Part]) -> Option<Self> {
        if !(2 <= t && t <= n && n <= MAX_PARTIES && index < n) {
            return None;
        }
        let mut share = Self {
            index,
            n,
            t,
            keys: Vec::new(),
            to: vec![NO_KEY; usize::from(n)],
            from: vec![NO_KEY; usize::from(n)],
        };
        let mut givers: Parties = 0;
        for part in parts {
            let own = (part.of, part.n, part.t) == (index, n, t) && givers & (1 << part.giver) == 0;
            if !own {
                return None;
            }
            givers |= 1 << part.giver;
            if let Some(masks) = &part.masks {
                share.set_masks(part.giver, masks);
            }
        }
        for set in sets(n, t - 1).filter(|set| set & (1 << index) == 0) {
            let mut copies = parts.iter().filter_map(|part| {
                let found = part.keys.iter().find(|(of, _)| *of == set);
                found.map(|(_, key)| key)
            });
            let key = copies.next()?;
            if copies.any(|other| other != key) {
                return None;
            }
            share.keys.push((set, *key));
        }
        Some(share)
    }

    /// This party's share of the PRF at `point`, for `quorum` and `context` only: the shares of
    /// the `t` parties of `quorum` under one context xor to the PRF, and shares made under
    /// different contexts or quorums xor to noise. `None` if [`Self::in_quorum`] is false.
    ///
    /// Zeros if this party has no mask keys with a party of the quorum: its share of the PRF
    /// would go out without that mask, and the quorum cannot give the PRF anyway.
    pub fn eval(&self, quorum: Parties, point: Point, context: &[u8; 32]) -> Option<Digest> {
        if !self.in_quorum(quorum) {
            return None;
        }
        let mut others = (0..self.n).filter(|j| *j != self.index && quorum & (1 << j) != 0);
        if others.any(|j| !self.has_masks(j)) {
            return Some([0; N]);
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

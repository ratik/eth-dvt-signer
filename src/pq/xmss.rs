//! leanXMSS as leanVM has it from 0.25 (2026-12-17; the consensus-specs `pq` branch still pins
//! `py-lean-pq 0.24.0b1`, with another context, key order and leaf encoding): one XMSS tree of
//! height 32 over WOTS+C one-time keys, hashed with Keccak-256 truncated to 20 bytes. The public
//! side only: hashes, the message digest and its codeword, and verification. See
//! docs/research/pq-validator-signatures.md, §2.3.

use sha3::{
    Keccak256,
    digest::{FixedOutput as _, Update as _},
};

/// Bytes of a hash value.
pub const N: usize = 20;
/// A hash value: a chain value, a leaf or a tree node.
pub type Digest = [u8; N];
/// Chains of a one-time key, one per two-bit digit of the message digest.
pub const V: usize = 8 * N / 2;
/// The last position of a chain; positions are `0..=LAST`.
pub const LAST: u8 = 3;
/// What the digits of a codeword sum to.
pub const TARGET_SUM: u32 = 160;
/// Height of the tree.
pub const HEIGHT: usize = 32;
/// Bytes of a message: a signing root and eight zero bytes.
pub const MESSAGE_LEN: usize = 40;
pub type Message = [u8; MESSAGE_LEN];
pub const PUBLIC_KEY_LEN: usize = 2 * N;
pub const SIGNATURE_LEN: usize = 4 + N + V * N + HEIGHT * N;
const _: () = assert!(V == 80 && PUBLIC_KEY_LEN == 40 && SIGNATURE_LEN == 2264);

/// FIPS 205's pure framing of the scheme's context: `0 | len | context`.
const FRAME: [u8; 20] = *b"\x00\x12leanXMSS:160-v1\0\0\0";
/// Randomizers a signer tries at most.
const MAX_TRIALS: u64 = 1 << 32;

const ADRS_CHAIN: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;

/// FIPS 205's compressed address at layer 0 and tree 0:
/// `layer (1) | tree (8) | type (1) | keypair (4) | word2 (4) | word3 (4)`, big endian.
fn adrs(typ: u8, keypair: u32, word2: u32, word3: u32) -> [u8; 22] {
    let mut out = [0; 22];
    out[9] = typ;
    out[10..14].copy_from_slice(&keypair.to_be_bytes());
    out[14..18].copy_from_slice(&word2.to_be_bytes());
    out[18..].copy_from_slice(&word3.to_be_bytes());
    out
}

pub(crate) fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::default();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_fixed().into()
}

/// `Th(P, A, x)`: the first [`N`] bytes of Keccak-256 of `P | A | x`.
fn th(param: &Digest, address: &[u8; 22], x: &[u8]) -> Digest {
    let mut out = [0; N];
    out.copy_from_slice(&keccak(&[param, address, x])[..N]);
    out
}

/// The value of chain `chain` of leaf `leaf` at `position + 1`, from its value at `position`.
pub fn chain_step(param: &Digest, leaf: u32, chain: usize, position: u8, value: &Digest) -> Digest {
    th(
        param,
        &adrs(ADRS_CHAIN, leaf, chain as u32, position.into()),
        value,
    )
}

/// The end of a chain, from its value at `position`.
fn chain_end(param: &Digest, leaf: u32, chain: usize, position: u8, value: Digest) -> Digest {
    (position..LAST).fold(value, |value, at| {
        chain_step(param, leaf, chain, at, &value)
    })
}

/// The tree's leaf `leaf`: the hash of its one-time key's chain ends.
pub fn leaf_hash(param: &Digest, leaf: u32, ends: &[Digest; V]) -> Digest {
    th(param, &adrs(ADRS_WOTS_PK, leaf, 0, 0), ends.as_flattened())
}

/// Node `index` of `level` (leaves are level 0), from its two children.
pub fn node(param: &Digest, level: usize, index: u32, left: &Digest, right: &Digest) -> Digest {
    let mut children = [0; 2 * N];
    children[..N].copy_from_slice(left);
    children[N..].copy_from_slice(right);
    th(param, &adrs(ADRS_TREE, 0, level as u32, index), &children)
}

/// The root that `leaf` at index `index` reaches through `path`, its siblings from level
/// `level` up.
pub fn fold(param: &Digest, level: usize, index: u32, leaf: Digest, path: &[Digest]) -> Digest {
    let mut index = u64::from(index);
    let mut current = leaf;
    for (level, sibling) in (level + 1..).zip(path) {
        let (left, right) = if index & 1 == 0 {
            (&current, sibling)
        } else {
            (sibling, &current)
        };
        index >>= 1;
        current = node(param, level, index as u32, left, right);
    }
    current
}

/// A leanXMSS public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub root: Digest,
    /// The public parameter `P`, the start of every hash input of this key.
    pub param: Digest,
}

impl PublicKey {
    /// `P | root`.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0; PUBLIC_KEY_LEN];
        out[..N].copy_from_slice(&self.param);
        out[N..].copy_from_slice(&self.root);
        out
    }

    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Self {
        let (param, root) = bytes.split_at(N);
        Self {
            root: root.try_into().expect("N bytes"),
            param: param.try_into().expect("N bytes"),
        }
    }

    /// The digest of `message` at `leaf` under `randomizer`:
    /// Keccak-256 of `R | P | root | FRAME | M | BE32(leaf)`.
    pub fn digest(&self, leaf: u32, randomizer: &Digest, message: &Message) -> [u8; 32] {
        keccak(&[
            randomizer,
            &self.param,
            &self.root,
            &FRAME,
            message,
            &leaf.to_be_bytes(),
        ])
    }

    /// The first randomizer `base + c` whose digest is a codeword, and that codeword: the rule
    /// of the reference signer. About 84,000 trials on average. `None` if none of the 2^32
    /// trials works, which does not happen in practice.
    pub fn grind(&self, leaf: u32, base: &Digest, message: &Message) -> Option<(Digest, [u8; V])> {
        (0..MAX_TRIALS).find_map(|c| {
            let randomizer = randomizer_plus(base, c);
            Some((
                randomizer,
                codeword(&self.digest(leaf, &randomizer, message))?,
            ))
        })
    }
}

/// `base + c`, both big endian, modulo `2^144`.
fn randomizer_plus(base: &Digest, c: u64) -> Digest {
    let mut out = *base;
    let mut carry = u128::from(c);
    for byte in out.iter_mut().rev() {
        carry += u128::from(*byte);
        *byte = carry as u8;
        carry >>= 8;
    }
    out
}

/// The [`V`] digits of a digest, each the position its chain opens at, if they are a codeword:
/// the two-bit digits of its first [`N`] bytes, most significant first, sum to [`TARGET_SUM`].
pub fn codeword(digest: &[u8; 32]) -> Option<[u8; V]> {
    let digits: [u8; V] = core::array::from_fn(|i| (digest[i / 4] >> (6 - 2 * (i % 4))) & 3);
    (digits.iter().map(|digit| u32::from(*digit)).sum::<u32>() == TARGET_SUM).then_some(digits)
}

/// A leanXMSS signature at one leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub leaf: u32,
    pub randomizer: Digest,
    /// The value of each chain at its digit's position.
    pub chains: [Digest; V],
    /// The sibling of each node on the way from the leaf to the root.
    pub path: [Digest; HEIGHT],
}

impl Signature {
    /// `BE32(leaf) | R | chain values | path`.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        let mut out = [0; SIGNATURE_LEN];
        out[..4].copy_from_slice(&self.leaf.to_be_bytes());
        out[4..4 + N].copy_from_slice(&self.randomizer);
        let (chains, path) = out[4 + N..].split_at_mut(V * N);
        chains.copy_from_slice(self.chains.as_flattened());
        path.copy_from_slice(self.path.as_flattened());
        out
    }

    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        let digest = |at: usize| -> Digest { bytes[at..at + N].try_into().expect("N bytes") };
        Self {
            leaf: u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes")),
            randomizer: digest(4),
            chains: core::array::from_fn(|i| digest(4 + N + i * N)),
            path: core::array::from_fn(|i| digest(4 + N + V * N + i * N)),
        }
    }
}

/// Whether `signature` is a signature of `message` by `key` at the leaf it names.
pub fn verify(key: &PublicKey, message: &Message, signature: &Signature) -> bool {
    let leaf = signature.leaf;
    let Some(digits) = codeword(&key.digest(leaf, &signature.randomizer, message)) else {
        return false;
    };
    let ends =
        core::array::from_fn(|i| chain_end(&key.param, leaf, i, digits[i], signature.chains[i]));
    let leaf_hash = leaf_hash(&key.param, leaf, &ends);
    fold(&key.param, 0, leaf, leaf_hash, &signature.path) == key.root
}

#[cfg(kani)]
#[path = "../../formal/kani/xmss.rs"]
mod proofs;

#[cfg(test)]
#[path = "../../tests/unit/pq/xmss.rs"]
mod tests;

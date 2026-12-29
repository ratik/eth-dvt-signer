//! What the dealer of a threshold leanXMSS key hands out, after the pattern of `crate::import`:
//!
//! - the [`Manifest`], public: the ceremony, the keyholders, the key, and the hash of the public
//!   file (`threshold::Public`: the tree and the hashes of `cpk`'s chunks). Its digest is what the
//!   dealer's attestation and every sealed share are bound to;
//! - one [`Sealed`] key share per keyholder, encrypted to a key the keyholder made for this
//!   ceremony ([`RecipientKey`]).
//!
//! A share is sealed with HPKE (RFC 9180) in PSK mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//! ChaCha20-Poly1305, with an ML-KEM-768 shared secret as the PSK: reading it takes breaking both
//! X25519 and ML-KEM.
//!
//! A keyholder can check that its share is the one the dealer sealed for it under this manifest.
//! It cannot check that the share fits the key: that is trusted from the attested dealer, and
//! tested by the first signature.
//!
//! A keyholder's part of another's share (`tprf::Part`), for a node that takes the place of a
//! lost keyholder, is sealed the same way to the key that node made ([`seal_part`]).

use super::{
    threshold::Public,
    tprf::{Part, Share},
    vrf, xmss,
};
use crate::dkg::CeremonyId;
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use bytes::BufMut;
use commonware_codec::{
    Buf, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read,
    ReadExt as _, Write,
};
use commonware_cryptography::ed25519::PublicKey as Identity;
use hpke::{
    Deserializable as _, Kem as _, OpModeR, OpModeS, PskBundle, Serializable as _,
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// Version of the manifest layout.
pub const MANIFEST_VERSION: u8 = 1;

const DIGEST_DOMAIN: &[u8] = b"eth-dvt-signer/pq/dealer-manifest/v1";
const INFO_DOMAIN: &[u8] = b"eth-dvt-signer/pq/key-share/v1";
const PART_DOMAIN: &[u8] = b"eth-dvt-signer/pq/share-part/v1";
const PSK_ID: &[u8] = b"ML-KEM-768";
const KEM_PUBLIC_LEN: usize = 1184;
const KEM_CIPHERTEXT_LEN: usize = 1088;
/// Bytes of a sealed share at most: the largest key, 8 of 16, is about 210 KB.
const MAX_CIPHERTEXT_LEN: usize = 1 << 18;

type Kem = X25519HkdfSha256;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the share is not for this keyholder's key of this ceremony")]
    Recipient,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed: the share was modified, or is for another manifest or key")]
    Decrypt,
    #[error("the decrypted share is malformed or for another keyholder or key shape")]
    Share,
}

/// A keyholder's key for one ceremony: made when the ceremony starts and kept in memory only, so
/// a keyholder that restarts cannot open its share and the ceremony is run again.
pub struct RecipientKey {
    x25519: <Kem as hpke::Kem>::PrivateKey,
    kem: DecapsulationKey,
    public: RecipientPublic,
}

impl RecipientKey {
    pub fn generate() -> Result<Self, Error> {
        let (x25519, public) = Kem::gen_keypair();
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::Encrypt)?;
        let encapsulation = kem.encapsulation_key().map_err(|_| Error::Encrypt)?;
        let kem_public = encapsulation.key_bytes().map_err(|_| Error::Encrypt)?;
        Ok(Self {
            x25519,
            public: RecipientPublic {
                x25519: public.to_bytes().into(),
                kem: kem_public.as_ref().to_vec(),
            },
            kem,
        })
    }

    pub fn public(&self) -> &RecipientPublic {
        &self.public
    }
}

/// What the dealer seals a share to: an X25519 and an ML-KEM-768 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientPublic {
    x25519: [u8; 32],
    /// [`KEM_PUBLIC_LEN`] bytes.
    kem: Vec<u8>,
}

impl RecipientPublic {
    /// What the manifest names the key by.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

impl Write for RecipientPublic {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.x25519);
        buf.put_slice(&self.kem);
    }
}

impl Read for RecipientPublic {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            x25519: <[u8; 32]>::read(buf)?,
            kem: <[u8; KEM_PUBLIC_LEN]>::read(buf)?.to_vec(),
        })
    }
}

impl FixedSize for RecipientPublic {
    const SIZE: usize = 32 + KEM_PUBLIC_LEN;
}

/// A keyholder as the manifest names it. Its share index is its position in the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Consensus identity.
    pub identity: Identity,
    /// [`RecipientPublic::digest`] of the key its share is sealed to.
    pub recipient: [u8; 32],
}

/// The public description of a dealt key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub ceremony: CeremonyId,
    /// Keyholders needed to sign.
    pub threshold: u8,
    pub members: Vec<Member>,
    pub key: xmss::PublicKey,
    /// The key signs at leaves `0..2^log_leaves`.
    pub log_leaves: u8,
    /// SHA-256 of the encoded public file.
    pub public: [u8; 32],
    /// The root of the validator's VRF tree, of the seed every keyholder gets with its share.
    pub vrf_root: vrf::Node,
}

impl Manifest {
    pub fn new(
        ceremony: CeremonyId,
        threshold: u8,
        members: Vec<Member>,
        public: &Public,
        vrf_root: vrf::Node,
    ) -> Self {
        Self {
            vrf_root,
            ceremony,
            threshold,
            members,
            key: public.key,
            log_leaves: public.log_leaves(),
            public: Sha256::digest(public.encode()).into(),
        }
    }

    /// Whether `public` is the public file this manifest names.
    pub fn describes(&self, public: &Public) -> bool {
        self.public == <[u8; 32]>::from(Sha256::digest(public.encode()))
            && self.key == public.key
            && self.log_leaves == public.log_leaves()
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(DIGEST_DOMAIN);
        hasher.update(self.encode());
        hasher.finalize().into()
    }
}

impl Write for Manifest {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_u8(MANIFEST_VERSION);
        self.ceremony.write(buf);
        buf.put_slice(&[self.threshold, self.members.len() as u8]);
        for member in &self.members {
            member.identity.write(buf);
            buf.put_slice(&member.recipient);
        }
        buf.put_slice(&self.key.to_bytes());
        buf.put_u8(self.log_leaves);
        buf.put_slice(&self.public);
        buf.put_slice(&self.vrf_root);
    }
}

impl EncodeSize for Manifest {
    fn encode_size(&self) -> usize {
        1 + self.ceremony.encode_size()
            + 2
            + self.members.len() * (Identity::SIZE + 32)
            + xmss::PUBLIC_KEY_LEN
            + 1
            + 32
            + vrf::NODE_LEN
    }
}

impl Read for Manifest {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if u8::read(buf)? != MANIFEST_VERSION {
            return Err(CodecError::Invalid("Manifest", "version"));
        }
        let ceremony = CeremonyId::read(buf)?;
        let [threshold, members] = <[u8; 2]>::read(buf)?;
        if !(2 <= threshold && threshold <= members && members <= super::tprf::MAX_PARTIES) {
            return Err(CodecError::Invalid("Manifest", "threshold or keyholders"));
        }
        let members = (0..members)
            .map(|_| {
                Ok(Member {
                    identity: Identity::read(buf)?,
                    recipient: <[u8; 32]>::read(buf)?,
                })
            })
            .collect::<Result<_, CodecError>>()?;
        Ok(Self {
            ceremony,
            threshold,
            members,
            key: xmss::PublicKey::from_bytes(&<[u8; xmss::PUBLIC_KEY_LEN]>::read(buf)?),
            log_leaves: u8::read(buf)?,
            public: <[u8; 32]>::read(buf)?,
            vrf_root: vrf::Node::read(buf)?,
        })
    }
}

/// A key share encrypted to one keyholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The ML-KEM-768 ciphertext, [`KEM_CIPHERTEXT_LEN`] bytes.
    kem_ciphertext: Vec<u8>,
    /// HPKE's encapsulated X25519 key.
    encapsulated: [u8; 32],
    ciphertext: Vec<u8>,
}

impl Write for Sealed {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.kem_ciphertext);
        buf.put_slice(&self.encapsulated);
        buf.put_u32(self.ciphertext.len() as u32);
        buf.put_slice(&self.ciphertext);
    }
}

impl EncodeSize for Sealed {
    fn encode_size(&self) -> usize {
        KEM_CIPHERTEXT_LEN + 32 + 4 + self.ciphertext.len()
    }
}

impl Read for Sealed {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let kem_ciphertext = <[u8; KEM_CIPHERTEXT_LEN]>::read(buf)?.to_vec();
        let encapsulated = <[u8; 32]>::read(buf)?;
        let len = u32::read(buf)? as usize;
        if len > MAX_CIPHERTEXT_LEN || len > buf.remaining() {
            return Err(CodecError::InvalidLength(len));
        }
        let mut ciphertext = vec![0; len];
        buf.copy_to_slice(&mut ciphertext);
        Ok(Self {
            kem_ciphertext,
            encapsulated,
            ciphertext,
        })
    }
}

/// Seals `plaintext` to `recipient`. HPKE's `info` and the AEAD's associated data are `bound`,
/// then the ML-KEM ciphertext: what is sealed opens only under the same.
fn seal_to(
    recipient: &RecipientPublic,
    bound: &[&[u8]],
    plaintext: &[u8],
) -> Result<Sealed, Error> {
    let kem = EncapsulationKey::new(&ML_KEM_768, &recipient.kem).map_err(|_| Error::Recipient)?;
    let x25519 = <Kem as hpke::Kem>::PublicKey::from_bytes(&recipient.x25519)
        .map_err(|_| Error::Recipient)?;
    let (kem_ciphertext, secret) = kem.encapsulate().map_err(|_| Error::Encrypt)?;
    let binding = [&bound.concat(), kem_ciphertext.as_ref()].concat();
    let psk = PskBundle::new(secret.as_ref(), PSK_ID).map_err(|_| Error::Encrypt)?;
    let (encapsulated, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Psk(psk),
        &x25519,
        &binding,
        plaintext,
        &binding,
    )
    .map_err(|_| Error::Encrypt)?;
    Ok(Sealed {
        kem_ciphertext: kem_ciphertext.as_ref().to_vec(),
        encapsulated: encapsulated.to_bytes().into(),
        ciphertext,
    })
}

/// Opens with `key` what [`seal_to`] sealed under `bound`.
fn open_with(
    key: &RecipientKey,
    bound: &[&[u8]],
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let secret = key
        .kem
        .decapsulate(sealed.kem_ciphertext.as_slice().into())
        .map_err(|_| Error::Decrypt)?;
    let encapsulated = <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed.encapsulated)
        .map_err(|_| Error::Decrypt)?;
    let binding = [&bound.concat(), &sealed.kem_ciphertext[..]].concat();
    let psk = PskBundle::new(secret.as_ref(), PSK_ID).map_err(|_| Error::Decrypt)?;
    let plaintext = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Psk(psk),
        &key.x25519,
        &encapsulated,
        &binding,
        &sealed.ciphertext,
        &binding,
    );
    Ok(Zeroizing::new(plaintext.map_err(|_| Error::Decrypt)?))
}

/// Seals `share` and the VRF seed to the key of the share's keyholder, which `manifest` names.
/// The share is bound to the manifest and the keyholder's index.
pub fn seal(
    share: &Share,
    seed: &vrf::Seed,
    manifest: &Manifest,
    recipient: &RecipientPublic,
) -> Result<Sealed, Error> {
    let index = share.index();
    let member = manifest.members.get(usize::from(index));
    if member.map(|member| member.recipient) != Some(recipient.digest()) {
        return Err(Error::Recipient);
    }
    let plaintext = Zeroizing::new([&seed[..], &share.encode()].concat());
    let bound = [INFO_DOMAIN, &manifest.digest()[..], &[index]];
    seal_to(recipient, &bound, &plaintext)
}

/// Opens the share of keyholder `index` of `manifest`, and the VRF seed, with its `key`.
pub fn open(
    sealed: &Sealed,
    manifest: &Manifest,
    index: u8,
    key: &RecipientKey,
) -> Result<(Share, Zeroizing<vrf::Seed>), Error> {
    let member = manifest.members.get(usize::from(index));
    if member.map(|member| member.recipient) != Some(key.public.digest()) {
        return Err(Error::Recipient);
    }
    let bound = [INFO_DOMAIN, &manifest.digest()[..], &[index]];
    let plaintext = open_with(key, &bound, sealed)?;
    let (seed, share) = plaintext.split_first_chunk().ok_or(Error::Share)?;
    let seed = Zeroizing::new(*seed);
    let share = Share::decode(commonware_codec::Copying(share)).map_err(|_| Error::Share)?;
    let shape = (manifest.members.len() as u8, manifest.threshold);
    if share.index() != index || share.shape() != shape {
        return Err(Error::Share);
    }
    Ok((share, seed))
}

/// Seals a keyholder's part of a lost share, and the VRF seed, to the key that the node taking
/// the share made for the attempt. `manifest` is the digest of the key's manifest and `attempt`
/// that of the attempt. The part is bound to both, to the key and to its giver.
pub fn seal_part(
    part: &Part,
    seed: &vrf::Seed,
    manifest: &[u8; 32],
    attempt: &[u8; 32],
    recipient: &RecipientPublic,
) -> Result<Sealed, Error> {
    let plaintext = Zeroizing::new([&seed[..], &part.encode()].concat());
    let (to, giver) = (recipient.digest(), [part.giver()]);
    let bound = [PART_DOMAIN, &manifest[..], &attempt[..], &to[..], &giver];
    seal_to(recipient, &bound, &plaintext)
}

/// Opens the part that the keyholder `giver` sealed for the attempt, and the VRF seed, with the
/// `key` made for it.
pub fn open_part(
    sealed: &Sealed,
    manifest: &[u8; 32],
    attempt: &[u8; 32],
    giver: u8,
    key: &RecipientKey,
) -> Result<(Part, Zeroizing<vrf::Seed>), Error> {
    let to = key.public.digest();
    let bound = [PART_DOMAIN, &manifest[..], &attempt[..], &to[..], &[giver]];
    let plaintext = open_with(key, &bound, sealed)?;
    let (seed, part) = plaintext.split_first_chunk().ok_or(Error::Share)?;
    let seed = Zeroizing::new(*seed);
    let part = Part::decode(commonware_codec::Copying(part)).map_err(|_| Error::Share)?;
    // What is sealed as one keyholder's part is that keyholder's: no other's mask keys come in.
    if part.giver() != giver {
        return Err(Error::Share);
    }
    Ok((part, seed))
}

#[cfg(test)]
#[path = "../../tests/unit/pq/dealing.rs"]
mod tests;

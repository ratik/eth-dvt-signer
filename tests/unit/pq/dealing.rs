//! Unit tests of `crate::pq::dealing`: a child module of it (`#[path]` in `src/pq/dealing.rs`),
//! so private items are in scope.

use super::*;
use crate::pq::threshold::{self, CHUNK_LEAVES, RECORD_LEN};
use commonware_codec::Copying;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use rand::{SeedableRng as _, rngs::StdRng};

const MESSAGE: xmss::Message = [0x42; xmss::MESSAGE_LEN];
const SEED: vrf::Seed = [3; 32];

/// A dealt 3-of-4 key of 128 leaves (two chunks of `cpk`), the keyholders' keys and the manifest.
struct Package {
    dealt: threshold::Dealt,
    cpk: Vec<u8>,
    keys: Vec<RecipientKey>,
    manifest: Manifest,
}

fn package(ceremony: &str) -> Package {
    let mut cpk = Vec::new();
    let dealt = threshold::deal(&mut StdRng::seed_from_u64(7), 4, 3, 7, &mut cpk).unwrap();
    let keys: Vec<_> = (0..4).map(|_| RecipientKey::generate().unwrap()).collect();
    let members = (0..4)
        .map(|index| Member {
            identity: PrivateKey::from_seed(index).public_key(),
            recipient: keys[index as usize].public().digest(),
        })
        .collect();
    let manifest = Manifest::new(
        CeremonyId::new(ceremony).unwrap(),
        3,
        members,
        &dealt.public,
        [5; vrf::NODE_LEN],
    );
    Package {
        dealt,
        cpk,
        keys,
        manifest,
    }
}

#[test]
fn every_keyholder_opens_its_share_and_a_quorum_signs() {
    let package = package("pq-1");
    let key = package.dealt.public.key;
    let mut shares = Vec::new();
    for (share, recipient) in package.dealt.shares.iter().zip(&package.keys) {
        let sealed = seal(share, &SEED, &package.manifest, recipient.public()).unwrap();
        let sealed = Sealed::decode(sealed.encode()).unwrap();
        let (opened, seed) = open(&sealed, &package.manifest, share.index(), recipient).unwrap();
        assert_eq!((opened.encode(), *seed), (share.encode(), SEED));
        shares.push(opened);
    }

    let randomizer = key.grind(100, &[9; xmss::N], &MESSAGE).unwrap().0;
    let openings: Vec<_> = shares[1..]
        .iter()
        .map(|share| threshold::open(share, &key, 0b1110, 100, &randomizer, &MESSAGE).unwrap())
        .collect();
    let record = package.cpk[100 * RECORD_LEN..][..RECORD_LEN]
        .try_into()
        .unwrap();
    assert!(
        threshold::combine(
            &package.dealt.public,
            record,
            100,
            &randomizer,
            &MESSAGE,
            &openings
        )
        .is_some()
    );
}

#[test]
fn a_share_opens_for_its_keyholder_under_its_manifest_only() {
    let package = package("pq-1");
    let share = &package.dealt.shares[1];
    let sealed = seal(share, &SEED, &package.manifest, package.keys[1].public()).unwrap();

    // Sealed to another keyholder's key, or opened as another keyholder.
    assert_eq!(
        seal(share, &SEED, &package.manifest, package.keys[2].public()).unwrap_err(),
        Error::Recipient
    );
    assert_eq!(
        open(&sealed, &package.manifest, 2, &package.keys[1]).unwrap_err(),
        Error::Recipient
    );
    assert_eq!(
        open(&sealed, &package.manifest, 2, &package.keys[2]).unwrap_err(),
        Error::Decrypt
    );

    // Another manifest with the same keyholders and key.
    let mut other = package.manifest.clone();
    other.ceremony = CeremonyId::new("pq-2").unwrap();
    assert_eq!(
        open(&sealed, &other, 1, &package.keys[1]).unwrap_err(),
        Error::Decrypt
    );

    // Any changed part.
    let changed: [fn(&mut Sealed); 3] = [
        |sealed| sealed.kem_ciphertext[0] ^= 1,
        |sealed| sealed.encapsulated[0] ^= 1,
        |sealed| sealed.ciphertext[0] ^= 1,
    ];
    for change in changed {
        let mut sealed = sealed.clone();
        change(&mut sealed);
        assert_eq!(
            open(&sealed, &package.manifest, 1, &package.keys[1]).unwrap_err(),
            Error::Decrypt
        );
    }
}

#[test]
fn the_manifest_names_the_public_file() {
    let package = package("pq-1");
    let manifest = &package.manifest;
    assert_eq!(&Manifest::decode(manifest.encode()).unwrap(), manifest);
    assert!(manifest.describes(&package.dealt.public));
    assert_eq!(manifest.log_leaves, 7);

    let recipient = package.keys[0].public();
    assert_eq!(
        &RecipientPublic::decode(recipient.encode()).unwrap(),
        recipient
    );

    let mut other = manifest.clone();
    other.members[0].recipient[0] ^= 1;
    assert_ne!(other.digest(), manifest.digest());

    let mut bytes = manifest.encode().to_vec();
    bytes[0] = MANIFEST_VERSION + 1;
    assert!(Manifest::decode(Copying(&bytes)).is_err());
}

#[test]
fn the_public_file_checks_itself_and_the_chunks() {
    let package = package("pq-1");
    let public = &package.dealt.public;
    let bytes = public.encode();
    assert_eq!(&threshold::Public::decode(bytes.clone()).unwrap(), public);
    assert_eq!(public.chunks(), 2);

    // A changed leaf does not give the root.
    let mut changed = bytes.to_vec();
    changed[xmss::PUBLIC_KEY_LEN + 1] ^= 1;
    assert!(threshold::Public::decode(Copying(&changed)).is_err());
    assert!(threshold::Public::decode(Copying(&bytes[..bytes.len() - 1])).is_err());

    let (first, second) = package.cpk.split_at(CHUNK_LEAVES * RECORD_LEN);
    assert!(public.is_chunk(0, first));
    assert!(public.is_chunk(1, second));
    assert!(!public.is_chunk(1, first));
    assert!(!public.is_chunk(2, second));
    assert!(!public.is_chunk(0, &first[..first.len() - RECORD_LEN]));
    // A masked value: only the chunk's hash sees it.
    let mut changed = first.to_vec();
    changed[0] ^= 1;
    assert!(!public.is_chunk(0, &changed));
}

#[test]
fn a_malformed_share_is_refused() {
    let package = package("pq-1");
    let bytes = package.dealt.shares[0].encode();
    assert!(Share::decode(Copying(&bytes[..bytes.len() - 1])).is_err());
    let mut shape = bytes.to_vec();
    shape[0] = 4;
    assert!(Share::decode(Copying(&shape)).is_err());
    shape[..3].copy_from_slice(&[0, 4, 1]);
    assert!(Share::decode(Copying(&shape)).is_err());
}

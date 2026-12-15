//! Unit tests of `crate::pq::xmss`: a child module of it (`#[path]` in `src/pq/xmss.rs`), so
//! private items are in scope.

use super::*;

/// The known-answer test of the consensus-specs `pq` branch for `py-lean-pq 0.24.0b1`
/// (`tests/fixtures/pq/reference.py`): public key, message and signature, one hex line each.
fn reference() -> (PublicKey, Message, Signature) {
    let mut lines = include_str!("../../fixtures/pq/lean_xmss.hex")
        .lines()
        .map(|line| hex::decode(line).unwrap());
    let key = PublicKey::from_bytes(&lines.next().unwrap().try_into().unwrap());
    let message = lines.next().unwrap().try_into().unwrap();
    let signature = Signature::from_bytes(&lines.next().unwrap().try_into().unwrap());
    (key, message, signature)
}

#[test]
fn the_reference_signature_verifies() {
    let (key, message, signature) = reference();
    assert_eq!(signature.leaf, 2_781_052_441);
    assert!(verify(&key, &message, &signature));
}

#[test]
fn a_changed_signature_does_not_verify() {
    let (key, message, signature) = reference();
    let mut other = message;
    other[0] ^= 1;
    assert!(!verify(&key, &other, &signature));

    let changed: [fn(&mut Signature); 4] = [
        |signature| signature.leaf ^= 1,
        |signature| signature.randomizer[0] ^= 1,
        |signature| signature.chains[V - 1][N - 1] ^= 1,
        |signature| signature.path[HEIGHT - 1][0] ^= 1,
    ];
    for change in changed {
        let mut signature = signature.clone();
        change(&mut signature);
        assert!(!verify(&key, &message, &signature));
    }

    let mut key = key;
    key.param[0] ^= 1;
    assert!(!verify(&key, &message, &signature));
}

#[test]
fn bytes_round_trip() {
    let (key, _, signature) = reference();
    assert_eq!(PublicKey::from_bytes(&key.to_bytes()), key);
    assert_eq!(Signature::from_bytes(&signature.to_bytes()), signature);
}

/// The reference signer takes the least admissible trial, so grinding from its randomizer finds
/// that randomizer again, and no trial before a ground one is a codeword.
#[test]
fn grind_takes_the_least_trial() {
    let (key, message, signature) = reference();
    let (randomizer, digits) = key
        .grind(signature.leaf, &signature.randomizer, &message)
        .unwrap();
    assert_eq!(randomizer, signature.randomizer);
    assert_eq!(
        digits.iter().map(|digit| u32::from(*digit)).sum::<u32>(),
        TARGET_SUM
    );

    let base = [0x5a; N];
    let (randomizer, _) = key.grind(signature.leaf, &base, &message).unwrap();
    let before = (0..)
        .map(|c| randomizer_plus(&base, c))
        .take_while(|trial| *trial != randomizer);
    assert!(
        before
            .take(1000)
            .all(|trial| codeword(&key.digest(signature.leaf, &trial, &message)).is_none())
    );
}

#[test]
fn randomizer_plus_carries() {
    let mut base = [0xff; N];
    assert_eq!(
        randomizer_plus(&base, 2),
        core::array::from_fn(|k| u8::from(k == N - 1))
    );
    base = [0; N];
    base[N - 1] = 0xff;
    let mut expected = [0; N];
    expected[N - 2] = 1;
    assert_eq!(randomizer_plus(&base, 1), expected);
}

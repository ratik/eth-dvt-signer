//! Unit tests of `crate::pq::tprf`: a child module of it (`#[path]` in `src/pq/tprf.rs`), so
//! private items are in scope.

use super::*;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use rand::{SeedableRng as _, rngs::StdRng};

const POINT: Point = Point {
    leaf: 5,
    chain: 71,
    position: 2,
};

fn dealt(n: u8, t: u8) -> (Master, Vec<Share>) {
    let master = Master::generate(&mut StdRng::seed_from_u64(1), n, t).unwrap();
    let shares = (0..n).map(|index| master.share(index)).collect();
    (master, shares)
}

fn evals(shares: &[Share], quorum: Parties, context: &[u8; 32]) -> Vec<Digest> {
    shares
        .iter()
        .filter_map(|share| share.eval(quorum, POINT, context))
        .collect()
}

#[test]
fn every_quorum_gives_the_prf() {
    for (n, t, keys) in [(4, 3, 3), (7, 5, 15), (3, 2, 2), (4, 4, 1)] {
        let (master, shares) = dealt(n, t);
        assert!(shares.iter().all(|share| share.keys.len() == keys));
        let expected = master.eval(POINT);
        for quorum in sets(n, t) {
            let evals = evals(&shares, quorum, &[1; 32]);
            assert_eq!(evals.len(), usize::from(t));
            assert_eq!(combine(&evals), expected, "{t} of {n}, quorum {quorum:#b}");
        }
        assert_ne!(
            master.eval(Point {
                position: 1,
                ..POINT
            }),
            expected
        );
    }
}

#[test]
fn fewer_than_a_quorum_gives_nothing() {
    let (master, shares) = dealt(4, 3);
    let mut evals = evals(&shares, 0b0111, &[1; 32]);
    evals.pop();
    assert_ne!(combine(&evals), master.eval(POINT));
}

/// The reason for the context (PRAWNS, Remark 3): shares made for one message must not complete
/// shares made for another.
#[test]
fn shares_of_two_contexts_or_quorums_do_not_combine() {
    let (master, shares) = dealt(4, 3);
    let expected = master.eval(POINT);

    let mut mixed = evals(&shares, 0b0111, &[1; 32]);
    mixed[0] = shares[0].eval(0b0111, POINT, &[2; 32]).unwrap();
    assert_ne!(combine(&mixed), expected);

    let mut mixed = evals(&shares, 0b0111, &[1; 32]);
    mixed[0] = shares[0].eval(0b1011, POINT, &[1; 32]).unwrap();
    assert_ne!(combine(&mixed), expected);
}

#[test]
fn a_share_refuses_a_wrong_quorum() {
    let (_, shares) = dealt(4, 3);
    for quorum in [0b1110, 0b0011, 0b1111, 0b1_0011] {
        assert!(
            shares[0].eval(quorum, POINT, &[1; 32]).is_none(),
            "{quorum:#b}"
        );
    }
    assert!(Master::generate(&mut StdRng::seed_from_u64(1), 4, 1).is_none());
    assert!(Master::generate(&mut StdRng::seed_from_u64(1), 4, 5).is_none());
    assert!(Master::generate(&mut StdRng::seed_from_u64(1), 17, 5).is_none());
}

// Rebuilding a share from the others' parts.

/// The parts that `givers` give of the share of `of`.
fn parts(shares: &[Share], of: u8, givers: impl IntoIterator<Item = u8>) -> Vec<Part> {
    givers
        .into_iter()
        .map(|giver| shares[usize::from(giver)].part(of).unwrap())
        .collect()
}

/// The parties of an `n`-party key but `without`.
fn others(n: u8, without: &[u8]) -> Vec<u8> {
    (0..n).filter(|party| !without.contains(party)).collect()
}

/// Whether the shares of `quorum` give the PRF.
fn gives(master: &Master, shares: &[Share], quorum: Parties) -> bool {
    combine(&evals(shares, quorum, &[1; 32])) == master.eval(POINT)
}

/// Whether every pair of `quorum` has mask keys, at both of its ends.
fn masked(shares: &[Share], quorum: Parties) -> bool {
    let members = |quorum: Parties| (0..16).filter(move |party| quorum >> party & 1 == 1);
    members(quorum).all(|a| {
        members(quorum)
            .filter(|b| *b != a)
            .all(|b| shares[usize::from(a)].masks(b).is_some())
    })
}

/// Replaces the share of `lost` by one made of the parts of `helpers`, as the nodes do: a helper
/// without mask keys for `lost` makes them, gives them, and takes them once the share is made.
/// Returns the helpers that made mask keys.
fn replace(shares: &mut [Share], lost: u8, helpers: &[u8], rng: &mut StdRng) -> Vec<u8> {
    let (n, t) = shares[0].shape();
    let mut given = parts(shares, lost, helpers.iter().copied());
    let mut made = Vec::new();
    for part in given.iter_mut().filter(|part| !part.has_masks()) {
        let masks = Masks::fresh(rng);
        part.set_masks(&masks);
        made.push((part.giver(), masks));
    }
    shares[usize::from(lost)] = Share::assemble(lost, n, t, &given).unwrap();
    for (giver, masks) in &made {
        shares[usize::from(*giver)].set_masks(lost, masks);
    }
    made.into_iter().map(|(giver, _)| giver).collect()
}

#[test]
fn a_share_is_rebuilt_from_the_parts_of_all_the_others() {
    for (n, t) in [(4, 3), (7, 5)] {
        for lost in 0..n {
            let (master, mut shares) = dealt(n, t);
            let given = parts(&shares, lost, others(n, &[lost]));
            let rebuilt = Share::assemble(lost, n, t, &given).unwrap();
            // The lost share's keys, but for the pair of the party with itself, which nothing
            // reads.
            let dealt = &shares[usize::from(lost)];
            assert_eq!(rebuilt.keys, dealt.keys);
            for other in others(n, &[lost]) {
                assert_eq!(rebuilt.masks(other), dealt.masks(other), "{other}");
            }
            assert!(rebuilt.masks(lost).is_none() && dealt.masks(lost).is_none());
            shares[usize::from(lost)] = rebuilt;
            for quorum in sets(n, t) {
                assert!(gives(&master, &shares, quorum), "{t} of {n}, {quorum:#b}");
            }
        }
    }
}

/// A party that gives no part leaves the share without mask keys for it: the two give nothing
/// for a quorum with both, and every other quorum gives the PRF.
#[test]
fn a_share_rebuilt_without_a_party_has_no_mask_keys_for_it() {
    let (master, mut shares) = dealt(7, 5);
    let (lost, out) = (5, 6);
    // Four helpers: a set of four parties has them all, and its key has no copy.
    let four = parts(&shares, lost, others(7, &[lost, out, 0]));
    assert!(Share::assemble(lost, 7, 5, &four).is_none());

    let five = parts(&shares, lost, others(7, &[lost, out]));
    let rebuilt = Share::assemble(lost, 7, 5, &five).unwrap();
    assert!(rebuilt.masks(out).is_none());
    assert!(
        others(7, &[lost, out])
            .into_iter()
            .all(|other| rebuilt.masks(other).is_some())
    );
    shares[usize::from(lost)] = rebuilt;
    for quorum in sets(7, 5) {
        let both = quorum >> lost & quorum >> out & 1 == 1;
        assert_eq!(gives(&master, &shares, quorum), !both, "{quorum:#b}");
        assert_eq!(masked(&shares, quorum), !both, "{quorum:#b}");
        if both {
            // Zeros, not its share of the PRF without one mask.
            let nothing = shares[usize::from(lost)].eval(quorum, POINT, &[1; 32]);
            assert_eq!(nothing, Some([0; N]));
        }
    }
    // A share with such a pair is the same after its encoding.
    let stored = shares[usize::from(lost)].encode();
    let read = Share::decode(stored.clone()).unwrap();
    assert!(read.masks(out).is_none());
    assert_eq!(read.encode(), stored);
}

/// 5 of 7 with two parties lost: the first is rebuilt by the five others, the second by those
/// five and the first new one, which has no mask keys for it and makes them.
#[test]
fn two_lost_of_seven_are_rebuilt_one_after_the_other() {
    let mut rng = StdRng::seed_from_u64(2);
    for (first, second) in [(5, 6), (6, 5), (0, 3), (4, 1)] {
        let (master, mut shares) = dealt(7, 5);
        let made = replace(&mut shares, first, &others(7, &[first, second]), &mut rng);
        assert!(made.is_empty());
        // Any five of the six that are left give the PRF.
        for quorum in sets(7, 5).filter(|quorum| quorum >> second & 1 == 0) {
            assert!(gives(&master, &shares, quorum), "{quorum:#b}");
        }
        let made = replace(&mut shares, second, &others(7, &[second]), &mut rng);
        assert_eq!(made, [first]);
        for quorum in sets(7, 5) {
            assert!(gives(&master, &shares, quorum), "{quorum:#b}");
        }
    }
}

/// Until the helper that made mask keys takes them, a quorum with the pair gives nothing.
#[test]
fn fresh_mask_keys_are_the_pairs_only_at_both_ends() {
    let mut rng = StdRng::seed_from_u64(3);
    let (master, mut shares) = dealt(7, 5);
    replace(&mut shares, 5, &others(7, &[5, 6]), &mut rng);
    let mut given = parts(&shares, 6, others(7, &[6]));
    let masks = Masks::fresh(&mut rng);
    let part = given.iter_mut().find(|part| part.giver() == 5).unwrap();
    assert!(!part.has_masks());
    part.set_masks(&masks);
    shares[6] = Share::assemble(6, 7, 5, &given).unwrap();
    let both = 0b110_0111;
    assert!(!gives(&master, &shares, both));
    shares[5].set_masks(6, &masks);
    assert!(gives(&master, &shares, both));
    // Other keys at one end only: nothing again.
    shares[5].set_masks(6, &Masks::fresh(&mut rng));
    assert!(!gives(&master, &shares, both));
}

/// Replacements of one key one after another. After each, exactly the quorums whose pairs all
/// have mask keys give the PRF.
#[test]
fn a_chain_of_replacements_keeps_the_key() {
    let mut rng = StdRng::seed_from_u64(4);
    // 3 of 4: all three others help each time, and nobody ever makes mask keys.
    let (master, mut shares) = dealt(4, 3);
    for lost in [3, 0, 3, 1, 2, 0] {
        let made = replace(&mut shares, lost, &others(4, &[lost]), &mut rng);
        assert!(made.is_empty());
        for quorum in sets(4, 3) {
            assert!(gives(&master, &shares, quorum), "after {lost}: {quorum:#b}");
        }
    }
    // 5 of 7: two lost, then each of the new ones replaced again, then three more. One pair's
    // mask keys are made in all.
    let (master, mut shares) = dealt(7, 5);
    let mut made = replace(&mut shares, 5, &others(7, &[5, 6]), &mut rng);
    for lost in [6, 5, 6, 0, 3, 5] {
        made.extend(replace(&mut shares, lost, &others(7, &[lost]), &mut rng));
        for quorum in sets(7, 5) {
            assert!(gives(&master, &shares, quorum), "after {lost}: {quorum:#b}");
        }
    }
    assert_eq!(made, [5]);
    // 5 of 7 with a party left out now and then: its pair with the new one has no keys until
    // one of the two is replaced with the other helping.
    let (master, mut shares) = dealt(7, 5);
    for (lost, out) in [
        (5, Some(6)),
        (0, Some(1)),
        (6, None),
        (2, Some(3)),
        (1, None),
    ] {
        let helpers = others(7, &[lost, out.unwrap_or(lost)]);
        // No two helpers may be a pair without keys: a quorum of the check would have both.
        let helpers_masked = helpers.iter().all(|a| {
            helpers
                .iter()
                .filter(|b| *b != a)
                .all(|b| shares[usize::from(*a)].masks(*b).is_some())
        });
        if !helpers_masked {
            continue;
        }
        replace(&mut shares, lost, &helpers, &mut rng);
        for quorum in sets(7, 5) {
            let masked = masked(&shares, quorum);
            assert_eq!(
                gives(&master, &shares, quorum),
                masked,
                "after {lost}: {quorum:#b}"
            );
        }
    }
}

#[test]
fn parts_that_do_not_make_the_share_give_none() {
    let (_, shares) = dealt(4, 3);
    // Two of the three others: one key of the share has no copy.
    assert!(Share::assemble(3, 4, 3, &parts(&shares, 3, [0, 1])).is_none());
    // A part of another share among them, a part twice, another threshold, no such party.
    let mut another = parts(&shares, 3, [0, 1]);
    another.extend(parts(&shares, 2, [0]));
    assert!(Share::assemble(3, 4, 3, &another).is_none());
    assert!(Share::assemble(3, 4, 3, &parts(&shares, 3, [0, 1, 2, 0])).is_none());
    assert!(Share::assemble(3, 4, 2, &parts(&shares, 3, [0, 1, 2])).is_none());
    assert!(Share::assemble(4, 4, 3, &parts(&shares, 3, [0, 1, 2])).is_none());
    assert!(Share::assemble(3, 4, 3, &parts(&shares, 3, [0, 1, 2])).is_some());
    // A party gives no part of its own share, nor of a party that is none.
    assert!(shares[0].part(0).is_none() && shares[0].part(4).is_none());

    // 5 of 7: each key has two copies, and two that differ give no share.
    let (_, shares) = dealt(7, 5);
    let mut given = parts(&shares, 6, others(7, &[6]));
    assert!(Share::assemble(6, 7, 5, &given).is_some());
    given[0].keys[0].1[0] ^= 1;
    assert!(Share::assemble(6, 7, 5, &given).is_none());
}

#[test]
fn a_part_and_mask_keys_survive_their_encoding() {
    let (_, shares) = dealt(7, 5);
    let part = shares[1].part(4).unwrap();
    // The sets of four of the five other parties.
    assert_eq!(part.keys.len(), 5);
    let encoded = part.encode();
    assert_eq!(encoded.len(), 5 + 32 * 5 + 64);
    let read = Part::decode(encoded.clone()).unwrap();
    assert_eq!((read.giver, read.of, read.n, read.t), (1, 4, 7, 5));
    assert_eq!((&read.keys, &read.masks), (&part.keys, &part.masks));

    // Without mask keys, and with them put in.
    let mut rebuilt = shares[1].part(4).unwrap();
    rebuilt.masks = None;
    let read = Part::decode(rebuilt.encode()).unwrap();
    assert!(!read.has_masks() && rebuilt.encode().len() == 5 + 32 * 5);
    let masks = shares[1].masks(4).unwrap();
    rebuilt.set_masks(&masks);
    assert_eq!(rebuilt.encode(), encoded);
    assert_eq!(Masks::decode(masks.encode()).unwrap(), masks);

    // Not a part: cut short, of the giver's own share, a mark that is neither, no mask keys
    // where it says there are.
    assert!(Part::decode(encoded.slice(..encoded.len() - 1)).is_err());
    let mut own = encoded.to_vec();
    own[1] = 1;
    assert!(Part::decode(Copying(&own)).is_err());
    let mut mark = encoded.to_vec();
    mark[4 + 32 * 5] = 2;
    assert!(Part::decode(Copying(&mark)).is_err());
    let mut none = encoded.to_vec();
    none[5 + 32 * 5..].fill(0);
    assert!(Part::decode(Copying(&none)).is_err());
    assert!(Masks::decode(Copying(&[0; 64])).is_err());
}

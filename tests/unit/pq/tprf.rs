//! Unit tests of `crate::pq::tprf`: a child module of it (`#[path]` in `src/pq/tprf.rs`), so
//! private items are in scope.

use super::*;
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

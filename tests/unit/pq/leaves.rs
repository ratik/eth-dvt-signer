//! Unit tests of `crate::pq::leaves`: a child module of it (`#[path]` in `src/pq/leaves.rs`).

use super::*;
use commonware_codec::{DecodeExt as _, Encode as _};

#[test]
fn every_leaf_is_taken_once_in_order() {
    let mut leaves = Leaves::new(3);
    assert_eq!(leaves.remaining(), 3);
    assert_eq!(
        [leaves.take(), leaves.take(), leaves.take()],
        [Some(0), Some(1), Some(2)]
    );
    assert_eq!(leaves.take(), None);
    assert_eq!(leaves.take(), None);
    assert_eq!(leaves.remaining(), 0);

    let mut whole = Leaves {
        next: u32::MAX - 1,
        count: u32::MAX,
    };
    assert_eq!(whole.take(), Some(u32::MAX - 1));
    assert_eq!(whole.take(), None);
}

#[test]
fn the_counter_round_trips_and_refuses_an_impossible_one() {
    let mut leaves = Leaves::new(1 << 18);
    leaves.take();
    assert_eq!(Leaves::decode(leaves.encode()).unwrap(), leaves);

    let impossible = Leaves { next: 5, count: 4 };
    assert!(Leaves::decode(impossible.encode()).is_err());
}

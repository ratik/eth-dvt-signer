//! Proofs of the leaf counter of a leanXMSS key (`crate::pq::leaves`) for every counter a node
//! may have: a child module of it. See docs/formal.md.

use super::*;

/// Any counter that a new key, or [`Leaves::read_cfg`], may give.
fn any() -> Leaves {
    let leaves = Leaves {
        next: kani::any(),
        count: kani::any(),
    };
    kani::assume(leaves.next <= leaves.count);
    leaves
}

/// L-1: a leaf that was given, or passed over, is never given again, and every leaf given is one
/// of the key's. By induction over the operations: from any counter, each of them keeps
/// `next <= count`, never lowers `next`, and `take` gives the leaf below the new `next`.
#[kani::proof]
fn l1_a_leaf_is_given_once() {
    let mut leaves = any();
    let before = leaves;
    if kani::any() {
        match leaves.take() {
            Some(leaf) => {
                assert!(leaf >= before.next && leaf < before.count);
                assert!(leaf < leaves.next);
            }
            None => assert!(before.remaining() == 0 && leaves == before),
        }
    } else {
        let to = kani::any();
        leaves.skip_to(to);
        assert!(leaves.next >= to.min(before.count));
    }
    assert!(leaves.next >= before.next);
    assert!(leaves.next <= leaves.count && leaves.count == before.count);
}

/// L-2: the stored form gives back the counter, and no bytes give one that is not valid.
#[kani::proof]
#[kani::unwind(9)]
fn l2_only_a_valid_counter_is_read() {
    let bytes: [u8; 8] = kani::any();
    let [a, b, c, d, e, f, g, h] = bytes;
    let (next, count) = (
        u32::from_be_bytes([a, b, c, d]),
        u32::from_be_bytes([e, f, g, h]),
    );
    match Leaves::read_cfg(&mut commonware_codec::Copying(&bytes[..]), &()) {
        Ok(leaves) => {
            assert!(leaves.next == next && leaves.count == count && next <= count);
            let _ = leaves.remaining();
        }
        Err(_) => assert!(next > count),
    }
}

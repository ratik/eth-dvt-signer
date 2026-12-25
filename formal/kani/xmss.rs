//! A proof of the one-time code of leanXMSS (`crate::pq::xmss`): a child module of it. See
//! docs/formal.md.

use super::*;

/// X-1: of two different codewords neither is at or above the other in every digit. So one
/// signature never gives another: whoever has a chain's value can only walk it up, and another
/// codeword asks some chain for a value below.
#[kani::proof]
#[kani::unwind(81)]
fn x1_no_codeword_covers_another() {
    let (a, b): ([u8; 32], [u8; 32]) = (kani::any(), kani::any());
    let (Some(a), Some(b)) = (codeword(&a), codeword(&b)) else {
        return;
    };
    kani::assume((0..V).all(|chain| a[chain] >= b[chain]));
    assert!((0..V).all(|chain| a[chain] == b[chain]));
}

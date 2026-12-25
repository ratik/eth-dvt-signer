//! Unit tests of `crate::eth::izar`: a child module of it (`#[path]` in `src/eth/izar.rs`).

use super::*;
use crate::eth::gloas::tests::cases;

/// Lodestar's roots of the envelope (`tests/fixtures/izar`), and the JSON form round-trips.
#[test]
fn the_envelope_roots_as_lodestar_roots_it() {
    let fixture = include_str!("../../fixtures/izar/ExecutionPayloadEnvelope.json");
    let cases = cases::<ExecutionPayloadEnvelope>(fixture);
    assert_eq!(cases.len(), 3);
    for (name, envelope, root) in cases {
        assert_eq!(envelope.summary().unwrap().root(), root, "{name}");
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(
            serde_json::from_value::<ExecutionPayloadEnvelope>(json).unwrap(),
            envelope
        );
    }
}

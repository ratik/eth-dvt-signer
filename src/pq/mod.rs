//! Post-quantum validator signatures: threshold leanXMSS after PRAWNS, with a dealer.
//! Design and sources: docs/research/pq-validator-signatures.md.
//!
//! The cryptography, the dealer ceremony (through consensus, with the dealer's attestation), the
//! keyholder's one-opening-per-leaf record, the leaf counter and the signing protocol (the
//! commit-reveal of the randomizer) are here. A key signs messages that the approvers approve,
//! and an activated key signs a validator's duties through the Web3Signer API under slashing
//! protection (`state::signs`, `State::assign_duty`).

pub mod actor;
pub mod dealing;
pub mod keyholder;
pub mod leaves;
pub mod node;
pub mod signing;
pub mod state;
pub mod threshold;
pub mod tprf;
pub mod vrf;
pub mod wire;
pub mod xmss;

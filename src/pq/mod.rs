//! Post-quantum validator signatures: threshold leanXMSS after PRAWNS, with a dealer.
//! Design and sources: docs/research/pq-validator-signatures.md.
//!
//! The cryptography, the dealer's package (manifest, sealed shares, the public file), the
//! keyholder's one-opening-per-leaf record and the leaf counter are here. Nothing uses them yet:
//! the part of the dealer ceremony that goes through consensus and attestation, and the signing
//! protocol (the commit-reveal of the randomizer), are not built.

pub mod actor;
pub mod dealing;
pub mod keyholder;
pub mod leaves;
pub mod node;
pub mod state;
pub mod threshold;
pub mod tprf;
pub mod vrf;
pub mod wire;
pub mod xmss;

//! The execution payload envelope of Izar, the post-quantum fork with PQ Orbit, as consensus-specs
//! v1.7.3 and Lodestar's `orb-devnet-1` have it (research, `pq`): Gloas's (`eth::gloas`), with
//! Heze's two lists of key registrations among the execution requests. Every other object a
//! leanXMSS key signs is Gloas's or older.

use super::{
    gloas::{
        BuilderDepositRequest, BuilderExitRequest, ConsolidationRequest, DepositRequest, Requests,
        WithdrawalRequest, roots,
    },
    progressive,
    types::{Address, Root, hex_bytes},
};
use crate::pq::{vrf, xmss::PUBLIC_KEY_LEN};
use serde::{Deserialize, Serialize};
use tree_hash_derive::TreeHash;

pub type ExecutionPayloadEnvelope = super::gloas::ExecutionPayloadEnvelope<ExecutionRequests>;

/// `ValidatorPQRegistrationRequest` (Heze, EIP-8483): `pq_data` is the leanXMSS key, then the VRF
/// root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPqRegistrationRequest {
    #[serde(with = "hex_bytes")]
    pub source_address: Address,
    #[serde(with = "hex_bytes")]
    pub validator_pubkey: [u8; 48],
    #[serde(with = "hex_bytes")]
    pub pq_data: [u8; PUBLIC_KEY_LEN + vrf::NODE_LEN],
    /// `uint16`, whose root is that of the same `uint64`.
    #[serde(with = "serde_utils::quoted_u64")]
    pub sweep_threshold: u64,
}

/// `BuilderPQRegistrationRequest` (Heze, EIP-8483).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct BuilderPqRegistrationRequest {
    #[serde(with = "hex_bytes")]
    pub source_address: Address,
    #[serde(with = "hex_bytes")]
    pub builder_pubkey: [u8; 48],
    #[serde(with = "hex_bytes")]
    pub pq_data: [u8; PUBLIC_KEY_LEN],
}

/// `ExecutionRequests` of Izar: Heze's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequests {
    pub deposits: Vec<DepositRequest>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub consolidations: Vec<ConsolidationRequest>,
    pub builder_deposits: Vec<BuilderDepositRequest>,
    pub builder_exits: Vec<BuilderExitRequest>,
    pub validator_pq_registrations: Vec<ValidatorPqRegistrationRequest>,
    pub builder_pq_registrations: Vec<BuilderPqRegistrationRequest>,
}

impl Requests for ExecutionRequests {
    fn root(&self) -> Root {
        progressive::container_root(&[
            progressive::list_root(&roots(&self.deposits)),
            progressive::list_root(&roots(&self.withdrawals)),
            progressive::list_root(&roots(&self.consolidations)),
            progressive::list_root(&roots(&self.builder_deposits)),
            progressive::list_root(&roots(&self.builder_exits)),
            progressive::list_root(&roots(&self.validator_pq_registrations)),
            progressive::list_root(&roots(&self.builder_pq_registrations)),
        ])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/eth/izar.rs"]
mod tests;

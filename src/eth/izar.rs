//! The execution payload envelope of Izar, the post-quantum fork as Lodestar's `pq-devnet-5` has it
//! (research, `pq`): Gloas's (`eth::gloas`), with six more lists of execution requests. Every
//! other object a leanXMSS key signs is Gloas's or older.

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

/// `ValidatorPreregistrationRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPreregistrationRequest {
    #[serde(with = "hex_bytes")]
    pub pubkey: [u8; PUBLIC_KEY_LEN],
    #[serde(with = "hex_bytes")]
    pub withdrawal_credentials: Root,
    #[serde(with = "hex_bytes")]
    pub vrf_root: vrf::Node,
}

/// `BuilderPreregistrationRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct BuilderPreregistrationRequest {
    #[serde(with = "hex_bytes")]
    pub pubkey: [u8; PUBLIC_KEY_LEN],
    #[serde(with = "hex_bytes")]
    pub withdrawal_credentials: Root,
}

/// `VoluntaryExitRequest` (EIP-8531).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct VoluntaryExitRequest {
    #[serde(with = "hex_bytes")]
    pub pubkey: [u8; PUBLIC_KEY_LEN],
}

/// `SetSweepThresholdRequest` (EIP-8148).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct SetSweepThresholdRequest {
    #[serde(with = "hex_bytes")]
    pub source_address: Address,
    #[serde(with = "hex_bytes")]
    pub validator_pubkey: [u8; PUBLIC_KEY_LEN],
    #[serde(with = "serde_utils::quoted_u64")]
    pub threshold: u64,
}

/// `ExecutionRequests` of Izar.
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
    pub validator_preregistrations: Vec<ValidatorPreregistrationRequest>,
    pub builder_preregistrations: Vec<BuilderPreregistrationRequest>,
    pub voluntary_exits: Vec<VoluntaryExitRequest>,
    pub sweep_thresholds: Vec<SetSweepThresholdRequest>,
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
            progressive::list_root(&roots(&self.validator_preregistrations)),
            progressive::list_root(&roots(&self.builder_preregistrations)),
            progressive::list_root(&roots(&self.voluntary_exits)),
            progressive::list_root(&roots(&self.sweep_thresholds)),
        ])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/eth/izar.rs"]
mod tests;

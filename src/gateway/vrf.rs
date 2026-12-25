//! `GET /pq/vrf/{key}/{slot}` (research, `pq`): the RANDAO reveal of a leanXMSS validator's block,
//! a VRF proof that each node makes alone (`rpc`).
//!
//! A wrong proof costs the validator its block, so a proof is checked as a signature is. The
//! gateway does not know the validator's VRF root, but every right proof leads to that root, which
//! never changes. The root that [REFUSAL_AGREEMENT] nodes' proofs lead to is the validator's (one
//! faulty node is tolerated), and is kept: from then on one proof that leads to it is enough.
//!
//! Every usable node is asked at once: a proof is a read that costs a node about 0.1 s, and the
//! block waits for it.

use super::{
    Gateway,
    log::Attempt,
    nodes::{Answer, DOWN_FOR, FAULTY_FOR},
    route::{REFUSAL_AGREEMENT, own},
};
use crate::{eth::duty::ValidatorKey, pq::vrf};
use axum::http::StatusCode;
use bytes::Bytes;
use futures::{StreamExt as _, stream::FuturesUnordered};
use std::time::Instant;

/// The VRF root that the proof in a node's answer leads to. `None`: not a proof for `slot`.
fn root_of(answer: &Answer, slot: u64) -> Option<vrf::Node> {
    let body: serde_json::Value = serde_json::from_slice(&answer.body).ok()?;
    let proof = body.get("proof")?.as_array()?;
    let proof: Vec<vrf::Node> = proof
        .iter()
        .map(|node| crate::import::unhex_array(node.as_str()?))
        .collect::<Option<_>>()?;
    (proof.len() == vrf::DEPTH as usize + 1)
        .then(|| vrf::root_of(slot, &proof))
        .flatten()
}

impl Gateway {
    /// The proof of `slot` for the validator `key`: the answer, and every attempt.
    pub(crate) async fn vrf_proof(&self, key: ValidatorKey, slot: u64) -> (Answer, Vec<Attempt>) {
        let path = format!("/pq/vrf/0x{}/{slot}", hex::encode(key));
        let (order, path) = (self.order(), path.as_str());
        let mut pending: FuturesUnordered<_> = order
            .iter()
            .map(|node| async move {
                let began = Instant::now();
                let result = node
                    .request(reqwest::Method::GET, path, &[], Bytes::new())
                    .await;
                (node, result, began.elapsed())
            })
            .collect();
        let roots = || {
            self.vrf_roots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        };
        let known = roots().get(&key).copied();
        let mut attempts = Vec::new();
        let mut proofs = Vec::new();
        let mut other = None;
        while let Some((node, result, elapsed)) = pending.next().await {
            let mut attempt = Attempt {
                backend: node.url.clone(),
                status: result.as_ref().ok().map(|answer| answer.status),
                error: None,
                ms: elapsed.as_secs_f64() * 1000.0,
                hedged: false,
                invalid_signature: false,
            };
            match result {
                Err(failure) => {
                    attempt.error = Some(failure.to_string());
                    node.failed(DOWN_FOR);
                }
                Ok(answer) if answer.status == 200 => {
                    let root = root_of(&answer, slot);
                    match root {
                        Some(root) if known.is_none_or(|known| known == root) => {
                            proofs.push((node, root, answer));
                        }
                        _ => {
                            attempt.error = Some("the VRF proof does not verify".into());
                            tracing::warn!(node = %node.url, slot, "a node returned a VRF proof that does not verify: not passed on");
                            node.failed(FAULTY_FOR);
                        }
                    }
                }
                Ok(answer) => {
                    if (502..=504).contains(&answer.status) {
                        node.failed(DOWN_FOR);
                    }
                    other = Some(answer);
                }
            }
            attempts.push(attempt);
            let Some((_, root, answer)) = proofs.last() else {
                continue;
            };
            let agreed = proofs.iter().filter(|(_, other, _)| other == root).count();
            if known.is_some() || agreed >= REFUSAL_AGREEMENT {
                for (node, _, _) in proofs.iter().filter(|(_, other, _)| other != root) {
                    tracing::warn!(node = %node.url, slot, "a node's VRF proof is not the others': marked faulty");
                    node.failed(FAULTY_FOR);
                }
                roots().insert(key, *root);
                return (answer.clone(), attempts);
            }
        }
        // No two nodes agree. A wrong proof loses the block, and so does none: the first one is
        // passed on, and its root is not kept.
        let answer = proofs.into_iter().next().map(|(node, _, answer)| {
            tracing::warn!(node = %node.url, slot, "a VRF proof that no other node confirmed: passed on");
            answer
        });
        let answer = answer.or(other).unwrap_or_else(|| {
            own(
                StatusCode::SERVICE_UNAVAILABLE,
                "no MPC node gave a VRF proof that verifies",
            )
        });
        (answer, attempts)
    }
}

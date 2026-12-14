//! A leanXMSS dealer ceremony on real processes (research, `pq`): the approvers start it through
//! the API, and the nodes run it over consensus and the leanXMSS p2p channel until every node
//! has the key installed. Run with `--features test-hooks,pq`.
//!
//! Elsewhere: the ceremony's rules in `tests/unit/pq/state.rs`, a node's steps in
//! `tests/unit/pq/node.rs`, and a signature by the installed key in `tests/pq.rs`.

use crate::harness::{NODES, TestNetwork};
use serde_json::{Value, json};

const CEREMONY: &str = "approved.pq-e2e";

#[test]
fn the_approvers_start_a_leanxmss_ceremony_and_every_node_installs_the_key() {
    let network = TestNetwork::start(NODES);
    network.wait_for_ready(&network.all());
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    // 128 leaves: two chunks of `cpk` for each keyholder to fetch from the dealer, node 2.
    let request = json!({
        "ceremony_id": CEREMONY,
        "participants": identities,
        "dealer": identities[2],
        "log_leaves": 7,
    });
    let status = format!("/pq/status/{CEREMONY}");

    // Without the approvers it is refused, and nothing starts.
    assert_eq!(network.post(0, "/pq/start", &request).0, 403);
    assert_eq!(network.get(0, &status).0, 404);

    let (code, body) = network.approved(0, "pq-start", request);
    assert_eq!((code, &body["ceremony_id"]), (202, &json!(CEREMONY)));
    network.wait_until("every node installs the leanXMSS key", || {
        network
            .all()
            .into_iter()
            .all(|node| network.get(node, &status).1["installed"] == true)
    });

    let installed: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, &status).1)
        .collect();
    assert!(installed.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(installed[0]["dealer"], identities[2]);
    assert_eq!(installed[0]["leaves_remaining"], 128);
    assert_eq!(installed[0]["ready"], json!([true, true, true, true]));
}

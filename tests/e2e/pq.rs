//! A leanXMSS dealer ceremony on real processes (research, `pq`): the approvers start it through
//! the API, and the nodes run it over consensus and the leanXMSS p2p channel until every node
//! has the key installed. Run with `--release --features test-hooks,pq`: in a debug build a
//! signature now and then takes longer than a coordinator waits (docs/internals.md).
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
        "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
        "vrf_depth": 10,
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
    assert_eq!(installed[0]["leaves_remaining"], 127);
    assert_eq!(installed[0]["ready"], json!([true, true, true, true]));

    // The approvers give a signing root a leaf, and any node gets it signed.
    let root = format!("0x{}", "5a".repeat(32));
    let signature = format!("/pq/signature/{CEREMONY}/{root}");
    let request = json!({ "ceremony_id": CEREMONY, "signing_root": root });
    assert_eq!(network.get(1, &signature).0, 404);
    assert_eq!(network.post(0, "/pq/sign", &request).0, 403);
    let (code, body) = network.approved(0, "pq-sign", request);
    assert_eq!((code, &body["signing_root"]), (202, &json!(root)));
    network.wait_until("a node signs the approved root", || {
        network.get(1, &signature).0 == 200
    });
    let (_, signed) = network.get(1, &signature);
    assert_eq!(signed["leaf"], 1);
    // 2,264 bytes of hex, and the same signature from another node.
    assert_eq!(signed["signature"].as_str().unwrap().len(), 2 + 2 * 2264);
    assert_eq!(network.get(3, &signature).1, signed);
    assert_eq!(network.get(0, &status).1["leaves_remaining"], 126);

    // The registration of EIP-8483: the approvers approve a chain and a BLS validator key, the
    // state makes the message, and a node gives the proof of possession and the calldata.
    use eth_dvt_signer::pq::{state::registration_message, xmss};
    let validator = format!("0x{}", "b1".repeat(48));
    let request =
        json!({ "ceremony_id": CEREMONY, "chain_id": 560_048, "validator_pubkey": validator });
    let registration = format!("/pq/registration/{CEREMONY}/560048/{validator}");
    assert_eq!(network.get(1, &registration).0, 404);
    assert_eq!(network.post(0, "/pq/register", &request).0, 403);
    assert_eq!(network.approved(0, "pq-register", request).0, 202);
    network.wait_until("a node signs the registration", || {
        network.get(2, &registration).0 == 200
    });
    let (_, registered) = network.get(2, &registration);
    assert_eq!(registered["leaf"], 2);
    let bytes =
        |field: &Value| hex::decode(field.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let public: [u8; xmss::PUBLIC_KEY_LEN] = bytes(&installed[0]["public_key"]).try_into().unwrap();
    let public = xmss::PublicKey::from_bytes(&public);
    let proof: [u8; xmss::SIGNATURE_LEN] = bytes(&registered["signature"]).try_into().unwrap();
    let message = registration_message(&public, 560_048, &[0xb1; 48]);
    assert_eq!(bytes(&registered["message"]), message);
    assert!(xmss::verify(
        &public,
        &message,
        &xmss::Signature::from_bytes(&proof)
    ));
    // `pq_data` is the key, then the VRF root; the calldata has no target and no threshold
    // unless the query names them.
    let pq_data = [
        bytes(&installed[0]["public_key"]),
        bytes(&installed[0]["vrf_root"]),
    ]
    .concat();
    assert_eq!(bytes(&registered["pq_data"]), pq_data);
    let calldata = |target: [u8; 48], threshold: [u8; 2]| {
        [&[0xb1; 48][..], &pq_data, &target, &threshold, &proof].concat()
    };
    assert_eq!(bytes(&registered["calldata"]), calldata([0; 48], [0; 2]));
    let target = format!(
        "{registration}?target_pubkey=0x{}&sweep_threshold=258",
        "c2".repeat(48)
    );
    let (_, again) = network.get(3, &target);
    assert_eq!(bytes(&again["calldata"]), calldata([0xc2; 48], [2, 1]));
    assert_eq!(network.get(0, &status).1["leaves_remaining"], 125);

    // Every node makes the validator's RANDAO reveal alone: the same proof, under the root of
    // the ceremony. The tree of this test has 2^10 slots.
    let proofs: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, &format!("/pq/vrf/{CEREMONY}/700")).1)
        .collect();
    assert!(proofs.windows(2).all(|pair| pair[0] == pair[1]));
    let bytes = |hex: &Value| -> eth_dvt_signer::pq::vrf::Node {
        let hex = hex.as_str().unwrap().trim_start_matches("0x");
        hex::decode(hex).unwrap().try_into().unwrap()
    };
    let proof = proofs[0]["proof"].as_array().unwrap();
    let proof: Vec<_> = proof.iter().map(bytes).collect();
    let root = bytes(&installed[0]["vrf_root"]);
    assert!(eth_dvt_signer::pq::vrf::verify(&root, 700, &proof));
    assert_eq!(network.get(0, &format!("/pq/vrf/{CEREMONY}/1024")).0, 404);
}

/// A node without an anchor takes part in no leanXMSS ceremony: without one, f + 1 nodes could
/// open two messages at one leaf and forge (`pq::signing`). No node installs the key.
#[test]
fn a_node_without_an_anchor_makes_no_leanxmss_key() {
    const CEREMONY: &str = "approved.pq-no-anchor";
    let network = TestNetwork::start_with(NODES, |_| {
        vec![("ETH_MPC_SIGNER_PQ_WITHOUT_ANCHOR".into(), "0".into())]
    });
    network.wait_for_ready(&network.all());
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let request = json!({
        "ceremony_id": CEREMONY,
        "participants": identities,
        "dealer": identities[1],
        "log_leaves": 4,
        "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
        "vrf_depth": 10,
    });
    assert_eq!(network.approved(0, "pq-start", request).0, 202);
    network.wait_until("every node refuses the ceremony", || {
        let mut nodes = network.all().into_iter();
        nodes.all(|node| network.count(node, "a leanXMSS key needs the anchor") > 0)
    });
    let status = format!("/pq/status/{CEREMONY}");
    for node in network.all() {
        assert_eq!(network.get(node, &status).1["installed"], false);
    }
}

/// The approvers start the ceremony `ceremony` of a key of `2^log_leaves` leaves that node 1
/// deals, and every node installs it: the key as a validator key (48 bytes of 0x-hex) and as
/// leanXMSS has it.
pub(crate) fn install(
    network: &TestNetwork,
    ceremony: &str,
    log_leaves: u8,
) -> (String, eth_dvt_signer::pq::xmss::PublicKey) {
    install_from(network, ceremony, 1, log_leaves)
}

/// [`install`] with the node `dealer` as the dealer.
pub(crate) fn install_from(
    network: &TestNetwork,
    ceremony: &str,
    dealer: usize,
    log_leaves: u8,
) -> (String, eth_dvt_signer::pq::xmss::PublicKey) {
    let key = (dealer, log_leaves, Some(10));
    install_within(network, ceremony, key, crate::harness::DEADLINE)
}

/// [`install_from`] with a VRF tree of `2^depth` slots, or without a depth the validator's
/// whole tree, which every node builds for tens of minutes: hence `limit` for the ceremony.
pub(crate) fn install_within(
    network: &TestNetwork,
    ceremony: &str,
    (dealer, log_leaves, vrf_depth): (usize, u8, Option<u8>),
    limit: std::time::Duration,
) -> (String, eth_dvt_signer::pq::xmss::PublicKey) {
    use eth_dvt_signer::pq::xmss;
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let mut request = json!({
        "ceremony_id": ceremony,
        "participants": identities,
        "dealer": identities[dealer],
        "log_leaves": log_leaves,
        "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
    });
    if let Some(depth) = vrf_depth {
        request["vrf_depth"] = json!(depth);
    }
    let status = format!("/pq/status/{ceremony}");
    assert_eq!(network.approved(0, "pq-start", request).0, 202);
    // A node that builds a whole tree is busy on every core: it may answer late.
    let installed = |node| {
        let answer = network.try_call(node, "GET", &status, None);
        answer.is_ok_and(|(_, status)| status["installed"] == true)
    };
    let (start, long) = (std::time::Instant::now(), limit > crate::harness::DEADLINE);
    while !network.all().into_iter().all(installed) {
        if start.elapsed() > limit {
            network.fail("timed out waiting for every node to install the leanXMSS key");
        }
        let pause = if long { 2000 } else { 100 };
        std::thread::sleep(std::time::Duration::from_millis(pause));
    }
    let public = network.get(0, &status).1["public_key"].clone();
    let public = public
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string();
    let key = format!("0x{}{public}", "00".repeat(8));
    let public: [u8; xmss::PUBLIC_KEY_LEN] = hex::decode(&public).unwrap().try_into().unwrap();
    (key, xmss::PublicKey::from_bytes(&public))
}

/// The signature of `body`'s duty, whose signing root is `root`, through node `via`: checked
/// against the leanXMSS key.
pub(crate) fn signed(
    network: &TestNetwork,
    via: usize,
    (key, public): (&str, &eth_dvt_signer::pq::xmss::PublicKey),
    body: &Value,
    root: [u8; 32],
) -> eth_dvt_signer::pq::xmss::Signature {
    use eth_dvt_signer::pq::{state::message_of_root, xmss};
    let (code, answer) = network.eth2_sign(via, key, body);
    assert_eq!(code, 200, "node {via}: {answer}");
    let hex = answer["signature"].as_str().unwrap();
    let bytes = hex::decode(hex.trim_start_matches("0x")).unwrap();
    let bytes: [u8; xmss::SIGNATURE_LEN] = bytes.try_into().unwrap();
    let signature = xmss::Signature::from_bytes(&bytes);
    let message = message_of_root(&root);
    assert!(xmss::verify(public, &message, &signature), "{answer}");
    signature
}

/// One keyholder's clock is a minute behind: a vote of the current epoch is ahead of it. The
/// other three sign; that one checks the duty against its own clock and opens no leaf.
#[test]
fn a_keyholder_whose_clock_is_behind_opens_no_leaf_for_a_duty_ahead_of_it() {
    use crate::eth2::{activate_everywhere, attestation, signing_root};
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let offset = std::env::temp_dir().join(format!(
        "eth-mpc-signer-pq-clock-{}-{}",
        std::process::id(),
        now().unwrap().as_nanos()
    ));
    std::fs::write(&offset, "0").unwrap();
    let path = offset.display().to_string();
    let network = TestNetwork::start_with_args(NODES, Vec::new(), move |node| {
        let clock = ("ETH_MPC_SIGNER_CLOCK_OFFSET_FILE".into(), path.clone());
        if node == 3 { vec![clock] } else { Vec::new() }
    });
    network.wait_for_ready(&network.all());
    let (key, public) = install(&network, "approved.pq-clock", 3);
    activate_everywhere(&network, 0, &key);

    std::fs::write(&offset, "-60").unwrap();
    let epoch = now().unwrap().as_secs() / 32;
    let vote = attestation(epoch - 1, epoch, 1);
    signed(&network, 0, (&key, &public), &vote, signing_root(&vote));
    network.wait_until("node 3 refuses the vote by its own clock", || {
        network.count(3, "not signing a duty beyond this node's horizon") > 0
            && network.count(3, "not opening the leaf") > 0
    });
    for node in 0..3 {
        assert_eq!(
            network.count(node, "not opening the leaf"),
            0,
            "node {node}"
        );
    }
    let _ = std::fs::remove_file(&offset);
}

/// The key of an installed ceremony is a validator key, named by 48 bytes as a deposit names it.
/// Once the approvers activate it, a validator client's requests for it are authorized under
/// the slashing protection of any key and signed by its keyholders, each at a leaf of its own.
#[test]
fn a_leanxmss_validator_signs_duties_through_the_web3signer_endpoint() {
    use crate::eth2::{
        activate, activate_everywhere, attestation, block, fixture, hex32, refused, sign,
        signing_root, with_root,
    };
    const CEREMONY: &str = "approved.pq-duties";
    let network = TestNetwork::start(NODES);
    network.wait_for_ready(&network.all());
    // Eight leaves: the check of the key takes one.
    let (key, public) = install(&network, CEREMONY, 3);
    let status = format!("/pq/status/{CEREMONY}");
    let signed =
        |via: usize, body: &Value| signed(&network, via, (&key, &public), body, signing_root(body));

    // Before its activation the key signs nothing.
    let vote = attestation(2, 5, 1);
    assert_eq!(sign(&network, 1, &key, &vote).0, 404);
    assert_eq!(network.get(1, &format!("/pq/vrf/{key}/700")).0, 404);
    activate_everywhere(&network, 0, &key);

    // An attestation, at the first leaf after the check. Another node gives the same signature.
    let first = signed(1, &vote);
    assert_eq!(first.leaf, 1);
    assert_eq!(signed(3, &vote).to_bytes(), first.to_bytes());
    // The slashing rules of any validator key.
    refused(&network, 2, &key, &attestation(2, 5, 2), "double_vote");
    refused(&network, 0, &key, &attestation(1, 6, 1), "surrounds_signed");
    assert_eq!(signed(0, &block(10, 1)).leaf, 2);
    refused(&network, 3, &key, &block(10, 2), "double_proposal");
    // The key signs for the chain it was activated for and no other, as any validator key:
    // a key of a test network signs nothing of mainnet. Its activation cannot be changed.
    let mut other_chain = attestation(7, 8, 1);
    other_chain["fork_info"]["genesis_validators_root"] = json!(hex32(0x42));
    refused(&network, 1, &key, &with_root(other_chain), "other_chain");
    let (code, answer) = activate(&network, 3, &key, &hex32(0x42));
    assert_eq!(code, 409, "{answer}");
    assert_eq!(answer["refusal"]["reason"], "other_chain", "{answer}");
    // A leanXMSS validator has no RANDAO signature: its reveal is the VRF proof.
    let randao = fixture("randao_reveal.json");
    refused(&network, 2, &key, &randao, "not_a_lean_xmss_duty");
    // A validator client asks for it by the key it knows; not for a slot far ahead.
    let reveal =
        |validator: &str, slot: u64| network.get(2, &format!("/pq/vrf/{validator}/{slot}"));
    assert_eq!(reveal(&key, 700), reveal(CEREMONY, 700));
    assert_eq!(reveal(&key, 700).0, 200);
    assert_eq!(reveal(&key, u64::from(u32::MAX)).0, 412);
    assert_eq!(reveal(&format!("0x{}", "00".repeat(48)), 700).0, 404);
    // Two leaves went to duties; a refused duty takes none.
    assert_eq!(network.get(2, &status).1["leaves_remaining"], 5);

    // A node that restarts has the validator, its history and its leaves again.
    network.restart_node(2);
    network.wait_for_ready(&[2]);
    assert_eq!(signed(2, &vote).to_bytes(), first.to_bytes());
    refused(&network, 2, &key, &block(10, 2), "double_proposal");
    assert_eq!(signed(2, &block(11, 1)).leaf, 3);
}

/// A keyholder checks a leanXMSS duty itself before it opens the leaf, as it does before a BLS
/// partial. Here its restart floor: consensus authorizes a block of a slot from before the
/// nodes started, and no node opens a leaf for it.
#[test]
fn a_keyholder_checks_a_leanxmss_duty_itself_before_it_opens_a_leaf() {
    use crate::eth2::{activate_everywhere, block, sign};
    const CEREMONY: &str = "approved.pq-floor";
    let slot = || {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        now.unwrap().as_secs()
    };
    let before = slot() - 10;
    let floor = |_| vec![("ETH_MPC_SIGNER_NO_RESTART_FLOOR".into(), "0".into())];
    let network = TestNetwork::start_with_args(NODES, Vec::new(), floor);
    network.wait_for_ready(&network.all());
    let (key, _) = install(&network, CEREMONY, 3);
    activate_everywhere(&network, 0, &key);
    let status = format!("/pq/status/{CEREMONY}");

    // A block of the current slot is above every node's floor.
    let (code, answer) = sign(&network, 1, &key, &block(slot(), 1));
    assert_eq!(code, 200, "{answer}");
    assert_eq!(network.get(1, &status).1["leaves_remaining"], 6);

    // One of a slot before the start: authorized, given a leaf, and not signed.
    let (code, answer) = sign(&network, 2, &key, &block(before, 1));
    assert_eq!(code, 503, "{answer}");
    assert_eq!(network.get(2, &status).1["leaves_remaining"], 5);
    let refused = |pattern: &str| -> usize {
        let nodes = network.all().into_iter();
        nodes.map(|node| network.count(node, pattern)).sum()
    };
    assert!(refused("at or below this process's restart floor") >= 2);
    assert!(refused("not opening the leaf") >= 2);
}

/// Nodes 0 to 2 are sealed (the fake `gcp-tdx` platform), node 3 is plain, and every node has the
/// policy of the nodes' image for a dealer (`--pq-dealer-policy`). A sealed dealer attests its
/// manifest and every node takes its share; from a plain dealer no other node takes one.
#[test]
fn a_node_with_a_policy_takes_a_share_only_from_an_attested_dealer() {
    let (network, gcp, _operator, _statements) = crate::tee::network_with(|id| id < 3, |_| vec![]);
    let file = |name: &str, contents: String| {
        let path = network.dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.display().to_string()
    };
    let flags = [
        "--pq-dealer-policy".to_string(),
        file(
            "pq-policy.json",
            serde_json::to_string(&gcp.policy()).unwrap(),
        ),
        "--pq-dealer-jwks".to_string(),
        file("pq-jwks.json", serde_json::to_string(&gcp.jwks()).unwrap()),
    ];
    for node in network.all() {
        network.restart_node_with_more_args(node, &flags);
    }
    network.wait_for_ready(&network.all());
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let start = |ceremony: &str, dealer: usize| {
        let request = json!({
            "ceremony_id": ceremony,
            "participants": identities,
            "dealer": identities[dealer],
            "log_leaves": 1,
            "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
            "vrf_depth": 10,
        });
        let (code, body) = network.approved(0, "pq-start", request);
        assert_eq!(code, 202, "{body}");
        format!("/pq/status/{ceremony}")
    };

    let attested = start("approved.pq-sealed-dealer", 2);
    network.wait_until("every node takes the sealed dealer's share", || {
        network
            .all()
            .into_iter()
            .all(|node| network.get(node, &attested).1["installed"] == true)
    });

    let plain = start("approved.pq-plain-dealer", 3);
    network.wait_until("the other nodes refuse the plain dealer", || {
        (0..3).all(|node| network.count(node, "the dealer is not a sealed node") > 0)
    });
    // Only the dealer acknowledges its own manifest, and the key is not installed.
    let ready = || network.get(0, &plain).1["ready"].clone();
    network.wait_until("the dealer acknowledges", || {
        ready() != json!([false, false, false, false])
    });
    let acknowledged = ready()
        .as_array()
        .unwrap()
        .iter()
        .filter(|ready| **ready == true)
        .count();
    assert_eq!(acknowledged, 1);
    assert_eq!(network.get(0, &plain).1["installed"], false);
}

/// Every node is sealed on a fake SEV-SNP chip. The dealer attests its manifest with a report
/// whose `REPORT_DATA` binds its keys and the manifest's digest, and nodes without a policy take
/// their shares. Nodes with an SEV-SNP policy check the report and refuse it: a fake chip's
/// report is not signed by the VCEK (as `mpc-admin attest` refuses these nodes in TEE-7). A real
/// chip's report is for real hardware to show.
#[test]
fn a_dealer_on_sev_snp_attests_its_manifest_in_report_data() {
    use eth_dvt_signer::attestation::{Statement, snp};
    const DEALER: usize = 2;
    let (network, _gcp, _operator, statements) = crate::tee::network_with_vault(
        |_, id| crate::tee::snp_vault_args(id as u8 + 1),
        |_| Vec::new(),
    );
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let start = |ceremony: &str| {
        let request = json!({
            "ceremony_id": ceremony,
            "participants": identities,
            "dealer": identities[DEALER],
            "log_leaves": 1,
            "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
            "vrf_depth": 6,
        });
        let (code, body) = network.approved(0, "pq-start", request);
        assert_eq!(code, 202, "{body}");
        format!("/pq/status/{ceremony}")
    };

    let status = start("approved.pq-snp");
    network.wait_until("every node takes the SEV-SNP dealer's share", || {
        network
            .all()
            .into_iter()
            .all(|node| network.get(node, &status).1["installed"] == true)
    });
    // The dealer's statement, as it keeps and serves it: the one small file of its data that
    // answers the manifest's digest.
    let digest = network.get(0, &status).1["manifest_digest"].clone();
    let digest = digest.as_str().unwrap().to_string();
    let mut files = vec![network.data_dir(DEALER)];
    let mut found = None;
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else if std::fs::metadata(&path).unwrap().len() < 1 << 20 {
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            if let (true, Some(from), Some(to)) = (
                text.contains(&digest),
                text.find("{\"index\""),
                text.rfind('}'),
            ) {
                found = serde_json::from_str::<Statement>(&text[from..=to]).ok();
            }
        }
    }
    let statement = found.expect("the dealer's statement of the manifest");
    let evidence = statement.evidence.expect("evidence");
    assert_eq!(
        (evidence.platform.as_str(), &evidence.nonce),
        ("sev-snp", &digest)
    );
    assert_eq!(statement.keys, statements[DEALER].keys);
    let nonce = hex::decode(&digest[2..]).unwrap();
    let (report, vcek) = snp::decode(&evidence).unwrap();
    assert!(vcek.is_some(), "the VCEK is attached");
    assert_eq!(
        report.report_data(),
        snp::report_data(&statement.keys, &nonce, &[0; 32])
    );

    // With an SEV-SNP policy, nodes 0 and 1 check the next dealer's report and refuse it.
    let policy = json!({
        "platform": "sev-snp",
        "products": ["Milan"],
        "measurements": ["5e".repeat(48)],
        "min_tcb": {"boot_loader": 0, "tee": 0, "snp": 0, "microcode": 0},
    });
    let path = network.dir.join("pq-snp-policy.json");
    std::fs::write(&path, policy.to_string()).unwrap();
    let flags = ["--pq-dealer-policy".to_string(), path.display().to_string()];
    for node in [0, 1] {
        network.restart_node_with_more_args(node, &flags);
    }
    network.wait_for_ready(&network.all());
    let checked = start("approved.pq-snp-checked");
    network.wait_until("nodes 0 and 1 refuse the fake chip's report", || {
        [0, 1]
            .into_iter()
            .all(|node| network.count(node, "error=the dealer's attestation: ") > 0)
    });
    assert_eq!(network.get(0, &checked).1["installed"], false);
}

/// One cluster on two platforms: nodes 0 and 1 are sealed on fake SEV-SNP chips, nodes 2 and 3 on
/// the fake `gcp-tdx` platform. A dealer on `gcp-tdx` attests its manifest, and the SEV-SNP
/// nodes check Google's attestation of it as the others do. The key signs duties through a
/// node of either platform, a BLS key of the same nodes signs too, and a node of each platform
/// reopens its vault after a restart. An operator needs a policy for each platform.
///
/// With real chips the nodes could carry the dealer policy of either platform. Here a fake
/// chip's report is not signed by a VCEK, so only the `gcp-tdx` dealer passes.
#[test]
fn a_cluster_on_two_platforms_makes_a_leanxmss_key_and_signs_with_it() {
    use crate::eth2::{activate_everywhere, attestation, block, signing_root};
    use crate::tee::{ADMIN, run, snp_vault_args, text};
    const SNP: [usize; 2] = [0, 1];
    let (network, gcp, operator, statements) = crate::tee::network_with_vault(
        |gcp, id| {
            if SNP.contains(&id) {
                snp_vault_args(id as u8 + 1)
            } else {
                gcp.vault_args(id)
            }
        },
        |_| Vec::new(),
    );
    for (id, statement) in statements.iter().enumerate() {
        let platform = if SNP.contains(&id) {
            "sev-snp"
        } else {
            "gcp-tdx"
        };
        let evidence = statement.evidence.as_ref().expect("a sealed node");
        assert_eq!(evidence.platform, platform, "node {id}");
    }

    // The operator's check: the `gcp-tdx` policy verifies the two `gcp-tdx` nodes and tells
    // the other two apart by their platform.
    let file = |name: &str, contents: String| {
        let path = network.dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.display().to_string()
    };
    let policy = file(
        "gcp-policy.json",
        serde_json::to_string(&gcp.policy()).unwrap(),
    );
    let jwks = file("gcp-jwks.json", serde_json::to_string(&gcp.jwks()).unwrap());
    let nodes: Vec<_> = network
        .all()
        .into_iter()
        .map(|id| format!("https://{}", network.https_addr(id)))
        .collect();
    let attest = [
        "--nodes".to_string(),
        nodes.join(","),
        "--tls-cert".into(),
        operator.cert_path.display().to_string(),
        "--tls-key".into(),
        operator.key_path.display().to_string(),
        "attest".into(),
        "--policy".into(),
        policy.clone(),
        "--jwks".into(),
        jwks.clone(),
    ];
    let output = run(ADMIN, &attest);
    assert!(!output.status.success(), "{}", text(&output));
    assert_eq!(
        text(&output).matches(" attested (gcp-tdx").count(),
        2,
        "{}",
        text(&output)
    );
    let other = "the evidence is sev-snp's, the policy gcp-tdx's";
    assert_eq!(text(&output).matches(other).count(), 2, "{}", text(&output));

    // Every node, of either platform, takes a share only from a dealer that Google attests.
    let flags = [
        "--pq-dealer-policy".to_string(),
        policy,
        "--pq-dealer-jwks".to_string(),
        jwks,
    ];
    for node in network.all() {
        network.restart_node_with_more_args(node, &flags);
    }
    network.wait_for_ready(&network.all());
    let (key, public) = install_from(&network, "approved.pq-two-platforms", 2, 3);
    for node in [0, 1, 3] {
        let checked = network.count(node, "the dealer's attestation of the manifest verifies");
        assert!(checked > 0, "node {node}");
    }

    // The key signs a validator's duties, whichever platform the coordinator is on.
    activate_everywhere(&network, 0, &key);
    let vote = attestation(2, 5, 1);
    let through_snp = signed(&network, 0, (&key, &public), &vote, signing_root(&vote));
    let through_tdx = signed(&network, 3, (&key, &public), &vote, signing_root(&vote));
    assert_eq!(through_snp.to_bytes(), through_tdx.to_bytes());
    // And a BLS key of the same nodes.
    let bls = crate::tee::validator(&network);
    crate::eth2::signed(&network, 1, &bls, &attestation(2, 5, 1));

    // A node of each platform restarts: its vault opens, and it signs with the others.
    for node in [1, 2] {
        network.restart_node(node);
    }
    network.wait_for_ready(&network.all());
    let next = block(10, 1);
    assert_eq!(
        signed(&network, 1, (&key, &public), &next, signing_root(&next)).leaf,
        2
    );
    crate::eth2::signed(&network, 2, &bls, &block(10, 1));

    // A dealer on a fake SEV-SNP chip: the `gcp-tdx` policy is not its platform's, and no
    // other node takes a share.
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let request = json!({
        "ceremony_id": "approved.pq-snp-dealer",
        "participants": identities,
        "dealer": identities[0],
        "log_leaves": 1,
        "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
        "vrf_depth": 10,
    });
    assert_eq!(network.approved(0, "pq-start", request).0, 202);
    network.wait_until("the other nodes refuse the SEV-SNP dealer", || {
        (1..NODES).all(|node| network.count(node, other) > 0)
    });
    assert_eq!(
        network.get(0, "/pq/status/approved.pq-snp-dealer").1["installed"],
        false
    );
}

/// A measurement, not a check: BLS attestation signing on the same four processes before a
/// leanXMSS ceremony, while the dealer makes the key, and while the keyholders fetch `cpk`.
/// Every node is pinned to its own CPUs (`taskset`, Linux), the dealer to six of twelve, so the
/// dealer's key generation takes CPU from the dealer only. One request every 100 ms, in turn
/// through the dealer and through another node.
///
/// ```sh
/// cargo test --release --features test-hooks,pq --test e2e signing_while_a_leanxmss_key_is_made -- --ignored --nocapture
/// ```
/// `PQ_LOAD_LOG_LEAVES` (default 18) sets the key's size.
#[test]
#[ignore = "a measurement: tens of minutes, 4 GB of disk, 12 CPUs"]
fn signing_while_a_leanxmss_key_is_made() {
    use std::time::{Duration, Instant};
    const DEALER: usize = 2;
    const CPUS: [&str; NODES] = ["6,7", "8,9", "0-5", "10,11"];
    const BEFORE: Duration = Duration::from_secs(60);
    let log_leaves: u8 = std::env::var("PQ_LOAD_LOG_LEAVES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(18);

    let (network, key) = crate::eth2::validator_network();
    for node in network.all() {
        let pid = network.pid(node).unwrap().to_string();
        let pinned = std::process::Command::new("taskset")
            .args(["-a", "-cp", CPUS[node], &pid])
            .output()
            .unwrap();
        assert!(pinned.status.success(), "taskset: {pinned:?}");
    }
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();
    let status = format!("/pq/status/{CEREMONY}");

    // (phase, the node asked, milliseconds, signed, seconds into the phase)
    let mut samples: Vec<(&str, usize, f64, bool, f64)> = Vec::new();
    let mut phase = "before";
    let (start, mut since) = (Instant::now(), Instant::now());
    let mut phases = Vec::new();
    for target in 1u64.. {
        if phase == "before" && start.elapsed() > BEFORE {
            let request = json!({
                "ceremony_id": CEREMONY,
                "participants": identities,
                "dealer": identities[DEALER],
                "log_leaves": log_leaves,
                "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
                "vrf_depth": 10,
            });
            let (code, body) = network.approved(0, "pq-start", request);
            assert_eq!(code, 202, "{body}");
            phases.push((phase, since.elapsed()));
            (phase, since) = ("key generation", Instant::now());
        } else if phase != "before" && target % 10 == 0 {
            let seen: Vec<Value> = network
                .all()
                .into_iter()
                .map(|node| network.get(node, &status).1)
                .collect();
            let next = if seen.iter().all(|ceremony| ceremony["installed"] == true) {
                "done"
            } else if seen
                .iter()
                .any(|ceremony| !ceremony["manifest_digest"].is_null())
            {
                "transfer"
            } else {
                phase
            };
            if next != phase {
                phases.push((phase, since.elapsed()));
                (phase, since) = (next, Instant::now());
            }
            if phase == "done" {
                break;
            }
        }
        let via = if target % 2 == 0 { DEALER } else { 0 };
        let request = crate::eth2::attestation(target - 1, target, 1);
        let sent = Instant::now();
        let (code, _) = network.eth2_sign(via, &key, &request);
        let elapsed = sent.elapsed();
        let at = since.elapsed().as_secs_f64();
        samples.push((phase, via, elapsed.as_secs_f64() * 1000.0, code == 200, at));
        std::thread::sleep(Duration::from_millis(100).saturating_sub(elapsed));
    }

    println!(
        "\n4 processes on loopback, one machine, release build; 3 of 4, 2^{log_leaves} leaves"
    );
    println!("  phase            seconds  via       n  failed      p50      p95      p99      max");
    for (phase, lasted) in phases {
        for (name, via) in [("dealer", DEALER), ("other", 0)] {
            let of_phase = samples
                .iter()
                .filter(|sample| (sample.0, sample.1) == (phase, via));
            let failed = of_phase.clone().filter(|sample| !sample.3).count();
            let mut times: Vec<f64> = of_phase.map(|sample| sample.2).collect();
            if times.is_empty() {
                continue;
            }
            times.sort_by(f64::total_cmp);
            let pick = |p: usize| times[(times.len() * p / 100).min(times.len() - 1)];
            println!(
                "  {phase:<15} {:>8.0}  {name:<6} {:>4} {failed:>7} {:>8.1} {:>8.1} {:>8.1} {:>8.1}",
                lasted.as_secs_f64(),
                times.len(),
                pick(50),
                pick(95),
                pick(99),
                times[times.len() - 1],
            );
        }
    }

    // The slow requests, each with its coordinator's own timings: the n-th request signed through
    // a node is the n-th `signed validator duty` line of its log.
    for via in [DEALER, 0] {
        let log = network.log(via);
        let mut lines = log
            .lines()
            .filter(|line| line.contains("signed validator duty"));
        for sample in samples.iter().filter(|sample| sample.1 == via && sample.3) {
            let line = lines.next().unwrap_or("no log line");
            if sample.2 > 1000.0 {
                let timings: Vec<&str> = line
                    .split_whitespace()
                    .filter(|field| field.contains("_ms="))
                    .collect();
                println!(
                    "  slow: {} at {:.1} s, via node {via}, {:.0} ms: {}",
                    sample.0,
                    sample.4,
                    sample.2,
                    timings.join(" ")
                );
            }
        }
    }
}

/// A measurement, not a check: how fast four processes on one machine sign a leanXMSS
/// validator's duties. One request at a time through each node in turn; the first request
/// through a node that has just restarted; then bursts of requests at once, as the attestations
/// of many validators in one slot arrive (here: votes of one key for different epochs, so every
/// keyholder's record of openings is one file).
///
/// ```sh
/// cargo test --release --features test-hooks,pq --test e2e leanxmss_signing_capacity -- --ignored --nocapture
/// ```
#[test]
#[ignore = "a measurement: a release build, minutes"]
fn leanxmss_signing_capacity() {
    use std::time::Instant;
    const CEREMONY: &str = "approved.pq-capacity";
    /// The attestation deadline of a 12-second slot.
    const DEADLINE_MS: f64 = 4000.0;
    let network = TestNetwork::start(NODES);
    network.wait_for_ready(&network.all());
    let (key, _) = install(&network, CEREMONY, 12);
    crate::eth2::activate_everywhere(&network, 0, &key);

    let mut target = 1u64;
    let mut vote = || {
        target += 1;
        crate::eth2::attestation(target - 1, target, 1)
    };
    // Milliseconds until the answer, and whether it is a signature.
    let time = |via: usize, body: &Value| {
        let sent = Instant::now();
        let (code, answer) = network.eth2_sign(via, &key, body);
        if code != 200 {
            println!("  not signed through node {via}: {code} {answer}");
        }
        (sent.elapsed().as_secs_f64() * 1000.0, code == 200)
    };
    let report = |what: &str, mut times: Vec<f64>, signed: usize, wall: f64| {
        times.sort_by(f64::total_cmp);
        let pick = |p: usize| times[(times.len() * p / 100).min(times.len() - 1)];
        let in_time = times.iter().filter(|ms| **ms <= DEADLINE_MS).count();
        println!(
            "  {what:<22} n {:>4}  signed {signed:>4}  within 4 s {in_time:>4}  p50 {:>7.0}  p95 {:>7.0}  max {:>7.0}  all in {wall:>7.0} ms",
            times.len(),
            pick(50),
            pick(95),
            times[times.len() - 1],
        );
    };

    println!("\n4 processes on loopback, one machine, release build; 3 of 4, 2^12 leaves");
    let started = Instant::now();
    let one: Vec<(f64, bool)> = (0..40).map(|at| time(at % NODES, &vote())).collect();
    let signed = one.iter().filter(|sample| sample.1).count();
    let wall = started.elapsed().as_secs_f64() * 1000.0;
    report(
        "one at a time",
        one.iter().map(|sample| sample.0).collect(),
        signed,
        wall,
    );

    network.restart_node(3);
    network.wait_for_ready(&[3]);
    let (first, signed) = time(3, &vote());
    report(
        "first after a restart",
        vec![first],
        usize::from(signed),
        first,
    );

    for burst in [10, 30, 100] {
        let bodies: Vec<Value> = (0..burst).map(|_| vote()).collect();
        let time = &time;
        let started = Instant::now();
        let samples: Vec<(f64, bool)> = std::thread::scope(|scope| {
            let requests: Vec<_> = bodies
                .iter()
                .enumerate()
                .map(|(at, body)| scope.spawn(move || time(at % NODES, body)))
                .collect();
            let answers = requests.into_iter().map(|request| request.join().unwrap());
            answers.collect()
        });
        let signed = samples.iter().filter(|sample| sample.1).count();
        let wall = started.elapsed().as_secs_f64() * 1000.0;
        let times = samples.iter().map(|sample| sample.0).collect();
        report(&format!("{burst} at once"), times, signed, wall);
    }

    // Where a session's time goes, from the coordinators' logs.
    for node in network.all() {
        let log = network.log(node);
        let found: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("randomizer found") || line.contains("leaf opened"))
            .collect();
        for line in found.iter().rev().take(3) {
            let fields: Vec<&str> = line
                .split_whitespace()
                .filter(|field| field.contains('=') && !field.starts_with("answer"))
                .collect();
            println!("  node {node}: {}", fields.join(" "));
        }
    }
}

/// A measurement, not a check: many leanXMSS validators at once, as the attestations of one slot
/// come from different validators. `PQ_KEYS` keys (default 30) of 2^5 leaves are made by
/// ceremonies started together, the dealers in turn; then bursts of `PQ_BURSTS` attestations
/// (default 10,20,30), each by another key, each burst at a new target. Prints the time to make
/// the keys and each burst's latencies.
///
/// ```sh
/// PQ_KEYS=30 PQ_BURSTS=10,20,30 cargo test --release --features test-hooks,pq --test e2e \
///   leanxmss_capacity_of_many_keys -- --ignored --nocapture
/// ```
#[test]
#[ignore = "a measurement: a release build, minutes"]
fn leanxmss_capacity_of_many_keys() {
    use std::time::Instant;
    const DEADLINE_MS: f64 = 4000.0;
    let count = |name: &str, default: &str| -> Vec<usize> {
        let value = std::env::var(name).unwrap_or_else(|_| default.into());
        value
            .split(',')
            .map(|n| n.trim().parse().unwrap())
            .collect()
    };
    let keys = count("PQ_KEYS", "30")[0];
    let bursts = count("PQ_BURSTS", "10,20,30");
    assert!(
        bursts.iter().all(|burst| *burst <= keys),
        "a burst larger than PQ_KEYS"
    );
    let network = TestNetwork::start(NODES);
    network.wait_for_ready(&network.all());
    let identities: Vec<Value> = network
        .all()
        .into_iter()
        .map(|node| network.get(node, "/identity").1["identity"].clone())
        .collect();

    let started = Instant::now();
    let ceremonies: Vec<String> = (0..keys).map(|k| format!("approved.pq-load-{k}")).collect();
    for (k, ceremony) in ceremonies.iter().enumerate() {
        let request = json!({
            "ceremony_id": ceremony,
            "participants": identities,
            "dealer": identities[k % NODES],
            "log_leaves": 5,
            "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
            "vrf_depth": 10,
        });
        assert_eq!(network.approved(0, "pq-start", request).0, 202);
        // The next approval's nonce comes from the committed state: this one applied first.
        let status = format!("/pq/status/{ceremony}");
        network.wait_until("the ceremony starts", || network.get(0, &status).0 == 200);
    }
    let installed = |ceremony: &str| {
        let status = format!("/pq/status/{ceremony}");
        network
            .all()
            .into_iter()
            .all(|node| network.get(node, &status).1["installed"] == true)
    };
    for ceremony in &ceremonies {
        network.wait_until("every node installs the key", || installed(ceremony));
    }
    let made = started.elapsed().as_secs_f64();
    let validators: Vec<String> = ceremonies
        .iter()
        .map(|ceremony| {
            let status = network.get(0, &format!("/pq/status/{ceremony}")).1;
            let public = status["public_key"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x");
            format!("0x{}{public}", "00".repeat(8))
        })
        .collect();
    let started = Instant::now();
    for validator in &validators {
        crate::eth2::activate_everywhere(&network, 0, validator);
    }
    let activated = started.elapsed().as_secs_f64();
    println!(
        "\n4 processes on loopback, one machine, release build; 3 of 4; {keys} keys of 2^5 leaves"
    );
    println!(
        "  made in {made:.0} s ({:.1} s a key), activated in {activated:.0} s",
        made / keys as f64
    );

    for (at, burst) in bursts.iter().enumerate() {
        let target = at as u64 + 2;
        let bodies: Vec<Value> = (0..*burst)
            .map(|_| crate::eth2::attestation(target - 1, target, 1))
            .collect();
        let started = Instant::now();
        let samples: Vec<(f64, bool)> = std::thread::scope(|scope| {
            let requests: Vec<_> = bodies
                .iter()
                .zip(&validators)
                .enumerate()
                .map(|(i, (body, validator))| {
                    let network = &network;
                    scope.spawn(move || {
                        let sent = Instant::now();
                        let (code, answer) = network.eth2_sign(i % NODES, validator, body);
                        if code != 200 {
                            println!("  not signed: {code} {answer}");
                        }
                        (sent.elapsed().as_secs_f64() * 1000.0, code == 200)
                    })
                })
                .collect();
            requests
                .into_iter()
                .map(|request| request.join().unwrap())
                .collect()
        });
        let wall = started.elapsed().as_secs_f64() * 1000.0;
        let signed = samples.iter().filter(|sample| sample.1).count();
        let mut times: Vec<f64> = samples.iter().map(|sample| sample.0).collect();
        times.sort_by(f64::total_cmp);
        let pick = |p: usize| times[(times.len() * p / 100).min(times.len() - 1)];
        let in_time = times.iter().filter(|ms| **ms <= DEADLINE_MS).count();
        println!(
            "  {burst:>4} at once  signed {signed:>4}  within 4 s {in_time:>4}  p50 {:>6.0}  p95 {:>6.0}  max {:>6.0}  all in {wall:>6.0} ms",
            pick(50),
            pick(95),
            times[times.len() - 1],
        );
    }
}

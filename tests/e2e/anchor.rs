//! The WORM anchor (`anchor`, docs/anchor.md) on real processes, with a `file://` anchor outside
//! the nodes' data directories (a restore of the nodes' storage does not reach it), the restart
//! floor on, and duties of the test chain's current slots (1-second slots from the Unix epoch).
//!
//! - an_1: keyholders write records ahead of their partials; after a restart of every node the
//!   chain is confirmed at once and signing goes on, under the anchored marks.
//! - an_2: a whole-network rollback: every node signs nothing new and stops with exit status 77.
//! - an_3: one node rolled back: it is behind, catches up from its peers, is confirmed, never
//!   stops.
//! - an_4: one node's forged record (far above, another block): ignored by every node.
//! - an_5: the anchor unreachable at start: every node starts degraded and signs under the floor
//!   alone; once it answers, a catch-up record and the anchor is used again.
//! - an_6: after an_2, the approvers acknowledge the rollback (`mpc-admin anchor acknowledge`,
//!   `sign`): the nodes started with it continue in generation 1, and the anchored marks still
//!   refuse a vote surrounding the one signed before the rollback.
//!
//! Elsewhere: the records, the store and the rules in `tests/unit/anchor.rs`.

use crate::{
    eth2::{CHAIN, activation, attestation, block, sign, signed},
    harness::{NODES, TestNetwork, approver_keys, approvers_json},
};
use commonware_codec::Encode as _;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use eth_dvt_signer::anchor::{Marks, Record, SignedRecord};
use serde_json::{Value, json};
use std::{
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const ADMIN: &str = env!("CARGO_BIN_EXE_mpc-admin");

const VALIDATOR: &str = "validator-anchor";

/// The test chain's current slot.
fn slot() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn anchor_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "eth-mpc-signer-anchor-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

/// Four nodes with the restart floor and the anchor at `anchor` (heartbeats every 5 s), plus
/// `env`; an activated validator key.
fn start(anchor: &Path, env: Vec<(String, String)>) -> (TestNetwork, String) {
    let location = format!("file://{}", anchor.display());
    let network = TestNetwork::start_with_args(
        NODES,
        vec![
            "--anchor".into(),
            location,
            "--anchor-heartbeat-secs".into(),
            "5".into(),
        ],
        move |_| {
            let mut all = vec![(
                "ETH_MPC_SIGNER_NO_RESTART_FLOOR".to_string(),
                "0".to_string(),
            )];
            all.extend(env.iter().cloned());
            all
        },
    );
    // Ready, or degraded by the anchor alone (an_5).
    for node in network.all() {
        network.wait_until(&format!("node {node} ready"), || {
            network
                .try_call(node, "GET", "/ready", None)
                .is_ok_and(|(_, readiness)| {
                    let reasons = &readiness["reasons"];
                    *reasons == json!([]) || *reasons == json!(["anchor_unavailable"])
                })
        });
    }
    network.start_validator_dkg(0, VALIDATOR);
    let key = network.wait_for_dkg(VALIDATOR, &network.all());
    let (status, activated) = network.approved(
        0,
        "activate",
        json!({ "public_key": key, "genesis_validators_root": CHAIN }),
    );
    assert_eq!(status, 200, "{activated}");
    for node in network.all() {
        network.wait_until(&format!("activation on node {node}"), || {
            activation(&network, node, &key).is_some()
        });
    }
    (network, key)
}

fn anchor_of(network: &TestNetwork, node: usize) -> Value {
    network.get(node, "/status").1["anchor"].clone()
}

fn wait_state(network: &TestNetwork, nodes: &[usize], state: &str) {
    for node in nodes {
        network.wait_until(&format!("node {node}'s anchor {state}"), || {
            anchor_of(network, *node)["state"] == state
        });
    }
}

/// Wait for the start of an epoch after every restart floor of a node started before the call
/// (the floor is the slot 4 s after a node's start).
fn next_epoch(network: &TestNetwork) -> u64 {
    let next = (slot() + 5) / 32 + 1;
    network.wait_until(&format!("epoch {next} to start"), || slot() >= next * 32);
    next
}

fn restart_every_node(network: &TestNetwork) {
    for node in network.all() {
        network.stop_node(node);
    }
    for node in network.all() {
        network.restart_node(node);
    }
}

/// A block and an attestation of the current slot and epoch, signed; returns the block's slot
/// and the attestation's target.
fn sign_duties(network: &TestNetwork, key: &str) -> (u64, u64) {
    let target = next_epoch(network);
    let proposed = slot();
    signed(network, 0, key, &block(proposed, 1));
    signed(network, 1, key, &attestation(target - 1, target, 1));
    (proposed, target)
}

/// Records written ahead of the partials; a restart of every node is confirmed at once, the
/// anchored marks cover what was signed, and signing goes on.
#[test]
fn an_1_records_are_written_and_a_restart_is_confirmed() {
    let dir = anchor_dir("an1");
    let (network, key) = start(&dir, Vec::new());
    let (proposed, target) = sign_duties(&network, &key);
    network.wait_until(
        "three keyholders' records to cover the block and the attestation",
        || {
            network
                .all()
                .iter()
                .filter(|node| {
                    let marks = &anchor_of(&network, **node)["marks"];
                    marks["block_slot"] == json!(proposed) && marks["target"] == json!(target)
                })
                .count()
                >= 3
        },
    );

    restart_every_node(&network);
    network.wait_for_ready(&network.all());
    wait_state(&network, &network.all(), "confirmed");
    let anchored = anchor_of(&network, 2)["anchored"].clone();
    assert_eq!(anchored["block_slot"], json!(proposed), "{anchored}");
    assert_eq!(anchored["target"], json!(target), "{anchored}");
    // The next epoch's duties sign.
    sign_duties(&network, &key);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every node restored to storage from before a block and an attestation and restarted: none is
/// confirmed, none signs anything new (the conflicting block, a surround vote), and every one
/// stops with exit status 77 once the network finalizes below the anchored height.
#[test]
fn an_2_a_whole_network_rollback_stops_every_node() {
    let dir = anchor_dir("an2");
    let (network, key) = start(&dir, Vec::new());
    roll_back_everything(&network, &key);
    let _ = std::fs::remove_dir_all(&dir);
}

/// an_2's rollback: every node's storage from before a block and an attestation, restarted; every
/// node stops with exit status 77. Returns the attestation's target.
fn roll_back_everything(network: &TestNetwork, key: &str) -> u64 {
    for node in network.all() {
        network.stop_node(node);
        network.snapshot(node, &format!("before-{node}"));
    }
    for node in network.all() {
        network.restart_node(node);
    }
    network.wait_for_ready(&network.all());
    wait_state(network, &network.all(), "confirmed");
    let (proposed, target) = sign_duties(network, key);

    for node in network.all() {
        network.stop_node(node);
        network.restore(node, &format!("before-{node}"));
    }
    for node in network.all() {
        network.restart_node(node);
    }
    // Nothing new is signed while the network runs on the rolled-back chain: the conflicting
    // block, a vote surrounding the signed one (a node may have stopped already).
    // Of the current epoch: at least the signed vote's, which it surrounds or doubles.
    let surround = attestation(0, (slot() / 32).max(target), 2);
    for (via, body) in [(1, block(proposed, 2)), (2, surround)] {
        if let Some((status, answer)) = try_sign(network, via, key, &body) {
            assert_ne!(
                status, 200,
                "signed on a rolled-back network: {answer} for {body}"
            );
        }
    }
    for node in network.all() {
        let status = network.wait_exit(node);
        assert_eq!(status.code(), Some(77), "node {node}: {status:?}");
    }
    target
}

/// The approvers acknowledge the rollback that the anchor at `dir` shows (`mpc-admin anchor
/// acknowledge`, then two of them `sign`): the path of the signed document, in `files`.
fn acknowledge(dir: &Path, files: &Path, cluster: &str) -> String {
    let approvers = files.join("approvers.json");
    std::fs::write(&approvers, approvers_json()).unwrap();
    let location = format!("file://{}", dir.display());
    let path = |name: &str| files.join(name).display().to_string();
    let checked = admin(&[
        "anchor",
        "check",
        "--anchor",
        &location,
        "--cluster",
        cluster,
        "--approvers",
        &path("approvers.json"),
    ]);
    assert!(checked.contains("generation 0:"), "{checked}");
    admin(&[
        "anchor",
        "acknowledge",
        "--anchor",
        &location,
        "--cluster",
        cluster,
        "--approvers",
        &path("approvers.json"),
        "--output",
        &path("ack.json"),
    ]);
    let mut signed_by = path("ack.json");
    for (index, approver) in approver_keys().iter().take(2).enumerate() {
        let key_file = path(&format!("approver-{index}.key"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_file)
            .unwrap();
        writeln!(file, "0x{}", hex::encode(approver.encode())).unwrap();
        let output = path(&format!("ack-{index}.json"));
        admin(&[
            "sign",
            "--command",
            &signed_by,
            "--key",
            &key_file,
            "--output",
            &output,
            "--yes",
        ]);
        signed_by = output;
    }
    let shown = admin(&[
        "show",
        "--command",
        &signed_by,
        "--approvers",
        &path("approvers.json"),
    ]);
    assert!(shown.contains("2 valid approvals of 2 required"), "{shown}");
    signed_by
}

/// `POST /api/v1/eth2/sign/{key}` on node `via`: its status and answer, `None` if the node does
/// not answer (it stopped).
fn try_sign(network: &TestNetwork, via: usize, key: &str, body: &Value) -> Option<(u16, String)> {
    network
        .eth2_call(
            via,
            &format!("/api/v1/eth2/sign/{key}"),
            &[("Accept", "application/json")],
            body,
        )
        .ok()
        .map(|(status, _, text)| (status, text))
}

/// One node restored from old storage: behind at start, it catches up from its peers, is
/// confirmed, and never stops; the network signs throughout.
#[test]
fn an_3_one_rolled_back_node_catches_up() {
    let dir = anchor_dir("an3");
    let (network, key) = start(&dir, Vec::new());
    network.stop_node(3);
    network.snapshot(3, "before");
    network.restart_node(3);
    network.wait_for_ready(&[3]);
    sign_duties(&network, &key);
    network.stop_node(3);
    network.restore(3, "before");
    network.restart_node(3);
    wait_state(&network, &[3], "confirmed");
    sign_duties(&network, &key);
    assert!(anchor_of(&network, 3)["state"] == "confirmed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The cluster id the records are filed under (`GET /admin`).
fn cluster(network: &TestNetwork) -> String {
    network.get(0, "/admin").1["cluster_id"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string()
}

/// Node 3 (seed 3) writes a forged record far above everything, naming another block: every
/// node ignores it (the second-highest marks, two of the three highest records), and nobody
/// stops.
#[test]
fn an_4_a_forged_record_of_one_node_is_ignored() {
    let dir = anchor_dir("an4");
    let (network, key) = start(&dir, Vec::new());
    let (proposed, _) = sign_duties(&network, &key);
    let forger = PrivateKey::from_seed(3);
    let chain = dir
        .join(cluster(&network))
        .join(hex::encode(forger.public_key().encode()));
    network.wait_until("node 3's records", || chain.exists());
    // Stopped first: node 3's own next record would race the forged one for its place.
    for node in network.all() {
        network.stop_node(node);
    }
    let latest = (0u64..)
        .take_while(|sequence| chain.join(format!("{sequence:020}")).exists())
        .last()
        .expect("node 3 wrote a record");
    let head: SignedRecord = commonware_codec::DecodeExt::decode(
        std::fs::read(chain.join(format!("{latest:020}"))).unwrap(),
    )
    .unwrap();
    let forged = SignedRecord::sign(
        &forger,
        Record {
            sequence: latest + 1,
            previous: head.hash(),
            height: 1_000_000_000,
            digest: commonware_cryptography::sha256::Digest::from([0xee; 32]),
            marks: Marks {
                block_slot: Some(u64::MAX / 2),
                source: Some(u64::MAX / 2),
                target: Some(u64::MAX / 2),
            },
            ..head.record.clone()
        },
    );
    std::fs::write(chain.join(format!("{:020}", latest + 1)), forged.encode()).unwrap();

    for node in network.all() {
        network.restart_node(node);
    }
    network.wait_for_ready(&network.all());
    wait_state(&network, &[0, 1, 2], "confirmed");
    let anchored = anchor_of(&network, 0)["anchored"].clone();
    assert_eq!(anchored["block_slot"], json!(proposed), "{anchored}");
    sign_duties(&network, &key);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The anchor unreachable at start: every node starts degraded (`anchor_unavailable`) and signs
/// under the restart floor alone; once the anchor answers, a catch-up record and the anchor is
/// used again.
#[test]
fn an_5_an_unreachable_anchor_degrades_then_recovers() {
    let dir = anchor_dir("an5");
    let unreachable = anchor_dir("an5-unreachable");
    std::fs::write(&unreachable, b"").unwrap();
    let (network, key) = start(
        &dir,
        vec![(
            "ETH_MPC_SIGNER_ANCHOR_UNREACHABLE_FILE".into(),
            unreachable.display().to_string(),
        )],
    );
    wait_state(&network, &network.all(), "degraded");
    let readiness = network.readiness(0);
    assert_eq!(readiness["state"], "degraded", "{readiness}");
    assert_eq!(
        readiness["reasons"],
        json!(["anchor_unavailable"]),
        "{readiness}"
    );
    sign_duties(&network, &key);
    std::fs::remove_file(&unreachable).unwrap();
    wait_state(&network, &network.all(), "confirmed");
    network.wait_for_ready(&network.all());
    let caught_up: Vec<Value> = network
        .all()
        .iter()
        .map(|node| anchor_of(&network, *node))
        .collect();
    assert!(
        caught_up.iter().all(|anchor| anchor["sequence"].is_u64()),
        "every node wrote a record once the anchor answered: {caught_up:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `mpc-admin args`: its standard output; fails the test if it fails.
fn admin(args: &[&str]) -> String {
    let output = Command::new(ADMIN).args(args).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        output.status.success(),
        "mpc-admin {args:?}: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!(
        "mpc-admin {}:\n{stdout}",
        args.first().copied().unwrap_or_default()
    );
    stdout
}

/// After a whole-network rollback (an_2), two approvers acknowledge it offline; the nodes started
/// with the acknowledgment continue in generation 1, sign again, and still refuse a vote
/// surrounding the one signed before the rollback (the acknowledged marks).
#[test]
fn an_6_an_acknowledged_rollback_resumes_under_the_anchored_marks() {
    let dir = anchor_dir("an6");
    let files = anchor_dir("an6-files");
    std::fs::create_dir_all(&files).unwrap();
    let (network, key) = start(&dir, Vec::new());
    let cluster = format!("0x{}", cluster(&network));
    let target = roll_back_everything(&network, &key);

    let location = format!("file://{}", dir.display());
    let path = |name: &str| files.join(name).display().to_string();
    let signed_by = acknowledge(&dir, &files, &cluster);

    for node in network.all() {
        network.restart_node_with_args(node, &["--anchor-acknowledgment", &signed_by]);
    }
    network.wait_for_ready(&network.all());
    wait_state(&network, &network.all(), "confirmed");
    for node in network.all() {
        let anchor = anchor_of(&network, node);
        assert_eq!(anchor["generation"], json!(1), "{anchor}");
        assert!(
            anchor["anchored"]["source"].as_u64() >= Some(target - 1),
            "the acknowledged marks: {anchor}"
        );
    }
    // Past every restart floor: a vote surrounding the one signed before the rollback is refused
    // by the acknowledged marks; a new block signs.
    let epoch = next_epoch(&network);
    let refused: usize = network
        .all()
        .iter()
        .map(|node| network.count(*node, "anchor: not signing"))
        .sum();
    let (status, answer) = sign(&network, 1, &key, &attestation(0, epoch, 3));
    // Refused for good by the keyholders' protection (412), not unavailable (503).
    assert_eq!(
        status, 412,
        "a surround vote after the acknowledgment: {answer}"
    );
    assert_eq!(answer["protection"], "anchored_marks", "{answer}");
    let now: usize = network
        .all()
        .iter()
        .map(|node| network.count(*node, "anchor: not signing"))
        .sum();
    assert!(
        now > refused,
        "the keyholders refused it for the anchored marks"
    );
    signed(&network, 2, &key, &block(slot(), 3));
    let checked = admin(&[
        "anchor",
        "check",
        "--anchor",
        &location,
        "--cluster",
        &cluster,
        "--approvers",
        &path("approvers.json"),
    ]);
    assert!(checked.contains("generation 1:"), "{checked}");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// (Research, `pq`.) Two leanXMSS validators sign under the anchor: each keyholder writes the
/// key's leaf mark to its record before it opens a leaf. After a whole-network rollback that
/// the approvers acknowledge, the state gives the same leaves to other duties, and the
/// keyholders open neither key's: each key has its own mark, at or above its leaf. The
/// approvers pass over the leaves up to the marks (`pq-skip`), and the keys sign again, under
/// the anchored marks of blocks and attestations, which each keyholder checks itself.
#[cfg(feature = "pq")]
#[test]
fn an_7_a_rolled_back_network_opens_no_leaf_a_second_time() {
    const CEREMONIES: [&str; 2] = ["approved.pq-anchor-a", "approved.pq-anchor-b"];
    let dir = anchor_dir("an7");
    let files = anchor_dir("an7-files");
    std::fs::create_dir_all(&files).unwrap();
    let (network, _) = start(&dir, Vec::new());
    let cluster = format!("0x{}", cluster(&network));
    // 128 leaves each: more than a record reserves.
    let keys = CEREMONIES.map(|ceremony| crate::pq::install(&network, ceremony, 7));
    for (key, _) in &keys {
        crate::eth2::activate_everywhere(&network, 0, key);
    }
    let status =
        |node: usize, ceremony: &str| network.get(node, &format!("/pq/status/{ceremony}")).1;
    let numbers = CEREMONIES.map(|ceremony| status(0, ceremony)["number"].to_string());
    let next_leaf =
        |node: usize| CEREMONIES.map(|ceremony| status(node, ceremony)["next_leaf"].clone());

    for node in network.all() {
        network.stop_node(node);
        network.snapshot(node, &format!("before-{node}"));
    }
    for node in network.all() {
        network.restart_node(node);
    }
    network.wait_for_ready(&network.all());
    wait_state(&network, &network.all(), "confirmed");
    // Each key votes, at its first free leaf.
    let target = next_epoch(&network);
    for (key, _) in &keys {
        let (code, answer) = sign(&network, 1, key, &attestation(target - 1, target, 1));
        assert_eq!(code, 200, "{answer}");
    }
    assert_eq!(next_leaf(1), [json!(2), json!(2)]);
    // The records of the keyholders that opened them have each key's mark, with room to spare.
    let mark = json!(1 + eth_dvt_signer::anchor::keeper::LEAF_RESERVE);
    // Whether three keyholders or more have the mark of each key in `field` of their status.
    let marked = |field: &str| {
        let nodes = network.all().into_iter();
        let anchors: Vec<Value> = nodes.map(|node| anchor_of(&network, node)).collect();
        let holders = |number: &String| {
            anchors
                .iter()
                .filter(|anchor| anchor[field][number] == mark)
                .count()
        };
        numbers.iter().all(|number| holders(number) >= 3)
    };
    network.wait_until("three keyholders' records have each key's mark", || {
        marked("leaves")
    });

    // The whole network goes back to before the votes, and the approvers acknowledge it.
    for node in network.all() {
        network.stop_node(node);
        network.restore(node, &format!("before-{node}"));
    }
    for node in network.all() {
        network.restart_node(node);
    }
    for node in network.all() {
        let status = network.wait_exit(node);
        assert_eq!(status.code(), Some(77), "node {node}: {status:?}");
    }
    let signed_by = acknowledge(&dir, &files, &cluster);
    // The operator's check of the anchor shows each node's leaf marks.
    let location = format!("file://{}", dir.display());
    let approvers = files.join("approvers.json").display().to_string();
    let checked = admin(&[
        "anchor",
        "check",
        "--anchor",
        &location,
        "--cluster",
        &cluster,
        "--approvers",
        &approvers,
    ]);
    let shown = format!("{}: {mark}, {}: {mark}", numbers[0], numbers[1]);
    assert!(checked.contains(&shown), "{checked}");
    for node in network.all() {
        network.restart_node_with_args(node, &["--anchor-acknowledgment", &signed_by]);
    }
    network.wait_for_ready(&network.all());
    wait_state(&network, &network.all(), "confirmed");
    // Each keyholder that opened the leaves starts under its own marks: enough of them that
    // the others cannot open one.
    assert!(marked("leaves_at_start"));
    assert_eq!(next_leaf(1), [json!(1), json!(1)]);

    // Blocks: the rolled-back state gives each the leaf of its key's vote. No keyholder opens
    // one, however many duties the other key had since.
    let refused = |pattern: &str| -> usize {
        let nodes = network.all().into_iter();
        nodes.map(|node| network.count(node, pattern)).sum()
    };
    let old = slot() - 100;
    for (key, at) in [(&keys[0].0, 0), (&keys[0].0, 1), (&keys[1].0, 0)] {
        let (code, answer) = sign(&network, 2, key, &block(old + at, 2));
        assert_eq!(code, 503, "a second message at a used leaf: {answer}");
    }
    assert!(
        refused("not opening the leaf") >= 6,
        "refused for the leaf marks"
    );
    assert_eq!(next_leaf(2), [json!(3), json!(2)]);

    // The approvers pass over each key's leaves up to its mark.
    let above = mark.as_u64().unwrap() + 1;
    for ceremony in CEREMONIES {
        let skip = json!({ "ceremony_id": ceremony, "leaf": above });
        assert_eq!(network.post(0, "/pq/skip", &skip).0, 403);
        assert_eq!(network.approved(0, "pq-skip", skip).0, 202);
        network.wait_until("every node passed over the key's leaves", || {
            let mut nodes = network.all().into_iter();
            nodes.all(|node| status(node, ceremony)["next_leaf"] == json!(above))
        });
    }
    // The leaves open again, under the other anchored marks: a vote that surrounds the one
    // signed before the rollback is refused by every keyholder, though the rolled-back state
    // authorizes it; blocks of the current slot are signed.
    let before = refused("anchor: not signing");
    let epoch = next_epoch(&network);
    let (code, answer) = sign(&network, 1, &keys[0].0, &attestation(0, epoch, 3));
    assert_eq!(
        code, 503,
        "a surround vote after the acknowledgment: {answer}"
    );
    assert!(
        refused("anchor: not signing") > before,
        "refused for the anchored marks"
    );
    for (key, public) in &keys {
        let current = block(slot(), 4);
        let root = crate::eth2::signing_root(&current);
        let signature = crate::pq::signed(&network, 2, (key, public), &current, root);
        assert!(
            u64::from(signature.leaf) >= above,
            "leaf {}",
            signature.leaf
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// (Research, `pq`.) A node that stops in good order takes back the leaves it reserved: after
/// its restart it opens the key's next leaf. A node that is killed starts under what it
/// reserved, and opens none of those leaves; the others sign.
#[cfg(feature = "pq")]
#[test]
fn an_8_a_node_stopped_in_good_order_passes_over_no_leaf() {
    const CEREMONY: &str = "approved.pq-stop";
    let dir = anchor_dir("an8");
    let (network, _) = start(&dir, Vec::new());
    let (key, public) = crate::pq::install(&network, CEREMONY, 7);
    crate::eth2::activate_everywhere(&network, 0, &key);
    let number = network.get(0, &format!("/pq/status/{CEREMONY}")).1["number"].to_string();
    let sign = |via: usize, body: &Value| {
        let root = crate::eth2::signing_root(body);
        crate::pq::signed(&network, via, (&key, &public), body, root)
    };

    // A vote at leaf 1: every keyholder that opened it reserved up to leaf 65.
    let target = next_epoch(&network);
    assert_eq!(sign(0, &attestation(target - 1, target, 1)).leaf, 1);
    let reserved = json!(1 + eth_dvt_signer::anchor::keeper::LEAF_RESERVE);
    let mark = |node: usize, field: &str| anchor_of(&network, node)[field][&number].clone();
    let holders = || -> Vec<usize> {
        let nodes = network.all().into_iter();
        nodes
            .filter(|node| mark(*node, "leaves") == reserved)
            .collect()
    };
    network.wait_until("three keyholders reserved the key's leaves", || {
        holders().len() >= 3
    });
    let [stopped, killed, other] = holders()[..3] else {
        unreachable!("three holders");
    };

    // One of them stops in good order, another is killed.
    network.terminate_node(stopped);
    network.stop_node(killed);
    network.restart_node(stopped);
    network.restart_node(killed);
    network.wait_for_ready(&network.all());
    wait_state(&network, &network.all(), "confirmed");
    assert_eq!(mark(stopped, "leaves_at_start"), json!(1));
    assert_eq!(mark(killed, "leaves_at_start"), reserved);

    // The next leaf, past the restarted nodes' floors: the first opens it and reserves anew,
    // the second does not. Asked again, a signature is given again, and a keyholder that has
    // not opened the leaf is asked to.
    next_epoch(&network);
    let next = block(slot(), 1);
    assert_eq!(sign(other, &next).leaf, 2);
    let anew = json!(2 + eth_dvt_signer::anchor::keeper::LEAF_RESERVE);
    network.wait_until("the two restarted keyholders answer for the leaf", || {
        sign(other, &next);
        mark(stopped, "leaves") == anew && network.count(killed, "not opening the leaf") > 0
    });
    assert_eq!(network.count(stopped, "not opening the leaf"), 0);
    assert_eq!(mark(killed, "leaves"), reserved);
    let _ = std::fs::remove_dir_all(&dir);
}

/// (Research, `pq`.) Every keyholder binds the leaf to `(message, randomizer)` in the anchor
/// before it opens it, and opens only what the leaf is bound to: two quorums whose honest
/// keyholders differ cannot open two messages at one leaf, however many nodes are faulty.
/// Here the key's next leaf is bound to another message first, as another quorum would have:
/// no keyholder opens it. The leaf after it is signed, and bound to the signature's message and
/// randomizer. The nodes run with the anchor required (`ETH_MPC_SIGNER_PQ_WITHOUT_ANCHOR=0`).
#[cfg(feature = "pq")]
#[test]
fn an_9_a_keyholder_opens_only_what_the_anchor_binds_the_leaf_to() {
    use eth_dvt_signer::pq::{keyholder, state::message_of_root};
    const CEREMONY: &str = "approved.pq-bind";
    let dir = anchor_dir("an9");
    let required = (
        "ETH_MPC_SIGNER_PQ_WITHOUT_ANCHOR".to_string(),
        "0".to_string(),
    );
    let (network, _) = start(&dir, vec![required]);
    let (key, public) = crate::pq::install(&network, CEREMONY, 7);
    crate::eth2::activate_everywhere(&network, 0, &key);
    let leaves = dir
        .join(cluster(&network))
        .join("leaves")
        .join(hex::encode(public.to_bytes()));
    let place = |leaf: u64| leaves.join(format!("{leaf:010}"));
    let next_leaf = || {
        let status = network.get(0, &format!("/pq/status/{CEREMONY}")).1;
        status["next_leaf"].as_u64().unwrap()
    };

    // Another message took the next leaf first.
    let taken = next_leaf();
    std::fs::create_dir_all(&leaves).unwrap();
    std::fs::write(place(taken), [9u8; keyholder::RECORD_LEN]).unwrap();
    let (code, answer) = sign(&network, 1, &key, &block(slot(), 1));
    assert_eq!(code, 503, "a leaf bound to another message: {answer}");
    let refused: usize = network
        .all()
        .into_iter()
        .map(|node| network.count(node, "the anchor binds it to another message"))
        .sum();
    assert!(refused >= 3, "{refused} keyholders refused");
    assert_eq!(
        std::fs::read(place(taken)).unwrap(),
        [9u8; keyholder::RECORD_LEN]
    );

    // The next leaf is free: signed, and bound to what was signed.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let body = block(slot(), 2);
    let root = crate::eth2::signing_root(&body);
    let signature = crate::pq::signed(&network, 2, (&key, &public), &body, root);
    assert_eq!(u64::from(signature.leaf), taken + 1);
    let bound = keyholder::pair(&message_of_root(&root), &signature.randomizer);
    assert_eq!(std::fs::read(place(taken + 1)).unwrap(), bound);
    let _ = std::fs::remove_dir_all(&dir);
}

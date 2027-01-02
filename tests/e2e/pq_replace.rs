//! The replacement of a lost keyholder of a leanXMSS key on real processes (research, `pq`). The
//! committee A, B, C, D (nodes 0 to 3) holds a 3-of-4 key. D stops; E (node 4), a follower,
//! takes its share from A, B and C. The key and its VRF root do not change, and the committee is
//! not reconfigured. Run with `--release --features test-hooks,pq` (docs/internals.md).
//!
//! Elsewhere: the state's rules in `tests/unit/pq/state.rs`, a node's steps and its files in
//! `tests/unit/pq/node.rs`, a session across the change in `tests/unit/pq/signing.rs`.

use crate::{
    follower::{FOLLOWER, VOTERS, identity},
    harness::TestNetwork,
};
use eth_dvt_signer::pq::{state::message_of, vrf, xmss};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The lost keyholder.
pub(crate) const D: usize = 3;
/// The node that takes its share: a follower.
pub(crate) const E: usize = FOLLOWER;
/// The keyholder that is made to answer no signing step, to show that E's openings count.
pub(crate) const C: usize = 2;
/// A slot of the test key's VRF tree.
const SLOT: u64 = 700;

fn test_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "eth-mpc-signer-pq-r2-{name}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The approval file of node `node` (`--approved-reshares`).
pub(crate) fn approvals(dir: &Path, node: usize) -> PathBuf {
    dir.join(format!("approved-reshares-{node}"))
}

/// While it exists, C answers no signing step (it keeps voting).
pub(crate) fn silence(dir: &Path) -> PathBuf {
    dir.join("no-partials-c")
}

/// Four voters with an installed leanXMSS key, each with an approval file that approves nothing
/// yet, and a follower.
pub(crate) struct Cluster {
    pub(crate) network: TestNetwork,
    pub(crate) dir: PathBuf,
    pub(crate) ceremony: &'static str,
    pub(crate) key: xmss::PublicKey,
    /// Every node's consensus identity: a node that is stopped does not say it.
    pub(crate) identities: Vec<String>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Cluster {
    fn start(ceremony: &'static str, env: impl Fn(usize) -> Vec<(String, String)>) -> Self {
        Self::start_with(ceremony, (VOTERS, vec![C]), Vec::new(), env)
    }

    /// `voters` voters, whose key it is, and enough followers to replace the keyholders the
    /// key can lose. The nodes `silent` answer no signing step while the switch is on. `args`
    /// are for every node.
    fn start_with(
        ceremony: &'static str,
        (voters, silent): (usize, Vec<usize>),
        args: Vec<String>,
        env: impl Fn(usize) -> Vec<(String, String)>,
    ) -> Self {
        let dir = test_dir(ceremony);
        let (files, switch) = (dir.clone(), silence(&dir));
        let network = TestNetwork::start_with_followers(
            voters,
            (voters - 1) / 3,
            args,
            move |node| {
                let file = approvals(&files, node).display().to_string();
                vec!["--approved-reshares".into(), file]
            },
            move |node| {
                let mut vars = env(node);
                if silent.contains(&node) {
                    let switch = switch.display().to_string();
                    vars.push(("ETH_MPC_SIGNER_NO_PARTIALS_FILE".into(), switch));
                }
                vars
            },
            |_| true,
        );
        Self::over(network, dir, ceremony, voters)
    }

    /// A key of the first `voters` nodes of `network`, whose nodes write their approvals in
    /// `dir`.
    fn over(network: TestNetwork, dir: PathBuf, ceremony: &'static str, voters: usize) -> Self {
        network.wait_for_ready(&network.all());
        let nodes = network.all().into_iter();
        let identities: Vec<String> = nodes.map(|node| identity(&network, node)).collect();
        // 128 leaves: two chunks of `cpk` for a node to fetch.
        let request = json!({
            "ceremony_id": ceremony,
            "participants": identities[..voters],
            "dealer": identities[2],
            "log_leaves": 7,
            "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
            "vrf_depth": 10,
        });
        assert_eq!(network.approved(0, "pq-start", request).0, 202);
        let status = format!("/pq/status/{ceremony}");
        network.wait_until("every node to see the leanXMSS key installed", || {
            let installed = |node| network.get(node, &status).1["installed"] == true;
            network.all().into_iter().all(installed)
        });
        let public = network.get(0, &status).1["public_key"].clone();
        let public = hex::decode(public.as_str().unwrap().trim_start_matches("0x")).unwrap();
        Self {
            network,
            dir,
            ceremony,
            key: xmss::PublicKey::from_bytes(&public.try_into().unwrap()),
            identities,
        }
    }

    pub(crate) fn status(&self, node: usize) -> Value {
        let (code, status) = self
            .network
            .get(node, &format!("/pq/status/{}", self.ceremony));
        assert_eq!(code, 200, "node {node}: {status}");
        status
    }

    /// The index of the share that the node `node` got in the ceremony: its place among the
    /// ceremony's keyholders, which are in the order of their identities.
    pub(crate) fn share(&self, node: usize) -> usize {
        let keyholders = self.status(0)["participants"].clone();
        let keyholders = keyholders.as_array().unwrap();
        let at = keyholders
            .iter()
            .position(|key| *key == json!(self.identities[node]));
        at.unwrap()
    }

    /// What stops the node at its own step, as its status says it: its state (`waiting` or
    /// `stopped`) and the reason. `None` if nothing does.
    fn stopped(&self, node: usize) -> Option<(String, String)> {
        let note = self.status(node)["this_node"].clone();
        let text = |field: &str| note[field].as_str().map(str::to_string);
        Some((text("state")?, text("reason")?))
    }

    /// The validator's key as an approval file names it: 48 bytes.
    fn validator(&self) -> String {
        format!("0x{}{}", "00".repeat(8), hex::encode(self.key.to_bytes()))
    }

    /// The operators of `nodes` approve the key's holders `after` a replacement.
    pub(crate) fn approve(&self, nodes: &[usize], after: &[usize]) {
        let after: Vec<String> = after
            .iter()
            .map(|node| self.identities[*node].clone())
            .collect();
        let line = format!("{} {}\n", self.validator(), after.join(","));
        for node in nodes {
            std::fs::write(approvals(&self.dir, *node), &line).unwrap();
        }
    }

    /// The approvers replace the holder `old` by `new`: a node drafts it, and the draft is what
    /// they sign. The drafted request.
    pub(crate) fn replace(&self, via: usize, old: usize, new: usize) -> Value {
        self.replace_with(via, (old, new), None)
    }

    /// With the nodes `helpers` and no other, if they are given.
    fn replace_with(
        &self,
        via: usize,
        (old, new): (usize, usize),
        helpers: Option<&[usize]>,
    ) -> Value {
        let mut request = json!({
            "ceremony_id": self.ceremony,
            "old": self.identities[old],
            "new": self.identities[new],
        });
        if let Some(helpers) = helpers {
            let helpers: Vec<&String> =
                helpers.iter().map(|node| &self.identities[*node]).collect();
            request["helpers"] = json!(helpers);
        }
        let (code, draft) = self.network.post(via, "/pq/replace/draft", &request);
        assert_eq!(code, 200, "{draft}");
        // Without the approvers it is refused.
        assert_eq!(self.network.post(via, "/pq/replace", &draft).0, 403);
        let (code, body) = self.network.approved(via, "pq-replace", draft.clone());
        assert_eq!(code, 202, "{body}");
        draft
    }

    /// Waits until every node of `nodes` has `holder` for the share that `first` got in the
    /// ceremony.
    pub(crate) fn wait_holder(&self, nodes: &[usize], first: usize, holder: usize) {
        let (index, holder) = (self.share(first), &self.identities[holder]);
        self.network.wait_until("the share to change hands", || {
            let has = |node: &usize| self.status(*node)["holders"][index] == json!(holder);
            nodes.iter().all(has)
        });
    }

    /// The approvers give `root` a leaf, and node `via` gets it signed: the leaf.
    fn sign(&self, via: usize, byte: u8) -> u64 {
        let root = format!("0x{}", hex::encode([byte; 32]));
        let request = json!({ "ceremony_id": self.ceremony, "signing_root": root });
        let (code, body) = self.network.approved(0, "pq-sign", request);
        assert_eq!(code, 202, "{body}");
        let path = format!("/pq/signature/{}/{root}", self.ceremony);
        self.network
            .wait_until(&format!("node {via} to get the root signed"), || {
                self.network.get(via, &path).0 == 200
            });
        let (_, signed) = self.network.get(via, &path);
        let bytes = hex::decode(
            signed["signature"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
        );
        let bytes: [u8; xmss::SIGNATURE_LEN] = bytes.unwrap().try_into().unwrap();
        let signature = xmss::Signature::from_bytes(&bytes);
        assert!(xmss::verify(
            &self.key,
            &message_of(&root).unwrap(),
            &signature
        ));
        signed["leaf"].as_u64().unwrap()
    }

    /// Whether node `node` gives a VRF proof of [`SLOT`] under the manifest's root.
    pub(crate) fn proves(&self, node: usize) -> bool {
        self.proves_slot(node, SLOT)
    }

    /// Whether it gives one of `slot`: a node gives none far ahead of its clock.
    pub(crate) fn proves_slot(&self, node: usize, slot: u64) -> bool {
        let root = self.status(0)["vrf_root"].as_str().unwrap().to_string();
        let root: vrf::Node = hex::decode(root.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        let (code, body) = self
            .network
            .get(node, &format!("/pq/vrf/{}/{slot}", self.ceremony));
        if code != 200 {
            assert_eq!(code, 404, "node {node}: {body}");
            return false;
        }
        let proof: Vec<vrf::Node> = body["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| hex::decode(node.as_str().unwrap().trim_start_matches("0x")).unwrap())
            .map(|node| node.try_into().unwrap())
            .collect();
        assert!(vrf::verify(&root, slot, &proof), "node {node}: {body}");
        true
    }
}

/// D is lost and E takes its share. No helper gives a part before its operator approves. Then
/// A, B and E sign with C silent; E and a helper sign after a restart; E gives the validator's
/// VRF proofs. D, started again, holds nothing, and coordinates a signature that the others
/// make.
#[test]
fn a_follower_takes_the_share_of_a_lost_keyholder_and_signs() {
    let cluster = Cluster::start("approved.pq-r2", |_| Vec::new());
    let network = &cluster.network;
    let root = cluster.status(0)["vrf_root"].clone();
    assert!(cluster.proves(0));
    assert!(!cluster.proves(E));
    assert_eq!(cluster.sign(1, 0x11), 1);

    network.stop_node(D);
    let draft = cluster.replace(0, D, E);
    assert_eq!(draft["number"], 0);
    let helpers: Vec<Value> = [0, 1, C]
        .iter()
        .map(|node| json!(cluster.identities[*node]))
        .collect();
    assert_eq!(draft["helpers"].as_array().unwrap().len(), 3);
    assert!(
        helpers
            .iter()
            .all(|helper| draft["helpers"].as_array().unwrap().contains(helper))
    );

    // E's key is in the state, and no operator has approved: nothing is given.
    network.wait_until("the helpers to wait for their operators", || {
        [0, 1, C]
            .iter()
            .all(|node| network.count(*node, "this node gives no part yet") > 0)
    });
    let attempt = cluster.status(0)["attempt"].clone();
    assert_eq!(
        (&attempt["entrant"], &attempt["helped"]),
        (&json!(true), &json!([]))
    );
    // Each helper's status says what it waits for.
    let (state, reason) = cluster.stopped(0).unwrap();
    assert_eq!(state, "waiting");
    assert!(reason.contains("not approved here"), "{reason}");
    let share = cluster.share(D);
    assert_eq!(
        cluster.status(0)["holders"][share],
        json!(cluster.identities[D])
    );
    // A draft that the state would refuse is not made, and says why: a keyholder as the new
    // node, and a number that is not the key's next.
    let draft = |new: usize, number: u32| {
        let (old, new) = (&cluster.identities[D], &cluster.identities[new]);
        let request =
            json!({ "ceremony_id": cluster.ceremony, "old": old, "new": new, "number": number });
        let (code, answer) = network.post(1, "/pq/replace/draft", &request);
        (code, answer.to_string())
    };
    let (code, why) = draft(C, 1);
    assert!(
        code == 409 && why.contains("holds a share of the key"),
        "{why}"
    );
    let (code, why) = draft(E, 5);
    assert!(code == 409 && why.contains("the next is 1"), "{why}");

    // One operator approves, without a restart: its node gives its part and waits no more,
    // while the attempt is open and the other two wait still.
    cluster.approve(&[0], &[0, 1, C, E]);
    network.wait_until("the first helper to give its part", || {
        cluster.status(1)["attempt"]["helped"] == json!([cluster.share(0)])
    });
    network.wait_until("the first helper to wait no more", || {
        cluster.stopped(0).is_none()
    });
    assert_eq!(cluster.stopped(1).unwrap().0, "waiting");
    // The other two approve: the share changes hands.
    cluster.approve(&[1, C], &[0, 1, C, E]);
    cluster.wait_holder(&[0, 1, C, E], D, E);
    let status = cluster.status(0);
    assert_eq!(status["since"][share], 2, "{status}");
    assert_eq!(status["vrf_root"], root);
    assert_eq!(status["installed_attempts"].as_array().unwrap().len(), 1);
    assert_eq!(status["attempt"], Value::Null);
    assert_eq!(cluster.stopped(0), None);

    // C answers no signing step: the signature is A's, B's and E's.
    std::fs::write(silence(&cluster.dir), b"").unwrap();
    assert_eq!(cluster.sign(0, 0x22), 2);
    assert!(cluster.proves(E));

    // E and a helper restart, and sign again; E's proof is the same tree's.
    network.restart_node(E);
    network.restart_node(0);
    network.wait_for_ready(&[0, E]);
    assert_eq!(cluster.sign(1, 0x33), 3);
    assert!(cluster.proves(E));

    // D comes back. It erases its share, gives no proof, and coordinates a signature that A, B
    // and E make.
    network.start_node(D);
    network.wait_for_ready(&[D]);
    cluster.wait_holder(&[D], D, E);
    network.wait_until("D to erase its share", || {
        network.count(D, "a file that is not in use is erased") >= 2
    });
    assert!(!cluster.proves(D));
    assert_eq!(cluster.sign(D, 0x44), 4);
    std::fs::remove_file(silence(&cluster.dir)).unwrap();
}

/// The approvers' tool drafts the replacement: it asks a node, and drafts nothing that the
/// node's state would refuse. Then the committee changes too (R3): E votes in the place of D.
/// With one more voter stopped for good the key signs, and E coordinates.
#[test]
fn a_replacement_is_drafted_by_the_tool_and_the_key_signs_after_an_r3() {
    use crate::reconfigure::{admin, approve, finished, replace_d};
    let cluster = Cluster::start("approved.pq-r2-r3", |_| Vec::new());
    let network = &cluster.network;
    network.stop_node(D);
    cluster.approve(&[0, 1, C], &[0, 1, C, E]);

    let draft = cluster.dir.join("replace.json");
    let drafted = |new: usize| {
        let (old, new) = (&cluster.identities[D], &cluster.identities[new]);
        let request = json!({ "ceremony_id": cluster.ceremony, "old": old, "new": new });
        let request = request.to_string();
        let output = draft.to_str().unwrap();
        let args = [
            "draft",
            "pq-replace",
            "--request",
            &request,
            "--output",
            output,
        ];
        finished(admin(network, &args))
    };
    // A keyholder as the new node: the node refuses, and the tool writes no draft.
    let (success, output) = drafted(C);
    assert!(
        !success && output.contains("holds a share of the key"),
        "{output}"
    );
    assert!(!draft.exists());
    // The draft has the key's next attempt and the three other keyholders; the approvers read
    // what it does, sign it offline, and it is submitted.
    let (success, output) = drafted(E);
    assert!(success, "{output}");
    assert!(
        output.contains("replace keyholder") && output.contains("(attempt 0)"),
        "{output}"
    );
    let signed = approve(network, &draft);
    let signed: Vec<&str> = signed.iter().map(|path| path.to_str().unwrap()).collect();
    let submit = ["submit", "--command", signed[0], "--command", signed[1]];
    let (success, output) = finished(admin(network, &submit));
    assert!(success, "{output}");
    cluster.wait_holder(&[0, 1, C, E], D, E);
    assert_eq!(cluster.sign(1, 0x11), 1);

    // R3: E takes the place of D in the committee. Then C stops for good: A, B and E finalize,
    // and they are the three that sign.
    replace_d(network, 0);
    network.stop_node(C);
    assert_eq!(cluster.sign(E, 0x22), 2);
    assert_eq!(cluster.sign(0, 0x33), 3);
}

/// A helper binds the new keyholder to the share in the anchor before it seals anything. While
/// the anchor does not answer it waits; once it answers, the share changes hands, and the
/// anchor has the node for that share.
#[test]
fn a_helper_waits_for_the_anchor_before_it_gives_its_part() {
    let anchor = test_dir("anchor");
    let unreachable = anchor.join("unreachable");
    let location = format!("file://{}", anchor.join("store").display());
    let args = vec!["--anchor".to_string(), location];
    let hook = unreachable.display().to_string();
    let shape = (VOTERS, vec![C]);
    let cluster = Cluster::start_with("approved.pq-r2-anchor", shape, args, move |_| {
        vec![
            ("ETH_MPC_SIGNER_PQ_WITHOUT_ANCHOR".into(), "0".into()),
            (
                "ETH_MPC_SIGNER_ANCHOR_UNREACHABLE_FILE".into(),
                hook.clone(),
            ),
        ]
    });
    let network = &cluster.network;
    network.stop_node(D);
    cluster.approve(&[0, 1, C], &[0, 1, C, E]);

    std::fs::write(&unreachable, b"").unwrap();
    cluster.replace(0, D, E);
    network.wait_until("the helpers to wait for the anchor", || {
        let waits = "the anchor does not bind the new keyholder";
        [0, 1, C].iter().all(|node| network.count(*node, waits) > 0)
    });
    let attempt = cluster.status(0)["attempt"].clone();
    assert_eq!(
        (&attempt["entrant"], &attempt["helped"]),
        (&json!(true), &json!([]))
    );
    let (state, reason) = cluster.stopped(1).unwrap();
    assert_eq!(state, "waiting");
    assert!(reason.contains("the anchor does not bind"), "{reason}");

    std::fs::remove_file(&unreachable).unwrap();
    cluster.wait_holder(&[0, 1, C, E], D, E);
    // One object for the node, under the key: the index of the share.
    let node = cluster.identities[E].trim_start_matches("0x").to_string();
    let key = hex::encode(cluster.key.to_bytes());
    let clusters: Vec<_> = std::fs::read_dir(anchor.join("store")).unwrap().collect();
    let bound = clusters.into_iter().find_map(|cluster| {
        let holders = cluster
            .unwrap()
            .path()
            .join("holders")
            .join(&key)
            .join(&node);
        std::fs::read(holders).ok()
    });
    assert_eq!(bound, Some(vec![cluster.share(D) as u8]));
    assert_eq!(cluster.sign(E, 0x11), 1);
    let _ = std::fs::remove_dir_all(&anchor);
}

/// After the replacement the state of a helper, and then of the new keyholder, is put in place
/// from a healthy node's copy (docs/recovery.md). A node's own leanXMSS files are never another
/// node's: it keeps them, and the copied state says which of them are in use. Both sign.
#[test]
fn a_node_whose_state_is_a_healthy_nodes_copy_finds_its_share() {
    let cluster = Cluster::start("approved.pq-r2-copy", |_| Vec::new());
    let network = &cluster.network;
    network.stop_node(D);
    cluster.approve(&[0, 1, C], &[0, 1, C, E]);
    cluster.replace(0, D, E);
    cluster.wait_holder(&[0, 1, C, E], D, E);
    assert_eq!(cluster.sign(1, 0x11), 1);

    // A consistent copy needs the healthy node stopped.
    network.stop_node(1);
    network.snapshot(1, "healthy");
    network.start_node(1);
    network.wait_for_ready(&[1]);
    for node in [0, E] {
        network.stop_node(node);
        // What is the node's own: its keys and its votes, and its leanXMSS files.
        let own = [
            "registry-secrets",
            "registry-secrets-pending",
            "registry-consensus",
            "registry-pq",
            "registry-pq-openings",
        ];
        let data = network.data_dir(node);
        let own: Vec<&str> = own
            .into_iter()
            .filter(|name| data.join(name).exists())
            .collect();
        network.restore_keeping(node, "healthy", &own);
        network.start_node(node);
        network.wait_for_ready(&[node]);
    }
    // C is silent: the signature is of the two that were restored, and B.
    std::fs::write(silence(&cluster.dir), b"").unwrap();
    assert_eq!(cluster.sign(E, 0x22), 2);
    assert!(cluster.proves(E) && cluster.proves(0));
    std::fs::remove_file(silence(&cluster.dir)).unwrap();
}

/// 5 of 7, with two followers. Two keyholders are lost, and replaced one after the other: the
/// first without the second, which is lost too, and the second with the first new node a
/// helper, which makes the mask keys of the pair. Then two of the first five answer no signing
/// step, and the key signs: with both new nodes.
#[test]
fn two_lost_keyholders_of_seven_are_replaced_one_after_the_other() {
    const F: usize = 5;
    const G: usize = 6;
    const X: usize = 7;
    const Y: usize = 8;
    let shape = (7, vec![3, 4]);
    let cluster = Cluster::start_with("approved.pq-r2-seven", shape, Vec::new(), |_| Vec::new());
    let network = &cluster.network;
    let first = [0, 1, 2, 3, 4];
    network.stop_node(F);
    network.stop_node(G);

    // G is a holder still, and lost: it is not named, or the attempt would wait for it.
    cluster.approve(&first, &[0, 1, 2, 3, 4, X, G]);
    let draft = cluster.replace_with(0, (F, X), Some(&first));
    assert_eq!(draft["helpers"].as_array().unwrap().len(), 5);
    cluster.wait_holder(&[0, 1, 2, 3, 4, X, Y], F, X);
    let pair = json!([[
        cluster.share(F).min(cluster.share(G)),
        cluster.share(F).max(cluster.share(G))
    ]]);
    assert_eq!(cluster.status(0)["unmasked"], pair);

    // Every other holder helps now, X among them, and the pair has mask keys.
    cluster.approve(&[0, 1, 2, 3, 4, X], &[0, 1, 2, 3, 4, X, Y]);
    let draft = cluster.replace(0, G, Y);
    assert_eq!(
        (&draft["number"], draft["helpers"].as_array().unwrap().len()),
        (&json!(1), 6)
    );
    cluster.wait_holder(&[0, 1, 2, 3, 4, X, Y], G, Y);
    assert_eq!(cluster.status(0)["unmasked"], json!([]));

    // Two of the first five are silent: the five that sign have both new nodes.
    std::fs::write(silence(&cluster.dir), b"").unwrap();
    assert_eq!(cluster.sign(0, 0x11), 1);
    assert!(cluster.proves(X) && cluster.proves(Y));
    std::fs::remove_file(silence(&cluster.dir)).unwrap();
}

/// A helper that has a policy gives its part only to a node that attests the attempt, on an
/// image the policy allows. E here is no sealed node: no helper seals anything, each says why
/// in its status, and D stays the holder.
#[test]
fn a_helper_with_a_policy_gives_nothing_to_a_node_that_is_not_attested() {
    use eth_dvt_signer::attestation::testing::{Issuer, Vm};
    let cluster = Cluster::start("approved.pq-r2-policy", |_| Vec::new());
    let network = &cluster.network;
    // The helpers get the policy after the key is made: its dealer was no sealed node either.
    let (issuer, vm) = (Issuer::new("test"), Vm::new("node"));
    let policy = json!({
        "issuer": issuer.issuer,
        "audience": "eth-mpc-signer",
        "hwmodel": vm.hwmodel,
        "dbgstat": vm.dbgstat,
        "rtmr1": [vm.rtmr1],
        "rtmr2": [vm.rtmr2],
        "max_age_seconds": 300,
    });
    let file = |name: &str, contents: String| {
        let path = cluster.dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.display().to_string()
    };
    let flags = [
        "--pq-dealer-policy".to_string(),
        file("policy.json", policy.to_string()),
        "--pq-dealer-jwks".to_string(),
        file("jwks.json", serde_json::to_string(&issuer.jwks()).unwrap()),
    ];
    for node in [0, 1, C] {
        network.restart_node_with_more_args(node, &flags);
    }
    network.wait_for_ready(&[0, 1, C]);
    network.stop_node(D);
    cluster.approve(&[0, 1, C], &[0, 1, C, E]);
    cluster.replace(0, D, E);

    network.wait_until("the helpers to refuse a node that is not attested", || {
        let refused = |node: &usize| {
            cluster
                .stopped(*node)
                .is_some_and(|(state, _)| state == "stopped")
        };
        [0, 1, C].iter().all(refused)
    });
    for node in [0, 1, C] {
        let (_, reason) = cluster.stopped(node).unwrap();
        assert!(
            reason.contains("the new keyholder is not a sealed node"),
            "{reason}"
        );
        assert_eq!(network.count(node, "this node's part is sealed"), 0);
    }
    let status = cluster.status(0);
    let attempt = &status["attempt"];
    assert_eq!(
        (&attempt["entrant"], &attempt["helped"]),
        (&json!(true), &json!([]))
    );
    assert_eq!(
        status["holders"][cluster.share(D)],
        json!(cluster.identities[D])
    );
    assert!(!cluster.proves(E));
}

/// The same with sealed nodes (the fake `gcp-tdx` platform), each with the policy of the nodes'
/// image. The dealer attests its manifest. E, a sealed follower, attests the attempt, every
/// helper checks that before it seals its part, and E takes the share and signs.
#[test]
fn helpers_with_a_policy_give_the_share_to_a_sealed_follower() {
    let dir = test_dir("sealed");
    let switch = silence(&dir).display().to_string();
    let env = move |node| match node {
        C => vec![(
            "ETH_MPC_SIGNER_NO_PARTIALS_FILE".to_string(),
            switch.clone(),
        )],
        _ => Vec::new(),
    };
    let vault = |gcp: &crate::harness::gcp::FakeGcp, node| gcp.vault_args(node);
    let (network, gcp, _operator, _statements) = crate::tee::network_with_followers(1, vault, env);
    let file = |name: &str, contents: String| {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.display().to_string()
    };
    let policy = file("policy.json", serde_json::to_string(&gcp.policy()).unwrap());
    let jwks = file("jwks.json", serde_json::to_string(&gcp.jwks()).unwrap());
    for node in network.all() {
        let approved = approvals(&dir, node).display().to_string();
        let flags = ["--pq-dealer-policy", &policy, "--pq-dealer-jwks", &jwks];
        let flags = flags.into_iter().chain(["--approved-reshares", &approved]);
        let flags: Vec<String> = flags.map(str::to_string).collect();
        network.restart_node_with_more_args(node, &flags);
    }
    let cluster = Cluster::over(network, dir, "approved.pq-r2-sealed", VOTERS);
    let network = &cluster.network;
    let verified =
        |node: usize, what: &str| network.count(node, &format!("attestation of {what} verifies"));
    for node in [0, 1, D] {
        assert!(verified(node, "the manifest") > 0, "node {node}");
    }

    network.stop_node(D);
    cluster.approve(&[0, 1, C], &[0, 1, C, E]);
    cluster.replace(0, D, E);
    cluster.wait_holder(&[0, 1, C, E], D, E);
    for node in [0, 1, C] {
        assert!(verified(node, "the attempt") > 0, "node {node}");
        assert_eq!(network.count(node, "this node's part is sealed"), 1);
    }

    // C answers no signing step: the signature is A's, B's and E's. E gives the proofs.
    std::fs::write(silence(&cluster.dir), b"").unwrap();
    assert_eq!(cluster.sign(0, 0x22), 1);
    assert!(cluster.proves(E));
    std::fs::remove_file(silence(&cluster.dir)).unwrap();
}

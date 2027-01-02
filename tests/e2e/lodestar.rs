//! A leanXMSS key of the cluster behind a real validator client: Lodestar's `orb-devnet-1` with
//! `integration/lodestar/lodestar.patch`, through `mpc-gateway`, on a devnet of one beacon node
//! that forks from Heze into Izar (the post-quantum fork, with PQ Orbit) at epoch 1. Needs
//! Docker, Python 3 and about 17 minutes:
//!
//! ```sh
//! integration/lodestar/run.sh tools DIR
//! LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e lodestar_validates -- --ignored --nocapture
//! ```
//!
//! `LODESTAR_VRF_DEPTH=full` gives the key the validator's whole VRF tree, 2^32 slots, in place
//! of the test's 2^10. Every node builds it, for tens of minutes, and the genesis must come
//! after: `LODESTAR_GENESIS_DELAY` seconds from the start (default 5400 then, 60 otherwise).
//!
//! `LODESTAR_EL=geth` runs go-ethereum as the execution client, in place of Lodestar's mock:
//! the validator's payloads must then be blocks of its chain, which pay the policy's recipient.
//!
//! `LODESTAR_ORBIT=1` puts the validator outside the core, where most validators of a real
//! network are: a core of the 16 richest validators, and an orbit of 24 drawn each epoch from
//! the 48 others. The validator then attests about every second epoch and proposes about once
//! an epoch. The test runs until it has the rewards of an epoch of each kind and a block of the
//! validator, up to an hour. With `LODESTAR_EL=geth` the payloads also carry withdrawals.
//!
//! `LODESTAR_REGISTER=1` is the migration of a validator that exists, on a network that already
//! runs. The validator starts with its BLS key only, which the cluster has as an imported key
//! (docs/key-import.md) and signs with until the fork: every duty of Heze, the fork before.
//! Meanwhile its withdrawal address sends the cluster's proof of possession of the leanXMSS key
//! to the EIP-8483 contract, in place of a registration in the genesis, and the upgrade to
//! Izar, at epoch 4 then, gives the validator the key. The execution client is the go-ethereum
//! of the post-quantum devnets, which has Bogota, or with `LODESTAR_EL=reth` their Reth. About
//! 30 minutes.
//!
//! `LODESTAR_FAULTS=1` takes nodes from the cluster while the client signs, each step at the
//! start of an epoch after the fork: a keyholder stops for an epoch and comes back; then it is
//! lost for good, and the approvers give its share to a fifth node, which follows the committee
//! (`tests/e2e/pq_replace.rs`); then another keyholder answers no signing step, so that the new
//! one's part is needed. The chain must pay the validator's vote of each of these epochs, and
//! have a block for each slot it proposes in. With `LODESTAR_REGISTER` a keyholder also stops for
//! an epoch before the fork, while the cluster signs with the BLS key. Not with
//! `LODESTAR_ORBIT`. Six more minutes.
//!
//! `LODESTAR_ROTATE=1`, with `LODESTAR_REGISTER`, is the end of a key and the next one. After
//! Izar the chain takes no registration: a validator has its key for life, and the next key is
//! another validator's. The first key has 128 leaves here and runs out about eight epochs after
//! the fork; the node then answers `412`, and the validator signs no more. The cluster has a
//! second key, made before the genesis. The withdrawal address deposits 128 ETH for it, which
//! makes a second validator, and once the first key has no leaf left it sends the withdrawal
//! request of EIP-7002, which no key signs: the first validator exits and its balance is paid
//! out. The test ends when the chain has paid a vote of the second validator, has a block of it
//! that the next block builds on, and has paid the first one out. About 70 minutes. Not with
//! `LODESTAR_FAULTS`.
//!
//! `prysm_validates_with_the_clusters_leanxmss_key` is the same test with Prysm's beacon node
//! and validator clients (`integration/prysm`, with `prysm.patch` for the cluster's key), and
//! `teku_validates_with_the_clusters_leanxmss_key` with Teku (`integration/teku`, `teku.patch`).
//! They take the same options. Only Lodestar has a mock engine: their execution client is
//! go-ethereum unless another is named.

use crate::{
    eth2::activation,
    follower::identity,
    harness::{NODES, TestNetwork, http},
    import::{ACKNOWLEDGED, PUBKEY, interchange, split, write_secret},
    pq::install_within,
    pq_replace::{C, Cluster, D, E, approvals, silence},
    registrations::{A, policy, set_policy},
};
use eth_dvt_signer::import::envelope::ShareKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CEREMONY: &str = "approved.lodestar";
/// The client whose devnet script also serves the others' devnets.
const LODESTAR: &str = "lodestar";
const BEACON: &str = "127.0.0.1:9596";
const GATEWAY: &str = "127.0.0.1:9100";
const TIMEOUT: Duration = Duration::from_secs(5);
/// The gateway's metrics: its count of answered requests by duty.
const METRICS: &str = "127.0.0.1:9101";
/// What Lodestar asks a remote signer to sign with the leanXMSS key.
const DUTIES: [&str; 5] = [
    "ATTESTATION",
    "PAYLOAD_ATTESTATION_MESSAGE",
    "PROPOSER_PREFERENCES",
    "BLOCK_V2",
    "EXECUTION_PAYLOAD_ENVELOPE",
];
/// The JSON-RPC of the execution client, with `LODESTAR_EL=geth`.
const EXECUTION: &str = "127.0.0.1:8545";
/// The validator's index: the last one of the genesis.
const VALIDATOR: &str = "63";
/// Its balance in gwei, 8 times a local validator's: it proposes about every ninth block.
const BALANCE: &str = "256000000000";
/// With `LODESTAR_ORBIT`: half of a core validator's, 16 times the others', so that it is never
/// in the core and still proposes about once an epoch.
const ORBIT_BALANCE: &str = "512000000000";
/// Without `LODESTAR_REGISTER`: the BLS key the validator has until the fork, an epoch, which
/// nobody signs with.
const BLS: &str = "0xaf61f263addfb41c46d66e60ecfb598a5942f648f58718b6b4e4c92019fdb12328efbff98703134bcf28e9c1fab4bb60";
/// The forks of `integration/lodestar/config.yaml.in`, up to the epoch of Izar.
const FORKS: &str = "phase0=0x10000038@0,altair=0x20000038@0,bellatrix=0x30000038@0,\
     capella=0x40000038@0,deneb=0x50000038@0,electra=0x60000038@0,fulu=0x70000038@0,\
     gloas=0x80000038@0,heze=0x90000038@0,izar=0xa0000038@";
/// With `LODESTAR_REGISTER`: the ceremony of the validator's BLS key, [`PUBKEY`], which the
/// cluster imports.
const IMPORT: &str = "approved.lodestar-bls";
/// With `LODESTAR_ROTATE`: the ceremony of the next key and the index of its validator, the
/// deposit contract, and the contract that takes a withdrawal request (EIP-7002).
const NEXT: &str = "approved.lodestar-next";
const NEXT_VALIDATOR: &str = "64";
const DEPOSIT: &str = "0x00000000219ab540356cBB839Cbe05303d7705Fa";
const EXIT: &str = "0x00000961Ef480Eb55e80D19ad83579A64c007002";
/// What a client asks a remote signer to sign with a BLS key in Heze, whatever the validator is
/// drawn for: its vote, and its block with the RANDAO reveal and the payload's envelope.
/// The version of Heze in [`FORKS`].
const HEZE: &str = "0x90000038";
const BLS_DUTIES: [&str; 4] = [
    "ATTESTATION",
    "RANDAO_REVEAL",
    "BLOCK_V2",
    "EXECUTION_PAYLOAD_ENVELOPE",
];
/// The chain id of `genesis.json.in`, the contract that takes a validator's registration
/// (EIP-8483), and its fee.
const CHAIN: u64 = 3_151_908;
const CONTRACT: &str = "0x8874C93c00294137fc7f76089058d1cdf40A8483";
const FEE: &str = "0.0005ether";
/// The validator's withdrawal address then, and its private key: a key of this test.
const WITHDRAWAL: &str = "19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
const WITHDRAWAL_KEY: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// Runs the devnet script of `client`. Lodestar's also makes the genesis and sends the
/// transactions of every client's devnet.
fn run(client: &str, args: &[&str]) -> String {
    let script = format!("{}/integration/{client}/run.sh", env!("CARGO_MANIFEST_DIR"));
    let output = Command::new(script).args(args).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "run.sh {args:?}: {error}");
    String::from_utf8(output.stdout).unwrap()
}

/// Stops the devnet's containers, unless `LODESTAR_KEEP` is set.
struct Devnet(&'static str);

impl Drop for Devnet {
    fn drop(&mut self) {
        if std::env::var_os("LODESTAR_KEEP").is_none() {
            run(self.0, &["down"]);
        }
    }
}

/// `mpc-gateway` in front of the nodes: Lodestar signs and gets its VRF proofs through it.
struct Gateway(std::process::Child);

impl Gateway {
    /// `log`: its request log, a line for each request.
    fn start(nodes: &[String], network: &[String], log: &str) -> Self {
        // The gateway adds to the file it finds.
        let _ = std::fs::remove_file(log);
        let gateway = Command::new(env!("CARGO_BIN_EXE_mpc-gateway"))
            .args(["--listen", GATEWAY, "--allow-unattested"])
            .args(["--metrics-listen", METRICS, "--request-log", log])
            .args(["--nodes", &nodes.join(",")])
            .args(network)
            .spawn();
        let gateway = Self(gateway.unwrap());
        let start = Instant::now();
        let up = || {
            let address = GATEWAY.parse().unwrap();
            http::request(address, "GET", "/upcheck", None, TIMEOUT)
                .is_ok_and(|(status, _)| status == 200)
        };
        while !up() {
            assert!(start.elapsed() < Duration::from_secs(60), "no gateway");
            std::thread::sleep(Duration::from_millis(200));
        }
        gateway
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn beacon(method: &str, path: &str, body: Option<&str>) -> Option<Value> {
    let timeout = Duration::from_secs(20);
    match http::request(BEACON.parse().unwrap(), method, path, body, timeout) {
        Ok((200, body)) => serde_json::from_str(&body).ok(),
        _ => None,
    }
}

/// What the chain paid the validator `validator` for its attestation of `epoch`: only a vote a block
/// included, with its signature, is paid.
fn rewards(validator: &str, epoch: u64) -> Option<Value> {
    let path = format!("/eth/v1/beacon/rewards/attestations/{epoch}");
    let body = json!([validator]).to_string();
    let answer = beacon("POST", &path, Some(&body))?;
    Some(answer["data"]["total_rewards"][0].clone())
}

/// The slots of `epoch` in which the validator proposes. The node answers for the current epoch.
fn proposes(epoch: u64) -> Option<Vec<u64>> {
    let path = format!("/eth/v1/validator/duties/proposer/{epoch}");
    let duties = beacon("GET", &path, None)?["data"].as_array()?.clone();
    let own = duties
        .iter()
        .filter(|duty| duty["validator_index"] == VALIDATOR);
    Some(
        own.map(|duty| duty["slot"].as_str().unwrap().parse().unwrap())
            .collect(),
    )
}

/// What `rewards` has for `vote`, in gwei: nothing for a validator that had no duty.
fn gwei(rewards: &Value, vote: &str) -> i64 {
    rewards[vote]
        .as_str()
        .map_or(0, |gwei| gwei.parse().unwrap())
}

/// Whether the validator has an attester duty in `epoch`, which is to be in the epoch's
/// attesting set. The node answers for the current epoch and the next.
fn attests(epoch: u64) -> Option<bool> {
    let path = format!("/eth/v1/validator/duties/attester/{epoch}");
    let answer = beacon("POST", &path, Some(&json!([VALIDATOR]).to_string()))?;
    Some(!answer["data"].as_array()?.is_empty())
}

/// The validator's BLS key comes to the cluster as an operator brings a validator that exists
/// (docs/key-import.md): its keystore is split for the nodes in `keys`, each node takes its
/// share, and the approvers import its history, empty here, and activate it for the chain
/// `root`.
fn import_bls_key(network: &TestNetwork, keys: &Path, root: &str) {
    let (manifest, envelopes) = split(network, keys, IMPORT, "shares");
    assert_eq!(manifest["validator_public_key"], PUBKEY);
    let registration = json!({ "manifest": manifest });
    let (code, answer) = network.approved(0, "register-import", registration);
    assert_eq!(code, 200, "{answer}");
    let status = format!("/keys/import/{IMPORT}");
    for (node, envelope) in envelopes.iter().enumerate() {
        network.wait_until("the registration on every node", || {
            network.get(node, &status).0 == 200
        });
        let (code, answer) = network.post(node, "/keys/import/share", envelope);
        assert_eq!(code, 200, "{answer}");
    }
    let history = interchange(PUBKEY, root, json!([]), json!([]));
    let (code, answer) = network.approved(1, "import-history", json!({ "interchange": history }));
    assert_eq!(code, 200, "{answer}");
    network.wait_until("every share acknowledged", || {
        let ready = network.get(0, &status).1["ready_shares"].clone();
        ready.as_array().is_some_and(|ready| ready.len() == NODES)
    });
    let acknowledgment: Value = serde_json::from_str(ACKNOWLEDGED).unwrap();
    let activate = json!({
        "public_key": PUBKEY,
        "genesis_validators_root": root,
        "acknowledgment": acknowledgment,
    });
    let (code, answer) = network.approved(0, "activate", activate);
    assert_eq!(code, 200, "{answer}");
    for node in network.all() {
        network.wait_until("the BLS key's activation on every node", || {
            activation(network, node, PUBKEY).is_some()
        });
    }
}

/// The key's registration of EIP-8483, as an operator makes it on a running network. The
/// approvers approve the chain and the validator's BLS key, a node gives the contract's
/// calldata with the proof of possession, and the withdrawal address sends it with the fee. The
/// contract has the proof checked by a leanXMSS verifier in the EVM, the execution client hands
/// the request to the beacon chain, and the state then has `pq_data` for the validator.
fn register_key(network: &TestNetwork, genesis_at: u64, pq_data: &str) {
    let request = json!({ "ceremony_id": CEREMONY, "chain_id": CHAIN, "validator_pubkey": PUBKEY });
    assert_eq!(network.approved(0, "pq-register", request).0, 202);
    let registration = format!("/pq/registration/{CEREMONY}/{CHAIN}/{PUBKEY}");
    network.wait_until("a node signs the registration", || {
        network.get(1, &registration).0 == 200
    });
    // The proof does not sign the sweep threshold: the query names it, in ETH.
    let calldata = format!("{registration}?sweep_threshold=1024");
    let calldata = network.get(1, &calldata).1["calldata"].clone();
    // The execution chain moves from the genesis on. go-ethereum gives no receipt before it has
    // indexed its first blocks.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let limit = Duration::from_secs(genesis_at.saturating_sub(now.as_secs()) + 120);
    let start = Instant::now();
    let head = || {
        let head = execution("eth_blockNumber", json!([])).ok()?;
        u64::from_str_radix(head.as_str()?.trim_start_matches("0x"), 16).ok()
    };
    while head().is_none_or(|head| head < 2) {
        assert!(start.elapsed() < limit, "no execution block");
        std::thread::sleep(Duration::from_secs(1));
    }
    let calldata = calldata.as_str().unwrap();
    // The contract does check the proof: it takes this call, and not the same one with one bit
    // of the signature changed.
    let call = |data: &str| {
        let from = format!("0x{WITHDRAWAL}");
        let call =
            json!({ "from": from, "to": CONTRACT, "value": "0x1c6bf52634000", "data": data });
        execution("eth_call", json!([call, "latest"]))
    };
    let last = if calldata.ends_with('0') { "1" } else { "0" };
    let changed = format!("{}{last}", &calldata[..calldata.len() - 1]);
    assert_eq!(call(calldata), Ok(json!("0x")));
    let refused = call(&changed).expect_err("a changed proof");
    println!("the contract refuses a changed proof: {refused}");
    let receipt = run(LODESTAR, &["send", WITHDRAWAL_KEY, CONTRACT, FEE, calldata]);
    let receipt: Value = serde_json::from_str(&receipt).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    println!(
        "the registration is in the execution block {}, gas used {}",
        receipt["blockNumber"], receipt["gasUsed"]
    );
    let start = Instant::now();
    let registered = loop {
        let state = beacon("GET", "/eth/v2/debug/beacon/states/head", None);
        let registrations = state.map(|state| state["data"]["validator_pq_registrations"].clone());
        let registrations = registrations.as_ref().and_then(Value::as_array);
        let own = |registration: &&Value| registration["validator_index"] == VALIDATOR;
        if let Some(registered) = registrations.and_then(|all| all.iter().find(own)) {
            break registered.clone();
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "no registration in the state"
        );
        std::thread::sleep(Duration::from_secs(3));
    };
    println!("the beacon state has the registration: {registered}");
    assert_eq!(registered["pq_data"], pq_data);
    assert_eq!(registered["target_index"], VALIDATOR);
    assert_eq!(registered["sweep_threshold"], "1024");
}

/// The deposit that makes a validator of the leanXMSS key `key` (its 48-byte form) after Izar:
/// 128 ETH from the withdrawal address. A deposit has no signature then; the first 40 bytes of
/// its place are the key's VRF root (`apply_pending_deposit`, consensus-specs v1.7.3).
fn deposit(key: &str, vrf_root: &str) {
    use tree_hash::TreeHash as _;
    let bytes = |hex: &str| hex::decode(hex.trim_start_matches("0x")).unwrap();
    let credentials = format!("0x02{}{WITHDRAWAL}", "00".repeat(11));
    let mut signature = [0; 96];
    signature[..40].copy_from_slice(&bytes(vrf_root));
    let data = eth_dvt_signer::eth::types::DepositData {
        pubkey: bytes(key).try_into().unwrap(),
        withdrawal_credentials: bytes(&credentials).try_into().unwrap(),
        amount: 128_000_000_000,
        signature,
    };
    let hex = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
    let (signature, root) = (hex(&signature), hex(data.tree_hash_root().as_slice()));
    let call = "deposit(bytes,bytes,bytes,bytes32)";
    let args = [key, &credentials, &signature, &root];
    let mut send = vec!["send", WITHDRAWAL_KEY, DEPOSIT, "128ether", call];
    send.extend(args);
    let receipt: Value = serde_json::from_str(&run(LODESTAR, &send)).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
}

/// The validator `validator` as the head state has it, if it is there.
fn in_state(validator: &str) -> Option<Value> {
    let path = format!("/eth/v1/beacon/states/head/validators/{validator}");
    Some(beacon("GET", &path, None)?["data"].clone())
}

/// What the execution client answers to `method`, or why it has no result.
fn execution(method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let (address, timeout) = (EXECUTION.parse().unwrap(), Duration::from_secs(20));
    let answer = http::request(address, "POST", "/", Some(&body.to_string()), timeout);
    let (_, answer) = answer.map_err(|error| error.to_string())?;
    let answer: Value = serde_json::from_str(&answer).map_err(|error| error.to_string())?;
    answer.get("result").cloned().ok_or(answer.to_string())
}

/// The blocks of the validator `validator` in the slots `first` to `last` of the canonical chain: the hashes of
/// their payloads, how many of them have a child (every one but the chain's last block), and how
/// many of those children build on their payload.
fn proposals(validator: &str, first: u64, last: u64) -> (Vec<Value>, usize, usize) {
    // A slot without a block answers 404. A request that fails otherwise would leave a block
    // out of every check below without a word.
    let block = |slot: u64| {
        let (path, timeout) = (
            format!("/eth/v2/beacon/blocks/{slot}"),
            Duration::from_secs(20),
        );
        match http::request(BEACON.parse().unwrap(), "GET", &path, None, timeout) {
            Ok((200, body)) => {
                let block: Value = serde_json::from_str(&body).unwrap();
                Some(block["data"]["message"].clone())
            }
            Ok((404, _)) => None,
            other => panic!("the block of slot {slot}: {other:?}"),
        }
    };
    let bid = |block: &Value, field: &str| {
        block["body"]["signed_execution_payload_bid"]["message"][field].clone()
    };
    let chain: Vec<Value> = (first..=last).filter_map(block).collect();
    let own = |block: &Value| block["proposer_index"] == validator;
    let payloads = chain.iter().filter(|block| own(block));
    let payloads = payloads.map(|block| bid(block, "block_hash")).collect();
    let followed: Vec<_> = chain.windows(2).filter(|pair| own(&pair[0])).collect();
    let built_on =
        |pair: &&&[Value]| bid(&pair[1], "parent_block_hash") == bid(&pair[0], "block_hash");
    (
        payloads,
        followed.len(),
        followed.iter().filter(built_on).count(),
    )
}

#[test]
#[ignore = "Docker, a Lodestar image and 15 minutes"]
fn lodestar_validates_with_the_clusters_leanxmss_key() {
    validates(LODESTAR);
}

/// The same with Prysm's beacon node and validator clients (`integration/prysm`): the client of
/// the cluster's key has `prysm.patch`.
#[test]
#[ignore = "Docker, Prysm's images and 15 minutes"]
fn prysm_validates_with_the_clusters_leanxmss_key() {
    validates("prysm");
}

/// The same with Teku (`integration/teku`): one process is the beacon node, the local validators
/// and, with `teku.patch`, the client of the cluster's key.
#[test]
#[ignore = "Docker, Teku's image and 15 minutes"]
fn teku_validates_with_the_clusters_leanxmss_key() {
    validates("teku");
}

fn validates(client: &'static str) {
    let dir = PathBuf::from(std::env::var_os("LODESTAR_DIR").expect("LODESTAR_DIR"));
    let dir = dir.canonicalize().unwrap().display().to_string();
    // As `run.sh up` reads it. Another name would start the mock, and fail the test at its end.
    let register = std::env::var_os("LODESTAR_REGISTER").is_some();
    let el = match std::env::var("LODESTAR_EL").as_deref() {
        Ok("reth") => Some("reth"),
        // The contract's requests reach the beacon chain from Bogota on.
        _ if register => Some("bogota"),
        Ok("geth") => Some("geth"),
        // Only Lodestar has a mock engine.
        Ok("" | "mock") | Err(_) => (client != LODESTAR).then_some("geth"),
        Ok(other) => panic!("LODESTAR_EL={other}: geth, reth, or mock"),
    };
    let geth = el.is_some();
    let orbit = std::env::var_os("LODESTAR_ORBIT").is_some();
    let faults = std::env::var_os("LODESTAR_FAULTS").is_some();
    let rotate = std::env::var_os("LODESTAR_ROTATE").is_some();
    assert!(
        !rotate || (register && !faults),
        "LODESTAR_ROTATE is with LODESTAR_REGISTER, and not with LODESTAR_FAULTS"
    );
    assert!(
        !(orbit && (register || faults)),
        "LODESTAR_ORBIT with LODESTAR_REGISTER or LODESTAR_FAULTS"
    );
    // The epoch of Izar. A registration through the contract must be finalized before it.
    let fork: u64 = if register { 4 } else { 1 };
    let validator = |key: &str, vrf_root: &str| {
        let address = if register {
            WITHDRAWAL
        } else {
            &"11".repeat(20)
        };
        let balance = if orbit { ORBIT_BALANCE } else { BALANCE };
        // With the registration, a key the cluster has.
        let bls = if register { PUBKEY } else { BLS };
        let validator = format!("{bls}:0x02{}{address}:{balance}", "00".repeat(11));
        // Registered through the contract, the key is not in the genesis.
        if register {
            return validator;
        }
        format!("{validator}:{key}:{vrf_root}")
    };
    // The nodes pin the genesis before the key exists. Its validators root is that of the BLS
    // keys (the genesis is of Heze), so the leanXMSS key goes into the same genesis later.
    let whole = std::env::var("LODESTAR_VRF_DEPTH").is_ok_and(|depth| depth == "full");
    let delay = std::env::var("LODESTAR_GENESIS_DELAY").ok();
    let delay: u64 = delay.map_or(if whole { 5400 } else { 60 }, |delay| {
        delay.parse().unwrap()
    });
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let genesis_at = time.as_secs() + delay;
    let time = genesis_at.to_string();
    let genesis = |validator: &str| {
        let mut genesis = vec!["genesis", &dir, &time, validator];
        // With go-ethereum the core has 2,048 ETH each, and what it earns is swept: the
        // payloads then carry withdrawals, which the mock engine does not build.
        genesis.extend(orbit.then_some(if geth { "orbit-swept" } else { "orbit" }));
        genesis.extend(register.then_some("contract"));
        run(LODESTAR, &genesis)
    };
    let node = |byte: &str| format!("0x{}", byte.repeat(40));
    let root = genesis(&validator(&node("01"), &node("02")));
    let root = root.trim();
    let args = [
        "--eth-genesis-time",
        &time,
        "--eth-seconds-per-slot",
        "6",
        "--eth-genesis-validators-root",
        root,
        "--eth-fork-schedule",
        &format!("{FORKS}{fork}"),
    ];
    let args = args.map(str::to_string).to_vec();
    // A node opens its share of an imported key with a key of its own.
    let keys = PathBuf::from(format!("{dir}/import"));
    let share_key = |node: usize| keys.join(format!("node-{node}.key"));
    if register {
        let _ = std::fs::remove_dir_all(&keys);
        std::fs::create_dir_all(&keys).unwrap();
        for node in 0..NODES {
            write_secret(&share_key(node), ShareKey::generate().to_file().as_bytes());
        }
    }
    // With the faults: each operator's approvals of a replacement, and the switch that makes C
    // answer no signing step (`tests/e2e/pq_replace.rs`).
    let reshares = PathBuf::from(format!("{dir}/reshares"));
    let _ = std::fs::remove_dir_all(&reshares);
    std::fs::create_dir_all(&reshares).unwrap();
    let node_args = |node: usize| {
        let mut args = Vec::new();
        if register && node < NODES {
            args.push("--share-encryption-key".to_string());
            args.push(share_key(node).display().to_string());
        }
        if faults {
            args.push("--approved-reshares".to_string());
            args.push(approvals(&reshares, node).display().to_string());
        }
        args
    };
    // The slots are of this hour, so a node that starts again has its restart floor, as in
    // production (the other tests sign for slots long past, and run without it).
    let env = |node: usize| {
        let mut env = vec![(
            "ETH_MPC_SIGNER_NO_RESTART_FLOOR".to_string(),
            "0".to_string(),
        )];
        if faults && node == C {
            let switch = silence(&reshares).display().to_string();
            env.push(("ETH_MPC_SIGNER_NO_PARTIALS_FILE".to_string(), switch));
        }
        env
    };
    // With the faults, a fifth node follows the committee: E, which takes the share of D.
    let followers = usize::from(faults);
    let network =
        TestNetwork::start_with_followers(NODES, followers, args.clone(), node_args, env, |_| true);
    network.wait_for_ready(&network.all());
    // The key must be there before the genesis, which has it.
    let (started, limit) = (Instant::now(), Duration::from_secs(delay.max(120) - 30));
    let depth = (!whole).then_some(10);
    // With the key change, a key that runs out within the hour.
    let log_leaves = if rotate { 7 } else { 10 };
    let (key, public) = install_within(&network, CEREMONY, (1, log_leaves, depth), limit);
    println!("the key is installed after {:?}", started.elapsed());
    let identities = network.all().into_iter();
    let identities = identities.map(|node| identity(&network, node)).collect();
    let cluster = Cluster {
        network,
        dir: reshares.clone(),
        ceremony: CEREMONY,
        key: public,
        identities,
    };
    let network = &cluster.network;
    let status = network.get(0, &format!("/pq/status/{CEREMONY}")).1;
    let field = |name: &str| status[name].as_str().unwrap().to_string();
    let (public_key, vrf_root) = (field("public_key"), field("vrf_root"));
    assert_eq!(genesis(&validator(&public_key, &vrf_root)).trim(), root);
    let activate = |key: &str| {
        let body = json!({ "public_key": key, "genesis_validators_root": root });
        let (code, activated) = network.approved(0, "activate", body);
        assert_eq!(code, 200, "{activated}");
        for node in network.all() {
            network.wait_until("the activation on every node", || {
                activation(network, node, key).is_some()
            });
        }
    };
    activate(&key);
    // With the key change the cluster has the next key already: the key as the client names
    // it, and its VRF root.
    let next = rotate.then(|| {
        let (next, _) = install_within(network, NEXT, (1, 10, Some(10)), limit);
        activate(&next);
        let status = network.get(0, &format!("/pq/status/{NEXT}")).1;
        (next, status["vrf_root"].as_str().unwrap().to_string())
    });
    let of_client = match &next {
        Some((next, _)) => format!("{key},{next}"),
        None => key.clone(),
    };

    // The preferences and envelopes of its proposals pay the policy's recipient.
    set_policy(network, 0, policy(&[A]), &network.all());

    let url = |node| format!("http://{}", network.http_addr(node));
    let nodes: Vec<_> = network.all().into_iter().map(url).collect();
    let log = format!("{dir}/gateway.jsonl");
    let _gateway = Gateway::start(&nodes, &args, &log);
    let _devnet = Devnet(client);
    let gateway = format!("http://{GATEWAY}");
    let mut up = vec!["up", &dir, &gateway, &of_client];
    up.extend(el);
    // The client signs with the BLS key too, at the same signer.
    up.extend(register.then_some(PUBKEY));
    run(client, &up);
    if register {
        // A node takes a key's history once the chain has a current slot: from the genesis on.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        std::thread::sleep(Duration::from_secs(
            genesis_at.saturating_sub(now.as_secs()) + 1,
        ));
        import_bls_key(network, &keys, root);
        println!("the cluster has the validator's BLS key, activated for the chain");
        let pq_data = format!("{public_key}{}", vrf_root.trim_start_matches("0x"));
        register_key(network, genesis_at, &pq_data);
    }
    // The rewards of an epoch are known two epochs later. The client finds the validator's new
    // key after the fork, so the fork's epoch may be missed.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let until_genesis = Duration::from_secs(genesis_at.saturating_sub(now.as_secs()));
    println!("the devnet is up {until_genesis:?} before its genesis");
    let start = Instant::now();
    // In the core the validator attests in every epoch, and the second epoch after the fork is
    // enough. Outside it the
    // node says in each epoch whether the validator is drawn: the test goes on until it has the
    // rewards of an epoch with a duty and of one without. The node gives the rewards of an
    // epoch two epochs later and for two epochs only, so they are kept as they come.
    let (mut drawn, mut paid) = (BTreeMap::new(), BTreeMap::new());
    // The faults, each at the start of its epoch.
    let mut steps = vec![
        (fork + 1, "D stops"),
        (fork + 2, "D is back"),
        (fork + 3, "D is lost, and E takes its share"),
        (fork + 4, "C answers no signing step"),
    ];
    if register {
        steps.splice(0..0, [(1, "D stops"), (2, "D is back")]);
    }
    let mut steps = steps.into_iter().filter(|_| faults).peekable();
    // In the core the test ends with the rewards of this epoch: the second one after the fork,
    // or the one in which E's part is needed.
    let end = fork + if faults { 4 } else { 2 };
    // The epochs in which the validator must miss nothing: what the chain paid for its vote, and
    // the slots it proposes in. With the registration, the epochs before the fork, in which the
    // cluster signs with the BLS key: not the last one, whose votes cross the fork. With the
    // faults, every epoch from the first fault on.
    let mut required: BTreeMap<u64, (Option<Value>, Option<Vec<u64>>)> = BTreeMap::new();
    required.extend(
        (1..fork - 1)
            .filter(|_| register)
            .map(|epoch| (epoch, (None, None))),
    );
    required.extend(
        (fork + 1..=end)
            .filter(|_| faults)
            .map(|epoch| (epoch, (None, None))),
    );
    // The key change: 0 before the deposit, 1 until the first key has no leaf left, then 2. What
    // the node last said of each validator, and the first epoch the chain paid the next one for.
    let (mut rotation, mut seen, mut next_paid) = (0, BTreeMap::new(), None);
    let (last, slots) = loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let epoch = now.saturating_sub(genesis_at) / (32 * 6);
        for (&of, (paid, proposed)) in &mut required {
            if paid.is_none() {
                *paid = rewards(VALIDATOR, of);
            }
            if proposed.is_none() && of == epoch {
                *proposed = proposes(epoch);
            }
        }
        if !orbit && !rotate && rewards(VALIDATOR, end).is_some() {
            break (end, (end + 2) * 32 - 1);
        }
        if let Some((next, vrf_root)) = &next {
            // The node has the rewards of an epoch for two epochs: kept as they come.
            if !paid.contains_key(&end)
                && let Some(rewards) = rewards(VALIDATOR, end)
            {
                paid.insert(end, rewards);
            }
            if rotation == 0 && epoch >= fork {
                deposit(next, vrf_root);
                println!("epoch {epoch}: 128 ETH deposited for the next key");
                rotation = 1;
            }
            let left = network.get(0, &format!("/pq/status/{CEREMONY}")).1;
            if rotation == 1 && left["leaves_remaining"] == 0 {
                // EIP-7002: the validator's key, and an amount of zero for a full exit. No key
                // of the validator signs it: the withdrawal address sends it.
                let request = format!("{key}{}", "00".repeat(8));
                let receipt = run(LODESTAR, &["send", WITHDRAWAL_KEY, EXIT, "1wei", &request]);
                let receipt: Value = serde_json::from_str(&receipt).unwrap();
                assert_eq!(receipt["status"], "0x1", "{receipt}");
                println!("epoch {epoch}: the key has no leaf left; the withdrawal request is sent");
                rotation = 2;
            }
            for validator in [VALIDATOR, NEXT_VALIDATOR] {
                let Some(state) = in_state(validator) else {
                    continue;
                };
                let status = state["status"].clone();
                let before = seen.insert(validator, state);
                if before.is_none_or(|before| before["status"] != status) {
                    println!("epoch {epoch}: validator {validator} is {status}");
                }
            }
            if next_paid.is_none()
                && let Some(of) = epoch.checked_sub(2)
                && let Some(rewards) = rewards(NEXT_VALIDATOR, of)
                && gwei(&rewards, "source") > 0
                && gwei(&rewards, "target") > 0
            {
                println!("epoch {of}: the chain paid the next validator's vote: {rewards}");
                next_paid = Some(of);
            }
            // The end: the first validator is paid out, and the next one votes and proposes.
            let first = seen.get(VALIDATOR);
            let paid_out = first.is_some_and(|state| state["status"] == "withdrawal_done");
            if let Some(of) = next_paid
                && paid.contains_key(&end)
                && paid_out
                && proposals(NEXT_VALIDATOR, of * 32, epoch * 32 + 31).1 > 0
            {
                break (end, (end + 2) * 32 - 1);
            }
        }
        if let Some((_, step)) = steps.next_if(|(due, _)| epoch >= *due) {
            let started = Instant::now();
            match step {
                "D stops" => network.stop_node(D),
                "D is back" => {
                    network.start_node(D);
                    network.wait_for_ready(&[D]);
                }
                "C answers no signing step" => std::fs::write(silence(&reshares), b"").unwrap(),
                // The approvers replace the keyholder, and the operator of each helper approves
                // the key's holders after it (`tests/e2e/pq_replace.rs`).
                "D is lost, and E takes its share" => {
                    network.stop_node(D);
                    cluster.replace(0, D, E);
                    cluster.approve(&[0, 1, C], &[0, 1, C, E]);
                    cluster.wait_holder(&[0, 1, C, E], D, E);
                }
                other => unreachable!("{other}"),
            }
            println!("epoch {epoch}: {step}, after {:?}", started.elapsed());
        }
        // From the fork on, a transfer for each block or two: the validator's payloads then
        // carry transactions.
        if register && epoch >= fork {
            run(LODESTAR, &["send", WITHDRAWAL_KEY, A, "1wei"]);
        }
        // The upgrade gave the validator the registered key, which it does only for a
        // registration of a finalized slot.
        let state = format!("/eth/v1/beacon/states/head/validators/{VALIDATOR}");
        if register
            && epoch > fork
            && let Some(validator) = beacon("GET", &state, None)
        {
            let pubkey = validator["data"]["validator"]["pubkey"].as_str().unwrap();
            let registered = pubkey.ends_with(public_key.trim_start_matches("0x"));
            assert!(
                registered,
                "the upgrade did not take the registration: {validator}"
            );
        }
        if orbit
            && epoch >= 1
            && !drawn.contains_key(&epoch)
            && let Some(duty) = attests(epoch)
        {
            println!("epoch {epoch}: an attester duty: {duty}");
            drawn.insert(epoch, duty);
        }
        for &epoch in drawn.keys().filter(|&&epoch| epoch >= 2) {
            if !paid.contains_key(&epoch)
                && let Some(rewards) = rewards(VALIDATOR, epoch)
            {
                paid.insert(epoch, rewards);
            }
        }
        // Outside the core the validator proposes about once an epoch: the test also waits for
        // a block of it that another follows.
        let known = |duty| {
            let of = |epoch: &&u64| drawn.get(*epoch) == Some(&duty);
            paid.keys().rfind(of).copied()
        };
        if let (Some(with), Some(without)) = (known(true), known(false))
            && proposals(VALIDATOR, 32, epoch * 32 + 31).1 > 0
        {
            break (with.max(without), epoch * 32 + 31);
        }
        let minutes = match (orbit, rotate) {
            (true, _) => 60,
            (_, true) => 100,
            _ => 21 + 4 * (end - 2),
        };
        let limit = until_genesis + Duration::from_secs(minutes * 60);
        assert!(start.elapsed() < limit, "no rewards yet: {drawn:?}");
        std::thread::sleep(Duration::from_secs(5));
    };
    // Read now, while `drawn` has the current epoch: what the gateway was asked so far.
    let metrics = http::request(METRICS.parse().unwrap(), "GET", "/metrics", None, TIMEOUT);
    let metrics = metrics.expect("the gateway's metrics").1;
    let log = std::fs::read_to_string(&log).expect("the gateway's request log");
    // Only a vote a block included, with its signature, is paid; a validator that is not drawn
    // gains and loses nothing.
    for epoch in 1..=last {
        let paid = paid
            .get(&epoch)
            .cloned()
            .or_else(|| rewards(VALIDATOR, epoch));
        println!("epoch {epoch}: {paid:?}");
        let gwei = |vote: &str| {
            let gwei = paid.as_ref().and_then(|paid| paid[vote].as_str());
            gwei.map_or(0, |gwei| gwei.parse().unwrap())
        };
        match drawn
            .get(&epoch)
            .copied()
            .or((!orbit && epoch == end).then_some(true))
        {
            Some(true) if epoch > fork => {
                assert!(gwei("source") > 0 && gwei("target") > 0, "epoch {epoch}");
            }
            Some(false) if epoch > fork => {
                let votes = ["head", "source", "target"];
                assert!(
                    votes.iter().all(|vote| gwei(vote) == 0_i64),
                    "epoch {epoch}"
                );
            }
            _ => {}
        }
    }
    let left = network.get(0, &format!("/pq/status/{CEREMONY}")).1["leaves_remaining"].clone();
    println!("leaves remaining: {left}");
    let (mut payloads, followed, built_on) = proposals(VALIDATOR, fork * 32, slots);
    let blocks = payloads.len();
    println!(
        "blocks of the validator: {blocks}, with a block after them: {followed}, which builds on \
         their payload: {built_on}"
    );
    // Before the fork with the BLS key, and through the faults: the chain paid the validator's
    // vote of each of these epochs. Its blocks in the slots it proposed in are counted.
    let mut missed = 0;
    for (epoch, (paid, proposed)) in &required {
        let paid = paid.as_ref().expect("the rewards of the epoch");
        let proposed = proposed.as_ref().expect("the proposer duties of the epoch");
        let made = proposed
            .iter()
            .filter(|&&slot| proposals(VALIDATOR, slot, slot).0.len() == 1);
        let made = made.count();
        println!(
            "epoch {epoch}: {paid}, {made} blocks in the validator's {} slots",
            proposed.len()
        );
        assert!(
            gwei(paid, "source") > 0 && gwei(paid, "target") > 0,
            "epoch {epoch}"
        );
        // Before the fork a block takes two signatures of the cluster, the RANDAO reveal and
        // the block's, one after the other: with Prysm it is out 2 s into its slot, and some
        // are left out of the chain. Not counted: the slots are the devnet's, of 6 seconds.
        if *epoch > fork {
            missed += proposed.len() - made;
        }
    }
    // Each fault may cost a block, and no more. A block is due 1.5 s into a slot of the devnet's
    // 6 seconds, its payload soon after, and a signature is late for that in two cases. The
    // first view that a stopped node leads waits for the leader's timeout, 2 s, once. And with
    // D's place in the committee empty and C silent at once, a signature may take over a second.
    let lost = missed + followed - built_on;
    let allowed = if faults { 3 } else { 0 };
    println!("blocks lost, missed or not built on: {lost}, and {allowed} allowed");
    assert!(followed > 0 && lost <= allowed);
    let requests = log
        .lines()
        .map(|line| serde_json::from_str(line).expect(line));
    let requests: Vec<Value> = requests.collect();
    // E holds the share of D and gives the validator's VRF proofs. The gateway's attempts show
    // which node it asked, and what a node that was down or without a share answered.
    if faults {
        let status = cluster.status(0);
        let holder = &status["holders"][cluster.share(D)];
        assert_eq!(holder, &json!(cluster.identities[E]), "{status}");
        assert!(cluster.proves_slot(E, slots));
        let mut attempts = BTreeMap::new();
        for attempt in requests
            .iter()
            .flat_map(|request| request["attempts"].as_array().unwrap())
        {
            let node = nodes
                .iter()
                .position(|node| attempt["backend"] == json!(node));
            // A node that is down gives no status.
            let answer = attempt
                .get("status")
                .map_or("no answer".into(), Value::to_string);
            *attempts.entry((node, answer)).or_insert(0) += 1;
        }
        for ((node, answer), count) in &attempts {
            println!("the gateway's attempts at node {node:?}: {answer}: {count}");
        }
    }
    // The key change: the first key ended, and the node refused what the client asked of it
    // then; the cluster signed for the next validator with the next key.
    if let Some((next, _)) = &next {
        let status = |ceremony: &str| network.get(0, &format!("/pq/status/{ceremony}")).1;
        assert_eq!(status(CEREMONY)["leaves_remaining"], 0);
        let next_status = status(NEXT);
        println!(
            "leaves remaining of the next key: {}",
            next_status["leaves_remaining"]
        );
        let state = in_state(NEXT_VALIDATOR).expect("the next validator");
        let public_key = next_status["public_key"].as_str().unwrap();
        let pubkey = state["validator"]["pubkey"].as_str().unwrap();
        assert!(
            pubkey.ends_with(public_key.trim_start_matches("0x")),
            "{state}"
        );
        println!("the next validator: {state}");
        println!("the first validator: {}", seen[VALIDATOR]);
        let mut answers = BTreeMap::new();
        for request in &requests {
            let of = [(&key, "the first key"), (next, "the next key")];
            let of = of
                .iter()
                .find(|(key, _)| request["validator"] == json!(key));
            if let Some((_, of)) = of {
                let kind = ["type", "status"].map(|field| request[field].to_string());
                *answers.entry((*of, kind)).or_insert(0) += 1;
            }
        }
        for ((of, [kind, status]), count) in &answers {
            println!("{of}: {kind} answered {status}: {count}");
        }
        let refused =
            |(of, [_, status]): &(&str, [String; 2])| *of == "the first key" && status == "412";
        assert!(
            answers.keys().any(refused),
            "no refusal for the key without a leaf"
        );
        for duty in ["ATTESTATION", "BLOCK_V2"] {
            let signed = ("the next key", [json!(duty).to_string(), "200".to_string()]);
            assert!(
                answers.contains_key(&signed),
                "no {duty} signed with the next key"
            );
        }
    }
    // The migration: until the fork the cluster signed for the same validator with its BLS key,
    // and the chain built on its blocks, whose payloads the envelopes reveal.
    if register {
        let (with_bls, followed, built_on) = proposals(VALIDATOR, 1, fork * 32 - 1);
        println!(
            "before the fork, blocks of the validator: {}, with a block after them: {followed}, \
             which builds on their payload: {built_on}",
            with_bls.len()
        );
        // Prysm `dd5846af` cannot ask a remote signer for Heze's envelope with a BLS key: it maps
        // Gloas's execution requests, which a Heze envelope does not have ("execution requests
        // is nil"). Its blocks before the fork are in the chain without their payloads.
        let reveals = client != "prysm";
        assert!(followed > 0 && (built_on == followed || !reveals));
        if reveals {
            payloads.extend(with_bls);
        }
        let mut answers = BTreeMap::new();
        for request in requests
            .iter()
            .filter(|request| request["validator"] == PUBKEY)
        {
            let kind = ["type", "fork_version", "status"].map(|field| request[field].to_string());
            *answers.entry(kind).or_insert(0) += 1;
        }
        for ([kind, version, status], count) in &answers {
            println!("the BLS key: {kind} of the fork {version} answered {status}: {count}");
        }
        let envelope = |duty: &&str| reveals || *duty != "EXECUTION_PAYLOAD_ENVELOPE";
        for duty in BLS_DUTIES.into_iter().filter(envelope) {
            let signed = [json!(duty), json!(HEZE), json!(200)].map(|field| field.to_string());
            assert!(
                answers.contains_key(&signed),
                "no {duty} signed with the BLS key"
            );
        }
    }
    // The cluster signed every kind of duty: the chain shows the votes and the blocks, the
    // gateway's count also the PTC votes and the proposer preferences.
    let counts = |line: &&str| line.starts_with("mpc_gateway_requests_total");
    metrics
        .lines()
        .filter(counts)
        .for_each(|line| println!("{line}"));
    for duty in DUTIES {
        let signed = format!("mpc_gateway_requests_total{{type=\"{duty}\",status=\"200\"}}");
        assert!(metrics.contains(&signed), "no {duty} signed");
    }
    // Outside the core: no vote was signed in an epoch without a duty. An epoch with one has
    // one attestation and at most one PTC vote, in the slot of the validator's committee.
    if orbit {
        let duties = drawn.values().filter(|&&duty| duty).count();
        for vote in ["ATTESTATION", "PAYLOAD_ATTESTATION_MESSAGE"] {
            // Signed ones: before the fork Prysm's client asks for the validator's BLS key,
            // which the cluster does not have.
            let signed = |request: &&Value| request["type"] == vote && request["status"] == 200;
            let epoch = |request: &Value| request["slot"].as_u64().expect("a slot") / 32;
            let epochs: Vec<u64> = requests.iter().filter(signed).map(epoch).collect();
            println!("{vote}: signed in epochs {epochs:?}, {duties} epochs with a duty");
            let idle = |epoch: &&u64| drawn.get(*epoch) == Some(&false);
            assert_eq!(
                epochs.iter().find(idle),
                None,
                "{vote}: no duty in that epoch"
            );
            assert!(epochs.len() <= duties, "{vote}: {epochs:?} > {duties}");
        }
    }
    // With a real execution client each of those payloads is a block of its chain, and pays
    // the recipient of the registration policy, which the cluster signed the preferences for.
    if geth {
        let head = execution("eth_blockNumber", json!([])).expect("the execution client");
        println!("the execution chain's head: {head}");
        let (mut withdrawals, mut transactions) = (0, 0);
        for hash in &payloads {
            let block = execution("eth_getBlockByHash", json!([hash, false]));
            let block = block.expect("the execution client");
            assert!(!block.is_null(), "no execution block {hash}");
            assert_eq!(block["miner"], A, "{block}");
            withdrawals += block["withdrawals"].as_array().map_or(0, Vec::len);
            transactions += block["transactions"].as_array().map_or(0, Vec::len);
        }
        println!(
            "in the validator's payloads: {withdrawals} withdrawals, {transactions} transactions"
        );
        // The core's balances are swept from the fork on, so the envelopes that the cluster
        // signed are of payloads with withdrawals. With the registration's account sending
        // transfers, they are of payloads with transactions.
        assert!(!orbit || withdrawals > 0);
        assert!(!register || transactions > 0);
    }
}

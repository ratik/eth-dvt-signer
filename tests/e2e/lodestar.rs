//! A leanXMSS key of the cluster behind a real validator client: Lodestar's `orb-devnet-1` with
//! `integration/lodestar/lodestar.patch`, through `mpc-gateway`, on a devnet of one beacon node
//! that forks from Heze into Izar (the post-quantum fork, with PQ Orbit) at epoch 1. Needs
//! Docker, Python 3 and about 17 minutes:
//!
//! ```sh
//! integration/lodestar/run.sh tools DIR
//! LODESTAR_DIR=DIR cargo test --release --features test-hooks,pq --test e2e lodestar -- --ignored --nocapture
//! ```
//!
//! `LODESTAR_VRF_DEPTH=full` gives the key the validator's whole VRF tree, 2^32 slots, in place
//! of the test's 2^10. Every node builds it, for tens of minutes, and the genesis must come
//! after: `LODESTAR_GENESIS_DELAY` seconds from the start (default 5400 then, 60 otherwise).
//!
//! `LODESTAR_EL=geth` runs go-ethereum as the execution client, in place of Lodestar's mock:
//! the validator's payloads must then be blocks of its chain, which pay the policy's recipient.

use crate::{
    eth2::activation,
    harness::{NODES, TestNetwork, http},
    pq::install_within,
    registrations::{A, policy, set_policy},
};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CEREMONY: &str = "approved.lodestar";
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
/// The BLS key the validator has until the fork, which nobody signs with (epoch 0 has no duty of
/// the cluster).
const BLS: &str = "0xaf61f263addfb41c46d66e60ecfb598a5942f648f58718b6b4e4c92019fdb12328efbff98703134bcf28e9c1fab4bb60";
/// The forks of `integration/lodestar/config.yaml.in`.
const FORKS: &str = "phase0=0x10000038@0,altair=0x20000038@0,bellatrix=0x30000038@0,\
     capella=0x40000038@0,deneb=0x50000038@0,electra=0x60000038@0,fulu=0x70000038@0,\
     gloas=0x80000038@0,heze=0x90000038@0,izar=0xa0000038@1";

fn run(args: &[&str]) -> String {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/integration/lodestar/run.sh");
    let output = Command::new(script).args(args).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "run.sh {args:?}: {error}");
    String::from_utf8(output.stdout).unwrap()
}

/// Stops the devnet's containers, unless `LODESTAR_KEEP` is set.
struct Devnet;

impl Drop for Devnet {
    fn drop(&mut self) {
        if std::env::var_os("LODESTAR_KEEP").is_none() {
            run(&["down"]);
        }
    }
}

/// `mpc-gateway` in front of the nodes: Lodestar signs and gets its VRF proofs through it.
struct Gateway(std::process::Child);

impl Gateway {
    fn start(nodes: &[String], network: &[String]) -> Self {
        let gateway = Command::new(env!("CARGO_BIN_EXE_mpc-gateway"))
            .args(["--listen", GATEWAY, "--allow-unattested"])
            .args(["--metrics-listen", METRICS])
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

/// What the chain paid the validator for its attestation of `epoch`: only a vote a block
/// included, with its signature, is paid.
fn rewards(epoch: u64) -> Option<Value> {
    let path = format!("/eth/v1/beacon/rewards/attestations/{epoch}");
    let body = json!([VALIDATOR]).to_string();
    let answer = beacon("POST", &path, Some(&body))?;
    Some(answer["data"]["total_rewards"][0].clone())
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

/// The validator's blocks up to the slot `last` of the canonical chain: the hashes of their
/// payloads, how many of them have a child (every one but the chain's last block), and how many
/// of those children build on their payload.
fn proposals(last: u64) -> (Vec<Value>, usize, usize) {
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
    let chain: Vec<Value> = (32..=last).filter_map(block).collect();
    let own = |block: &Value| block["proposer_index"] == VALIDATOR;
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
    let dir = PathBuf::from(std::env::var_os("LODESTAR_DIR").expect("LODESTAR_DIR"));
    let dir = dir.canonicalize().unwrap().display().to_string();
    // As `run.sh up` reads it. Another name would start the mock, and fail the test at its end.
    let geth = match std::env::var("LODESTAR_EL").as_deref() {
        Ok("geth") => true,
        Ok("" | "mock") | Err(_) => false,
        Ok(other) => panic!("LODESTAR_EL={other}: geth, or mock"),
    };
    let validator = |key: &str, vrf_root: &str| {
        let address = format!("0x02{}{}", "00".repeat(11), "11".repeat(20));
        format!("{BLS}:{address}:{BALANCE}:{key}:{vrf_root}")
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
    let genesis = |validator: &str| run(&["genesis", &dir, &time, validator]);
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
        FORKS,
    ];
    let args = args.map(str::to_string).to_vec();
    let network = TestNetwork::start_with_args(NODES, args.clone(), |_| Vec::new());
    network.wait_for_ready(&network.all());
    // The key must be there before the genesis, which has it.
    let (started, limit) = (Instant::now(), Duration::from_secs(delay.max(120) - 30));
    let depth = (!whole).then_some(10);
    let (key, _) = install_within(&network, CEREMONY, (1, 10, depth), limit);
    println!("the key is installed after {:?}", started.elapsed());
    let status = network.get(0, &format!("/pq/status/{CEREMONY}")).1;
    let field = |name: &str| status[name].as_str().unwrap().to_string();
    let validator = validator(&field("public_key"), &field("vrf_root"));
    assert_eq!(genesis(&validator).trim(), root);
    let body = json!({ "public_key": key, "genesis_validators_root": root });
    let (code, activated) = network.approved(0, "activate", body);
    assert_eq!(code, 200, "{activated}");
    for node in network.all() {
        network.wait_until("the activation on every node", || {
            activation(&network, node, &key).is_some()
        });
    }

    // The preferences and envelopes of its proposals pay the policy's recipient.
    set_policy(&network, 0, policy(&[A]), &network.all());

    let url = |node| format!("http://{}", network.http_addr(node));
    let nodes: Vec<_> = network.all().into_iter().map(url).collect();
    let _gateway = Gateway::start(&nodes, &args);
    let _devnet = Devnet;
    let gateway = format!("http://{GATEWAY}");
    let mut up = vec!["up", &dir, &gateway, &key];
    up.extend(geth.then_some("geth"));
    run(&up);
    // The rewards of an epoch are known two epochs later. The client finds the validator's new
    // key after the fork, so epoch 1 may be missed.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let until_genesis = Duration::from_secs(genesis_at.saturating_sub(now.as_secs()));
    println!("the devnet is up {until_genesis:?} before its genesis");
    let start = Instant::now();
    let paid = loop {
        if let Some(paid) = rewards(3) {
            break paid;
        }
        let limit = until_genesis + Duration::from_secs(25 * 60);
        assert!(start.elapsed() < limit, "no epoch 3");
        std::thread::sleep(Duration::from_secs(5));
    };
    for epoch in 1..=3 {
        println!("epoch {epoch}: {:?}", rewards(epoch));
    }
    let left = network.get(0, &format!("/pq/status/{CEREMONY}")).1["leaves_remaining"].clone();
    println!("leaves remaining: {left}");
    let (payloads, followed, built_on) = proposals(5 * 32 - 1);
    let blocks = payloads.len();
    println!(
        "blocks of the validator: {blocks}, with a block after them: {followed}, which builds on \
         their payload: {built_on}"
    );
    assert!(followed > 0 && built_on == followed);
    // The cluster signed every kind of duty: the chain shows the votes and the blocks, the
    // gateway's count also the PTC votes and the proposer preferences.
    let metrics = http::request(METRICS.parse().unwrap(), "GET", "/metrics", None, TIMEOUT);
    let metrics = metrics.expect("the gateway's metrics").1;
    let requests = |line: &&str| line.starts_with("mpc_gateway_requests_total");
    metrics
        .lines()
        .filter(requests)
        .for_each(|line| println!("{line}"));
    for duty in DUTIES {
        let signed = format!("mpc_gateway_requests_total{{type=\"{duty}\",status=\"200\"}}");
        assert!(metrics.contains(&signed), "no {duty} signed");
    }
    // With a real execution client each of those payloads is a block of its chain, and pays
    // the recipient of the registration policy, which the cluster signed the preferences for.
    if geth {
        let head = execution("eth_blockNumber", json!([])).expect("the execution client");
        println!("the execution chain's head: {head}");
        for hash in &payloads {
            let block = execution("eth_getBlockByHash", json!([hash, false]));
            let block = block.expect("the execution client");
            assert!(!block.is_null(), "no execution block {hash}");
            assert_eq!(block["miner"], A, "{block}");
        }
    }
    let paid = |vote: &str| paid[vote].as_str().unwrap().parse::<i64>().unwrap();
    assert!(paid("source") > 0 && paid("target") > 0);
}

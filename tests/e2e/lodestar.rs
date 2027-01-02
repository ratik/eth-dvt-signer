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
//! `LODESTAR_REGISTER=1` registers the key through the EIP-8483 contract, as on a network that
//! already runs, in place of a registration in the genesis. The validator starts with its BLS
//! key only; its withdrawal address sends the cluster's proof of possession to the contract,
//! and the upgrade to Izar, at epoch 4 then, gives the validator the key. The execution client
//! is the go-ethereum of the post-quantum devnets, which has Bogota, or with `LODESTAR_EL=reth`
//! their Reth. About 30 minutes.
//!
//! `prysm_validates_with_the_clusters_leanxmss_key` is the same test with Prysm's beacon node
//! and validator clients (`integration/prysm`, with `prysm.patch` for the cluster's key), and
//! `teku_validates_with_the_clusters_leanxmss_key` with Teku (`integration/teku`, `teku.patch`).
//! They take the same options. Only Lodestar has a mock engine: their execution client is
//! go-ethereum unless another is named.

use crate::{
    eth2::activation,
    harness::{NODES, TestNetwork, http},
    pq::install_within,
    registrations::{A, policy, set_policy},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::PathBuf,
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
/// The BLS key the validator has until the fork, which nobody signs with: the validator does no
/// duty before Izar.
const BLS: &str = "0xaf61f263addfb41c46d66e60ecfb598a5942f648f58718b6b4e4c92019fdb12328efbff98703134bcf28e9c1fab4bb60";
/// The forks of `integration/lodestar/config.yaml.in`, up to the epoch of Izar.
const FORKS: &str = "phase0=0x10000038@0,altair=0x20000038@0,bellatrix=0x30000038@0,\
     capella=0x40000038@0,deneb=0x50000038@0,electra=0x60000038@0,fulu=0x70000038@0,\
     gloas=0x80000038@0,heze=0x90000038@0,izar=0xa0000038@";
/// With `LODESTAR_REGISTER`: the chain id of `genesis.json.in`, the contract that takes a
/// validator's registration (EIP-8483), and its fee.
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

/// What the chain paid the validator for its attestation of `epoch`: only a vote a block
/// included, with its signature, is paid.
fn rewards(epoch: u64) -> Option<Value> {
    let path = format!("/eth/v1/beacon/rewards/attestations/{epoch}");
    let body = json!([VALIDATOR]).to_string();
    let answer = beacon("POST", &path, Some(&body))?;
    Some(answer["data"]["total_rewards"][0].clone())
}

/// Whether the validator has an attester duty in `epoch`, which is to be in the epoch's
/// attesting set. The node answers for the current epoch and the next.
fn attests(epoch: u64) -> Option<bool> {
    let path = format!("/eth/v1/validator/duties/attester/{epoch}");
    let answer = beacon("POST", &path, Some(&json!([VALIDATOR]).to_string()))?;
    Some(!answer["data"].as_array()?.is_empty())
}

/// The key's registration of EIP-8483, as an operator makes it on a running network. The
/// approvers approve the chain and the validator's BLS key, a node gives the contract's
/// calldata with the proof of possession, and the withdrawal address sends it with the fee. The
/// contract has the proof checked by a leanXMSS verifier in the EVM, the execution client hands
/// the request to the beacon chain, and the state then has `pq_data` for the validator.
fn register_key(network: &TestNetwork, genesis_at: u64, pq_data: &str) {
    let request = json!({ "ceremony_id": CEREMONY, "chain_id": CHAIN, "validator_pubkey": BLS });
    assert_eq!(network.approved(0, "pq-register", request).0, 202);
    let registration = format!("/pq/registration/{CEREMONY}/{CHAIN}/{BLS}");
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
    assert!(
        !(register && orbit),
        "LODESTAR_REGISTER with LODESTAR_ORBIT"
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
        let validator = format!("{BLS}:0x02{}{address}:{balance}", "00".repeat(11));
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
    let network = TestNetwork::start_with_args(NODES, args.clone(), |_| Vec::new());
    network.wait_for_ready(&network.all());
    // The key must be there before the genesis, which has it.
    let (started, limit) = (Instant::now(), Duration::from_secs(delay.max(120) - 30));
    let depth = (!whole).then_some(10);
    let (key, _) = install_within(&network, CEREMONY, (1, 10, depth), limit);
    println!("the key is installed after {:?}", started.elapsed());
    let status = network.get(0, &format!("/pq/status/{CEREMONY}")).1;
    let field = |name: &str| status[name].as_str().unwrap().to_string();
    let (public_key, vrf_root) = (field("public_key"), field("vrf_root"));
    assert_eq!(genesis(&validator(&public_key, &vrf_root)).trim(), root);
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
    let log = format!("{dir}/gateway.jsonl");
    let _gateway = Gateway::start(&nodes, &args, &log);
    let _devnet = Devnet(client);
    let gateway = format!("http://{GATEWAY}");
    let mut up = vec!["up", &dir, &gateway, &key];
    up.extend(el);
    run(client, &up);
    if register {
        let pq_data = format!("{public_key}{}", vrf_root.trim_start_matches("0x"));
        register_key(&network, genesis_at, &pq_data);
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
    let (last, slots) = loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let epoch = now.saturating_sub(genesis_at) / (32 * 6);
        if !orbit && rewards(fork + 2).is_some() {
            break (fork + 2, (fork + 4) * 32 - 1);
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
                && let Some(rewards) = rewards(epoch)
            {
                paid.insert(epoch, rewards);
            }
        }
        // Outside the core the validator proposes about once an epoch: the test also waits for
        // a block of it that another follows.
        let known = |duty| paid.keys().rfind(|&epoch| drawn[epoch] == duty).copied();
        if let (Some(with), Some(without)) = (known(true), known(false))
            && proposals(epoch * 32 + 31).1 > 0
        {
            break (with.max(without), epoch * 32 + 31);
        }
        let minutes = if orbit { 60 } else { 21 + 4 * fork };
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
        let paid = paid.get(&epoch).cloned().or_else(|| rewards(epoch));
        println!("epoch {epoch}: {paid:?}");
        let gwei = |vote: &str| {
            let gwei = paid.as_ref().and_then(|paid| paid[vote].as_str());
            gwei.map_or(0, |gwei| gwei.parse().unwrap())
        };
        match drawn
            .get(&epoch)
            .copied()
            .or((!orbit && epoch == fork + 2).then_some(true))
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
    let (payloads, followed, built_on) = proposals(slots);
    let blocks = payloads.len();
    println!(
        "blocks of the validator: {blocks}, with a block after them: {followed}, which builds on \
         their payload: {built_on}"
    );
    assert!(followed > 0 && built_on == followed);
    // The cluster signed every kind of duty: the chain shows the votes and the blocks, the
    // gateway's count also the PTC votes and the proposer preferences.
    let requests = |line: &&str| line.starts_with("mpc_gateway_requests_total");
    metrics
        .lines()
        .filter(requests)
        .for_each(|line| println!("{line}"));
    for duty in DUTIES {
        let signed = format!("mpc_gateway_requests_total{{type=\"{duty}\",status=\"200\"}}");
        assert!(metrics.contains(&signed), "no {duty} signed");
    }
    // Outside the core: no vote was signed in an epoch without a duty. An epoch with one has
    // one attestation and at most one PTC vote, in the slot of the validator's committee.
    if orbit {
        let duties = drawn.values().filter(|&&duty| duty).count();
        let log: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).expect(line))
            .collect();
        for vote in ["ATTESTATION", "PAYLOAD_ATTESTATION_MESSAGE"] {
            // Signed ones: before the fork Prysm's client asks for the validator's BLS key,
            // which the cluster does not have.
            let signed = |request: &&Value| request["type"] == vote && request["status"] == 200;
            let epoch = |request: &Value| request["slot"].as_u64().expect("a slot") / 32;
            let epochs: Vec<u64> = log.iter().filter(signed).map(epoch).collect();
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

//! Parsing of Web3Signer signing requests (`eth::web3signer`), on fixtures shaped as Lighthouse
//! v8.3.2 sends them (`tests/fixtures/web3signer/README.md`).

use eth_dvt_signer::eth::{
    duty::{AggregateAndProof, Duty, DutyKind, format_root},
    web3signer::{ParseError, parse_identifier, parse_request},
};
use serde_json::{Value, json};
use std::path::Path;

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/web3signer")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn parse(value: &Value) -> Result<eth_dvt_signer::eth::web3signer::Request, ParseError> {
    parse_request(value.to_string().as_bytes())
}

#[test]
fn lighthouse_requests_parse_and_reproduce_their_signing_roots() {
    let cases = [
        ("block_v2_electra.json", DutyKind::BlockProposal),
        ("attestation.json", DutyKind::Attestation),
        ("randao_reveal.json", DutyKind::RandaoReveal),
        ("aggregation_slot.json", DutyKind::AggregationSlot),
        (
            "aggregate_and_proof_phase0.json",
            DutyKind::AggregateAndProof,
        ),
        (
            "aggregate_and_proof_electra.json",
            DutyKind::AggregateAndProof,
        ),
        (
            "sync_committee_message.json",
            DutyKind::SyncCommitteeMessage,
        ),
        (
            "sync_committee_selection_proof.json",
            DutyKind::SyncSelectionProof,
        ),
        (
            "contribution_and_proof.json",
            DutyKind::ContributionAndProof,
        ),
        ("voluntary_exit.json", DutyKind::VoluntaryExit),
    ];
    for (name, kind) in cases {
        let value = fixture(name);
        let request = parse(&value).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(request.duty.kind(), kind, "{name}");
        let expected = value["signingRoot"].as_str().unwrap();
        assert_eq!(
            format_root(&request.signing_root.unwrap()),
            expected,
            "{name}"
        );
        assert_eq!(
            format_root(&request.duty.signing_root(&request.fork)),
            expected,
            "{name}: computed root"
        );
    }
}

#[test]
fn the_attestation_shape_selects_the_aggregate_fork() {
    // Lighthouse sends `AGGREGATE_AND_PROOF` for every fork: `committee_bits` means Electra.
    let phase0 = parse(&fixture("aggregate_and_proof_phase0.json")).unwrap();
    assert!(matches!(
        phase0.duty,
        Duty::AggregateAndProof(AggregateAndProof::Phase0(_))
    ));
    let electra = parse(&fixture("aggregate_and_proof_electra.json")).unwrap();
    assert!(matches!(
        electra.duty,
        Duty::AggregateAndProof(AggregateAndProof::Electra(_))
    ));
    // The same objects under `AGGREGATE_AND_PROOF_V2`, versioned.
    // The fork name in any case: Nimbus v26.10 sends `electra`.
    for (name, version, expected) in [
        ("aggregate_and_proof_phase0.json", "DENEB", &phase0),
        ("aggregate_and_proof_phase0.json", "deneb", &phase0),
        ("aggregate_and_proof_electra.json", "FULU", &electra),
        ("aggregate_and_proof_electra.json", "electra", &electra),
        ("aggregate_and_proof_electra.json", "Fulu", &electra),
    ] {
        let mut value = fixture(name);
        let data = value["aggregate_and_proof"].take();
        value["type"] = json!("AGGREGATE_AND_PROOF_V2");
        value["aggregate_and_proof"] = json!({ "version": version, "data": data });
        assert_eq!(&parse(&value).unwrap(), expected, "{version}");
    }
    // A version whose shape does not match the data is refused.
    let mut value = fixture("aggregate_and_proof_electra.json");
    let data = value["aggregate_and_proof"].take();
    value["type"] = json!("AGGREGATE_AND_PROOF_V2");
    value["aggregate_and_proof"] = json!({ "version": "DENEB", "data": data });
    assert!(matches!(parse(&value), Err(ParseError::Invalid(_))));
}

#[test]
fn unsupported_requests_are_refused() {
    let unsupported = |value: Value| {
        assert!(
            matches!(parse(&value), Err(ParseError::Unsupported(_))),
            "{value}: {:?}",
            parse(&value)
        );
    };
    for version in ["PHASE0", "ALTAIR", "JOVIAN", "FUTURE"] {
        let mut value = fixture("block_v2_electra.json");
        value["beacon_block"]["version"] = json!(version);
        unsupported(value);
    }
    // A whole block instead of its header.
    let mut value = fixture("block_v2_electra.json");
    value["beacon_block"]["block"] = json!({ "slot": "0" });
    unsupported(value);
    for kind in [
        "BLOCK",
        "BUILDER_REQUEST_AUTH",
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF_V9",
        "EXECUTION_PAYLOAD_BID",
    ] {
        let mut value = fixture("randao_reveal.json");
        value["type"] = json!(kind);
        unsupported(value);
    }
    let mut value = fixture("aggregate_and_proof_phase0.json");
    let data = value["aggregate_and_proof"].take();
    value["type"] = json!("AGGREGATE_AND_PROOF_V2");
    value["aggregate_and_proof"] = json!({ "version": "JOVIAN", "data": data });
    unsupported(value);
}

#[test]
fn malformed_requests_are_refused() {
    let invalid = |value: Value, what: &str| {
        assert!(
            matches!(parse(&value), Err(ParseError::Invalid(_))),
            "{what}: {:?}",
            parse(&value)
        );
    };
    let mut value = fixture("attestation.json");
    value.as_object_mut().unwrap().remove("fork_info");
    invalid(value, "missing fork_info");

    let mut value = fixture("attestation.json");
    value["fork_info"]["fork"]["current_version"] = json!("0x000001");
    invalid(value, "3-byte fork version");

    let mut value = fixture("attestation.json");
    value["fork_info"]["genesis_validators_root"] = json!("04700007");
    invalid(value, "root without 0x");

    let mut value = fixture("attestation.json");
    value["attestation"]["slot"] = json!("-1");
    invalid(value, "negative slot");

    let mut value = fixture("attestation.json");
    value["attestation"]["slot"] = json!("18446744073709551616");
    invalid(value, "slot above u64");

    let mut value = fixture("attestation.json");
    value["attestation"]["extra"] = json!("1");
    invalid(value, "unknown attestation field");

    let mut value = fixture("attestation.json");
    value["type"] = json!("BLOCK_V2");
    invalid(value, "object of another type");

    let mut value = fixture("attestation.json");
    value["signingRoot"] = json!("0x1234");
    invalid(value, "short signing root");

    // Minimal-preset sizes (Web3Signer's own contribution example): mainnet only.
    let mut value = fixture("contribution_and_proof.json");
    value["contribution_and_proof"]["contribution"]["aggregation_bits"] = json!("0x24");
    invalid(value, "Bitvector[8] aggregation bits");

    invalid(json!("not an object"), "not an object");
    assert!(matches!(
        parse_request(b"{not json"),
        Err(ParseError::Invalid(_))
    ));

    // Boundary values are accepted as they are.
    let mut value = fixture("attestation.json");
    value["attestation"]["slot"] = json!("18446744073709551615");
    value["attestation"]["target"]["epoch"] = json!("18446744073709551615");
    assert!(parse(&value).is_ok());
}

#[test]
fn field_name_variants_of_web3signer_examples_are_accepted() {
    // Some Web3Signer examples use camelCase fork fields; integers may come unquoted.
    let mut value = fixture("aggregation_slot.json");
    value["fork_info"] = json!({
        "fork": { "previousVersion": "0x00000001", "currentVersion": "0x00000001", "epoch": 1 },
        "genesis_validators_root": "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673",
    });
    let request = parse(&value).unwrap();
    assert_eq!(
        format_root(&request.duty.signing_root(&request.fork)),
        value["signingRoot"].as_str().unwrap()
    );
    // No signingRoot: accepted, nothing to compare.
    let mut value = fixture("randao_reveal.json");
    value.as_object_mut().unwrap().remove("signingRoot");
    assert_eq!(parse(&value).unwrap().signing_root, None);
}

#[test]
fn identifiers_are_48_byte_hex_keys() {
    let key = format!("0x{}", "ab".repeat(48));
    assert_eq!(parse_identifier(&key).unwrap(), [0xab; 48]);
    for bad in [
        "",
        "0x",
        &"ab".repeat(48),
        &format!("0x{}", "ab".repeat(47)),
        "0xzz",
    ] {
        assert!(parse_identifier(bad).is_err(), "{bad}");
    }
}

#[test]
fn block_headers_of_every_supported_fork_reproduce_their_roots() {
    // Lighthouse v8.3.2 (`Web3SignerObject::beacon_block`) sends `block_header` from Bellatrix on,
    // with `fork_at_epoch(block epoch)` as the fork. Roots from `ssz_roots.py`, which shares no
    // code with the signer.
    for (fork, current_version) in [
        ("bellatrix", [2, 0, 0, 0]),
        ("capella", [3, 0, 0, 0]),
        ("deneb", [4, 0, 0, 0]),
        ("electra", [5, 0, 0, 0]),
        ("fulu", [6, 0, 0, 0]),
    ] {
        let value = fixture(&format!("block_v2_mainnet_{fork}.json"));
        let request = parse(&value).unwrap_or_else(|err| panic!("{fork}: {err}"));
        assert_eq!(request.duty.kind(), DutyKind::BlockProposal, "{fork}");
        // The block is in its fork: the domain uses the current version.
        assert_eq!(
            request.fork.version_at(request.duty.epoch()),
            current_version,
            "{fork}"
        );
        let expected = value["signingRoot"].as_str().unwrap();
        assert_eq!(
            format_root(&request.duty.signing_root(&request.fork)),
            expected,
            "{fork}"
        );
    }
}

fn lighthouse(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/lighthouse")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Requests produced by Lighthouse v8.3.2's own code (`tests/fixtures/lighthouse/README.md`): the
/// parser accepts each supported one, and the signing root it computes is the one Lighthouse
/// computed.
#[test]
fn lighthouse_produced_requests_reproduce_lighthouse_roots() {
    let cases = [
        ("block_v2_bellatrix.json", DutyKind::BlockProposal),
        ("block_v2_capella.json", DutyKind::BlockProposal),
        ("block_v2_deneb.json", DutyKind::BlockProposal),
        ("block_v2_electra.json", DutyKind::BlockProposal),
        ("block_v2_fulu.json", DutyKind::BlockProposal),
        ("attestation.json", DutyKind::Attestation),
        ("randao_reveal.json", DutyKind::RandaoReveal),
        ("aggregation_slot.json", DutyKind::AggregationSlot),
        (
            "aggregate_and_proof_phase0.json",
            DutyKind::AggregateAndProof,
        ),
        (
            "aggregate_and_proof_electra.json",
            DutyKind::AggregateAndProof,
        ),
        (
            "sync_committee_message.json",
            DutyKind::SyncCommitteeMessage,
        ),
        (
            "sync_committee_selection_proof.json",
            DutyKind::SyncSelectionProof,
        ),
        (
            "contribution_and_proof.json",
            DutyKind::ContributionAndProof,
        ),
        ("voluntary_exit.json", DutyKind::VoluntaryExit),
    ];
    for (name, kind) in cases {
        let value = lighthouse(name);
        let request = parse(&value).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(request.duty.kind(), kind, "{name}");
        assert_eq!(
            format_root(&request.duty.signing_root(&request.fork)),
            value["signingRoot"].as_str().unwrap(),
            "{name}: Lighthouse's root"
        );
    }
    // Lighthouse sends an Altair block whole: refused, not misread.
    assert!(matches!(
        parse(&lighthouse("block_v2_altair_full_block.json")),
        Err(ParseError::Unsupported(_))
    ));
}

#[test]
fn deposits_reproduce_the_web3signer_example_root() {
    // Web3Signer's DEPOSIT example (openapi-specs/eth2/signing/paths/sign.yaml).
    let value = json!({
        "type": "DEPOSIT",
        "signingRoot": "0x3a49cdd70862ee95fed10e7494a8caa16af1be2f53612fc74dad27260bb2d711",
        "deposit": {
            "pubkey": "0x8f82597c919c056571a05dfe83e6a7d32acf9ad8931be04d11384e95468cd68b40129864ae12745f774654bbac09b057",
            "withdrawal_credentials": "0x39722cbbf8b91a4b9045c5e6175f1001eac32f7fcd5eccda5c6e62fc4e638508",
            "amount": "32",
            "genesis_fork_version": "0x00000001"
        }
    });
    let request = parse(&value).unwrap();
    assert_eq!(request.duty.kind(), DutyKind::Deposit);
    assert_eq!(
        format_root(&request.duty.signing_root(&request.fork)),
        value["signingRoot"].as_str().unwrap()
    );
    // Fork-agnostic: no `fork_info`.
    let mut with_fork = value.clone();
    with_fork["fork_info"] = fixture("attestation.json")["fork_info"].clone();
    assert!(matches!(parse(&with_fork), Err(ParseError::Invalid(_))));
    let mut short_version = value;
    short_version["deposit"]["genesis_fork_version"] = json!("0x0001");
    assert!(matches!(parse(&short_version), Err(ParseError::Invalid(_))));
}

#[test]
fn registrations_parse_without_fork_info() {
    // Web3Signer's VALIDATOR_REGISTRATION example (its root: `tests/unit/eth/registration.rs`).
    let value = fixture("validator_registration.json");
    let request = parse(&value).unwrap();
    assert_eq!(request.duty.kind(), DutyKind::ValidatorRegistration);
    let registration = request.duty.registration().unwrap();
    assert_eq!(registration.gas_limit, 4_658_411_424_342_975_020);
    assert_eq!(registration.timestamp, 4_663_368_873_993_027_404);
    assert_eq!(
        format_root(&request.signing_root.unwrap()),
        value["signingRoot"].as_str().unwrap()
    );
    // The fork is the network's, put in by the API: the parser leaves none.
    assert_eq!(request.fork.fork.current_version, [0; 4]);
    // Sent with `fork_info`, an unknown field, a short address, an unquoted number: refused.
    let mut with_fork = value.clone();
    with_fork["fork_info"] = fixture("attestation.json")["fork_info"].clone();
    assert!(matches!(parse(&with_fork), Err(ParseError::Invalid(_))));
    let mut extra = value.clone();
    extra["validator_registration"]["builder"] = json!("0x00");
    assert!(matches!(parse(&extra), Err(ParseError::Invalid(_))));
    let mut short = value.clone();
    short["validator_registration"]["fee_recipient"] = json!("0x1234");
    assert!(matches!(parse(&short), Err(ParseError::Invalid(_))));
    let mut missing = value;
    missing["validator_registration"]
        .as_object_mut()
        .unwrap()
        .remove("timestamp");
    assert!(matches!(parse(&missing), Err(ParseError::Invalid(_))));
}

fn gloas_fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/gloas")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The Gloas request types of remote-signing-api v1.4.0, on Web3Signer's examples: each object
/// under `{"version": "GLOAS", "data": ...}`; an envelope reaches consensus as its summary, with
/// the full envelope's root.
#[test]
fn gloas_requests_parse() {
    let ptc = parse(&gloas_fixture(
        "web3signer_payload_attestation_message.json",
    ))
    .unwrap();
    let Duty::PayloadAttestation(data) = &ptc.duty else {
        panic!("a PTC vote: {:?}", ptc.duty)
    };
    assert_eq!((data.slot, data.payload_present), (1, true));
    assert_eq!(ptc.duty.kind(), DutyKind::PayloadAttestation);

    let preferences = parse(&gloas_fixture("web3signer_proposer_preferences.json")).unwrap();
    let Duty::ProposerPreferences(data) = &preferences.duty else {
        panic!("preferences: {:?}", preferences.duty)
    };
    assert_eq!(
        (data.proposal_slot, data.target_gas_limit),
        (32, 60_000_000)
    );
    // The domain epoch is the proposal's.
    assert_eq!(preferences.duty.epoch(), 1);

    let value = gloas_fixture("web3signer_execution_payload_envelope.json");
    let envelope = parse(&value).unwrap();
    let Duty::ExecutionPayloadEnvelope(summary) = &envelope.duty else {
        panic!("an envelope: {:?}", envelope.duty)
    };
    let full: eth_dvt_signer::eth::gloas::ExecutionPayloadEnvelope =
        serde_json::from_value(value["execution_payload_envelope"]["data"].clone()).unwrap();
    assert_eq!(**summary, full.summary().unwrap());
    assert_eq!(summary.slot_number, 1);
    assert_eq!(
        format!("0x{}", hex::encode(summary.fee_recipient)),
        "0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"
    );
    // Web3Signer's example is a builder's payload: parsed, but never a validator's to sign.
    assert!(!summary.self_built());
    assert!(envelope.duty.validate().is_err());

    // Blocks of Gloas come as their header, as before.
    let mut block = fixture("block_v2_electra.json");
    block["beacon_block"]["version"] = json!("GLOAS");
    assert_eq!(parse(&block).unwrap().duty.kind(), DutyKind::BlockProposal);
    // An AGGREGATE_AND_PROOF_V2 of Gloas: Electra's shape, the Gloas form.
    let mut aggregate = fixture("aggregate_and_proof_electra.json");
    let data = aggregate["aggregate_and_proof"].take();
    aggregate["type"] = json!("AGGREGATE_AND_PROOF_V2");
    aggregate["aggregate_and_proof"] = json!({ "version": "GLOAS", "data": data });
    assert!(matches!(
        parse(&aggregate).unwrap().duty,
        Duty::AggregateAndProof(AggregateAndProof::Gloas(_))
    ));

    // The fork name in any case, as for the other forks.
    block["beacon_block"]["version"] = json!("gloas");
    assert_eq!(parse(&block).unwrap().duty.kind(), DutyKind::BlockProposal);
    aggregate["aggregate_and_proof"]["version"] = json!("gloas");
    assert!(matches!(
        parse(&aggregate).unwrap().duty,
        Duty::AggregateAndProof(AggregateAndProof::Gloas(_))
    ));
    let mut ptc = gloas_fixture("web3signer_payload_attestation_message.json");
    ptc["payload_attestation_message"]["version"] = json!("gloas");
    assert_eq!(
        parse(&ptc).unwrap().duty.kind(),
        DutyKind::PayloadAttestation
    );
}

/// The post-quantum fork is `IZAR` (Lodestar's `orb-devnet-1`): only a build with `pq` reads it.
/// An envelope is read in its fork's form, never in the other's.
#[test]
fn the_post_quantum_fork_is_read_with_pq_only() {
    let mut block = fixture("block_v2_electra.json");
    block["beacon_block"]["version"] = json!("IZAR");
    let mut ptc = gloas_fixture("web3signer_payload_attestation_message.json");
    ptc["payload_attestation_message"]["version"] = json!("IZAR");
    let mut preferences = gloas_fixture("web3signer_proposer_preferences.json");
    preferences["proposer_preferences"]["version"] = json!("IZAR");
    for request in [&block, &ptc, &preferences] {
        assert_eq!(parse(request).is_ok(), cfg!(feature = "pq"));
    }
    let mut envelope = gloas_fixture("web3signer_execution_payload_envelope.json");
    envelope["execution_payload_envelope"]["version"] = json!("IZAR");
    assert!(parse(&envelope).is_err());
    let izar: Value =
        serde_json::from_str(include_str!("fixtures/izar/ExecutionPayloadEnvelope.json")).unwrap();
    let case = &izar["cases"][1];
    envelope["execution_payload_envelope"]["data"] = case["value"].clone();
    let parsed = parse(&envelope).map(|request| match request.duty {
        Duty::ExecutionPayloadEnvelope(summary) => {
            assert!(summary.self_built());
            format!("0x{}", hex::encode(summary.root()))
        }
        duty => panic!("an envelope: {duty:?}"),
    });
    assert_eq!(parsed.is_ok(), cfg!(feature = "pq"));
    if let Ok(root) = parsed {
        assert_eq!(json!(root), case["root"]);
    }
    envelope["execution_payload_envelope"]["version"] = json!("GLOAS");
    assert!(parse(&envelope).is_err());
}

/// Heze is the fork before Izar: a validator signs in it with its BLS key, a migrating one until
/// the upgrade. Its objects are Gloas's, but for the envelope: the execution requests have the
/// key registrations already, as Izar's.
#[test]
fn the_fork_before_the_post_quantum_one_is_read_with_pq_only() {
    let mut block = fixture("block_v2_electra.json");
    block["beacon_block"]["version"] = json!("HEZE");
    let mut ptc = gloas_fixture("web3signer_payload_attestation_message.json");
    ptc["payload_attestation_message"]["version"] = json!("heze");
    let mut aggregate = fixture("aggregate_and_proof_electra.json");
    let data = aggregate["aggregate_and_proof"].take();
    aggregate["type"] = json!("AGGREGATE_AND_PROOF_V2");
    aggregate["aggregate_and_proof"] = json!({ "version": "HEZE", "data": data });
    for request in [&block, &ptc, &aggregate] {
        assert_eq!(parse(request).is_ok(), cfg!(feature = "pq"), "{request}");
    }
    if let Ok(aggregate) = parse(&aggregate) {
        let gloas = matches!(
            aggregate.duty,
            Duty::AggregateAndProof(AggregateAndProof::Gloas(_))
        );
        assert!(gloas, "{:?}", aggregate.duty);
    }
    // The envelope: Izar's form and its root, not Gloas's.
    let mut envelope = gloas_fixture("web3signer_execution_payload_envelope.json");
    envelope["execution_payload_envelope"]["version"] = json!("HEZE");
    assert!(parse(&envelope).is_err());
    let izar: Value =
        serde_json::from_str(include_str!("fixtures/izar/ExecutionPayloadEnvelope.json")).unwrap();
    let case = &izar["cases"][1];
    envelope["execution_payload_envelope"]["data"] = case["value"].clone();
    let parsed = parse(&envelope).map(|request| match request.duty {
        Duty::ExecutionPayloadEnvelope(summary) => format!("0x{}", hex::encode(summary.root())),
        duty => panic!("an envelope: {duty:?}"),
    });
    assert_eq!(parsed.is_ok(), cfg!(feature = "pq"));
    if let Ok(root) = parsed {
        assert_eq!(json!(root), case["root"]);
    }
}

/// A Gloas object must be exactly `{"version": "GLOAS", "data": ...}`, its data exactly the
/// specification's.
#[test]
fn malformed_gloas_requests_are_refused() {
    let base = gloas_fixture("web3signer_payload_attestation_message.json");
    let with = |change: &dyn Fn(&mut Value)| {
        let mut value = base.clone();
        change(&mut value);
        parse(&value)
    };
    assert!(matches!(
        with(&|value| value["payload_attestation_message"]["version"] = json!("FULU")),
        Err(ParseError::Unsupported(_))
    ));
    for change in [
        &(|value: &mut Value| {
            value["payload_attestation_message"]
                .as_object_mut()
                .unwrap()
                .remove("version");
        }) as &dyn Fn(&mut Value),
        &|value| value["payload_attestation_message"]["extra"] = json!(1),
        &|value| value["payload_attestation_message"]["data"]["extra"] = json!(1),
        &|value| value["payload_attestation_message"]["data"]["slot"] = json!("x"),
        &|value| {
            value["payload_attestation_message"]["data"]
                .as_object_mut()
                .unwrap()
                .remove("blob_data_available");
        },
        &|value| {
            value.as_object_mut().unwrap().remove("fork_info");
        },
    ] {
        assert!(
            matches!(with(change), Err(ParseError::Invalid(_))),
            "{:?}",
            with(change)
        );
    }
    // An envelope whose extra data is beyond `ByteList[32]`, or whose base fee is no uint256.
    let mut envelope = gloas_fixture("web3signer_execution_payload_envelope.json");
    let payload = &mut envelope["execution_payload_envelope"]["data"]["payload"];
    payload["extra_data"] = json!(format!("0x{}", "ab".repeat(33)));
    assert!(matches!(parse(&envelope), Err(ParseError::Invalid(_))));
    let mut envelope = gloas_fixture("web3signer_execution_payload_envelope.json");
    envelope["execution_payload_envelope"]["data"]["payload"]["base_fee_per_gas"] = json!("0x1");
    assert!(matches!(parse(&envelope), Err(ParseError::Invalid(_))));
}

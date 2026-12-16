//! Unit tests of `crate::pq::state`: a child module of it (`#[path]` in `src/pq/state.rs`), so
//! private items are in scope.

use super::*;
use crate::{
    dkg::ceremony::tests::{committee, signers},
    pq::{
        dealing::{Member, RecipientKey},
        threshold,
    },
};
use commonware_codec::DecodeExt as _;
use rand::{SeedableRng as _, rngs::StdRng};

/// The committee's signers in the order of their share indices, and a 3-of-4 ceremony of two
/// leaves that the first of them deals.
pub(crate) fn ceremony() -> (Vec<PrivateKey>, Config) {
    let mut signers = signers();
    signers.sort_by_key(|signer| signer.public_key());
    let config = Config {
        id: CeremonyId::new("approved.pq-1").unwrap(),
        threshold: 3,
        participants: committee(&signers),
        dealer: signers[0].public_key(),
        log_leaves: 1,
        withdrawal_credentials: [0x01; 32],
        vrf_depth: 4,
    };
    (signers, config)
}

/// Every command of a whole ceremony, in order: the start, the keyholders' keys, the manifest
/// of a key dealt for them, and the acknowledgments.
pub(crate) fn commands(signers: &[PrivateKey], config: &Config) -> Vec<Command> {
    let keys: Vec<_> = signers
        .iter()
        .map(|_| RecipientKey::generate().unwrap())
        .collect();
    let (n, t) = (signers.len() as u8, config.threshold);
    let mut cpk = Vec::new();
    let mut rng = StdRng::seed_from_u64(7);
    let dealt = threshold::deal(&mut rng, n, t, config.log_leaves, &mut cpk).unwrap();
    let record = cpk[..threshold::RECORD_LEN].try_into().unwrap();
    let first = dealt.public.proof(CHECK_LEAF, record).unwrap();
    let members = signers
        .iter()
        .zip(&keys)
        .map(|(signer, key)| Member {
            identity: signer.public_key(),
            recipient: key.public().digest(),
        })
        .collect();
    let root = vrf::Tree::build(&[9; 32], u32::from(config.vrf_depth), 0, 1).root();
    let manifest = Manifest::new(
        config.id.clone(),
        config.threshold,
        members,
        &dealt.public,
        root,
    );

    let mut commands = vec![Command::Start(config.clone())];
    for (signer, key) in signers.iter().zip(&keys) {
        let recipient = Recipient::sign(signer, config, key.public().clone());
        commands.push(Command::Recipient(recipient));
    }
    let signed = SignedManifest::sign(&signers[0], manifest.clone(), first);
    commands.push(Command::Manifest(signed));
    // Each keyholder's openings for the check of the key, as its node makes them.
    let digest = manifest.digest();
    let (base, message) = (check_base(&digest), check_message(&digest));
    let (randomizer, _) = manifest.key.grind(CHECK_LEAF, &base, &message).unwrap();
    for (signer, share) in signers.iter().zip(&dealt.shares) {
        let openings = quorums_of(n, t, share.index())
            .map(|quorum| {
                let key = &manifest.key;
                threshold::open(share, key, quorum, CHECK_LEAF, &randomizer, &message).unwrap()
            })
            .collect();
        commands.push(Command::Ready(Ready::sign(signer, &manifest, openings)));
    }
    commands
}

/// A state with the first `count` commands of the ceremony applied, and all its commands.
fn applied(count: usize) -> (State, Vec<PrivateKey>, Config, Vec<Command>) {
    let (signers, config) = ceremony();
    let commands = commands(&signers, &config);
    let mut state = State::default();
    for command in &commands[..count] {
        state.apply(command, &config.participants, 1).unwrap();
    }
    (state, signers, config, commands)
}

fn outsider() -> PrivateKey {
    let outsider = PrivateKey::from_seed(99);
    assert!(
        committee(&signers())
            .index(&outsider.public_key())
            .is_none()
    );
    outsider
}

#[test]
fn a_ceremony_installs_the_key_after_every_acknowledgment() {
    let (signers, config) = ceremony();
    let commands = commands(&signers, &config);
    let committee = &config.participants;
    let mut state = State::default();
    let expected = [
        Progress::Started,
        Progress::Recipient(0),
        Progress::Recipient(1),
        Progress::Recipient(2),
        Progress::Recipient(3),
        Progress::Manifest,
        Progress::Ready(0),
        Progress::Ready(1),
        Progress::Ready(2),
        Progress::Installed,
    ];
    for (command, progress) in commands.iter().zip(expected) {
        assert_eq!(&Command::decode(command.encode()).unwrap(), command);
        assert!(
            state
                .get(&config.id)
                .is_none_or(|ceremony| ceremony.installed().is_none())
        );
        assert_eq!(state.apply(command, committee, 5), Ok(progress));
        // The same command again changes nothing.
        let before = state.get(&config.id).unwrap().clone();
        assert!(state.apply(command, committee, 6).is_ok());
        assert_eq!(state.get(&config.id), Some(&before));
        assert_eq!(Ceremony::decode(before.encode()).unwrap(), before);
    }

    let ceremony = state.get(&config.id).unwrap();
    let (key, leaves) = ceremony.installed().unwrap();
    assert_eq!(key, ceremony.manifest().unwrap().key);
    // The check took the first leaf.
    assert_eq!(leaves.remaining(), 1);
    assert_eq!((ceremony.number, ceremony.height), (0, 5));
}

#[test]
fn a_start_needs_the_committee_a_supported_shape_and_a_dealer_among_it() {
    let (signers, config) = ceremony();
    let committee = &config.participants;
    let refused = |change: fn(&mut Config)| {
        let mut config = config.clone();
        change(&mut config);
        State::default().apply(&Command::Start(config), committee, 1)
    };
    assert_eq!(refused(|config| config.threshold = 2), Err(Refusal::Shape));
    assert_eq!(
        refused(|config| config.dealer = outsider().public_key()),
        Err(Refusal::Dealer)
    );
    assert_eq!(
        refused(|config| config.log_leaves = MAX_LOG_LEAVES + 1),
        Err(Refusal::Leaves)
    );
    assert_eq!(
        refused(|config| config.vrf_depth = 33),
        Err(Refusal::Leaves)
    );
    let others = crate::dkg::ceremony::tests::committee(&[signers[0].clone(), outsider()]);
    assert_eq!(
        State::default().apply(&Command::Start(config.clone()), &others, 1),
        Err(Refusal::Participants)
    );

    // The id is taken by the first configuration.
    let (mut state, ..) = applied(1);
    let mut other = config.clone();
    other.dealer = signers[1].public_key();
    assert_eq!(
        state.apply(&Command::Start(other), committee, 2),
        Err(Refusal::Conflict)
    );
}

#[test]
fn a_keyholder_publishes_one_key() {
    let (mut state, signers, config, commands) = applied(2);
    let committee = &config.participants;
    let key = || RecipientKey::generate().unwrap().public().clone();
    let apply = |state: &mut State, recipient: Recipient| {
        state.apply(&Command::Recipient(recipient), committee, 2)
    };

    // Keyholder 0 has a key: another one is refused.
    let second = Recipient::sign(&signers[0], &config, key());
    assert_eq!(apply(&mut state, second), Err(Refusal::Conflict));

    let stranger = Recipient::sign(&outsider(), &config, key());
    assert_eq!(apply(&mut state, stranger), Err(Refusal::NotParticipant));

    // Signed by keyholder 2, named as keyholder 1's.
    let mut forged = Recipient::sign(&signers[2], &config, key());
    forged.participant = signers[1].public_key();
    assert_eq!(apply(&mut state, forged), Err(Refusal::Signature));

    // Signed for another ceremony's configuration.
    let mut other = config.clone();
    other.log_leaves = 2;
    let mut replayed = Recipient::sign(&signers[1], &other, key());
    replayed.ceremony = config.id.clone();
    assert_eq!(apply(&mut state, replayed), Err(Refusal::Signature));

    let mut unknown = Recipient::sign(&signers[1], &config, key());
    unknown.ceremony = CeremonyId::new("approved.pq-2").unwrap();
    assert_eq!(apply(&mut state, unknown), Err(Refusal::Unknown));

    // Not every key is in: no manifest yet, and no acknowledgment.
    assert_eq!(state.apply(&commands[5], committee, 2), Err(Refusal::Step));
    assert_eq!(state.apply(&commands[6], committee, 2), Err(Refusal::Step));
    assert!(state.get(&config.id).unwrap().recipients().is_none());
}

#[test]
fn the_manifest_is_the_dealers_and_names_the_keyholders_keys() {
    let (mut state, signers, config, commands) = applied(5);
    let committee = &config.participants;
    let Command::Manifest(signed) = &commands[5] else {
        unreachable!()
    };
    let manifest = &signed.manifest;
    let apply = |state: &mut State, signer: &PrivateKey, manifest: &Manifest| {
        let signed = SignedManifest::sign(signer, manifest.clone(), signed.first.clone());
        state.apply(&Command::Manifest(signed), committee, 3)
    };

    // The first leaf's proof must be the key's.
    let mut other_leaf = signed.clone();
    other_leaf.first.path[0][0] ^= 1;
    assert_eq!(
        state.apply(&Command::Manifest(other_leaf), committee, 3),
        Err(Refusal::Manifest)
    );

    assert_eq!(
        apply(&mut state, &signers[1], manifest),
        Err(Refusal::Signature)
    );

    let changed: [fn(&mut Manifest); 4] = [
        |manifest| manifest.members[1].recipient[0] ^= 1,
        |manifest| manifest.members.swap(0, 1),
        |manifest| manifest.log_leaves = 2,
        |manifest| manifest.threshold = 4,
    ];
    for change in changed {
        let mut manifest = manifest.clone();
        change(&mut manifest);
        assert_eq!(
            apply(&mut state, &signers[0], &manifest),
            Err(Refusal::Manifest)
        );
    }

    assert_eq!(
        apply(&mut state, &signers[0], manifest),
        Ok(Progress::Manifest)
    );
    // The first manifest stands.
    let mut other = manifest.clone();
    other.public[0] ^= 1;
    assert_eq!(
        apply(&mut state, &signers[0], &other),
        Err(Refusal::Conflict)
    );
    // A key that comes after the manifest is not added.
    assert_eq!(
        state.apply(&commands[1], committee, 3),
        Ok(Progress::Recipient(0))
    );
}

#[test]
fn an_acknowledgment_is_a_keyholders_and_of_the_manifest() {
    let (mut state, signers, config, commands) = applied(6);
    let committee = &config.participants;
    let Command::Manifest(signed) = &commands[5] else {
        unreachable!()
    };
    let apply = |state: &mut State, ready: Ready| state.apply(&Command::Ready(ready), committee, 4);
    let openings = |index: usize| {
        let Command::Ready(ready) = &commands[6 + index] else {
            unreachable!()
        };
        ready.openings.clone()
    };

    let stranger = Ready::sign(&outsider(), &signed.manifest, Vec::new());
    assert_eq!(apply(&mut state, stranger), Err(Refusal::NotParticipant));

    let mut other = signed.manifest.clone();
    other.public[0] ^= 1;
    assert_eq!(
        apply(&mut state, Ready::sign(&signers[0], &other, openings(0))),
        Err(Refusal::Manifest)
    );

    let mut forged = Ready::sign(&signers[2], &signed.manifest, openings(2));
    forged.participant = signers[1].public_key();
    assert_eq!(apply(&mut state, forged), Err(Refusal::Signature));
    // The signature covers the openings, and there is one for each of the keyholder's quorums.
    let mut changed = Ready::sign(&signers[2], &signed.manifest, openings(2));
    changed.openings[0][0][0] ^= 1;
    assert_eq!(apply(&mut state, changed), Err(Refusal::Signature));
    let short = Ready::sign(&signers[2], &signed.manifest, openings(2)[..2].to_vec());
    assert_eq!(apply(&mut state, short), Err(Refusal::Openings));

    // Three of four: not installed.
    for (index, signer) in signers[..3].iter().enumerate() {
        let ready = Ready::sign(signer, &signed.manifest, openings(index));
        apply(&mut state, ready).unwrap();
    }
    assert!(state.get(&config.id).unwrap().installed().is_none());
}

#[test]
fn a_wrong_opening_fails_the_ceremony_for_good() {
    let (mut state, signers, config, commands) = applied(9);
    let committee = &config.participants;
    let (Command::Manifest(signed), Command::Ready(ready)) = (&commands[5], &commands[9]) else {
        unreachable!()
    };
    // One of the last keyholder's openings is wrong in every chain.
    let mut openings = ready.openings.clone();
    openings[1].iter_mut().for_each(|value| value[0] ^= 1);
    let wrong = Command::Ready(Ready::sign(&signers[3], &signed.manifest, openings));
    assert_eq!(state.apply(&wrong, committee, 4), Ok(Progress::Failed));

    let ceremony = state.get(&config.id).unwrap().clone();
    assert!(ceremony.failed() && ceremony.installed().is_none());
    assert_eq!(ceremony.status()["failed"], true);
    assert_eq!(Ceremony::decode(ceremony.encode()).unwrap(), ceremony);
    // The right openings afterwards change nothing.
    assert_eq!(
        state.apply(&commands[9], committee, 5),
        Ok(Progress::Failed)
    );
    assert_eq!(state.get(&config.id), Some(&ceremony));
}

/// The start is the protected command: it enters a block only with approvals, and its id is a
/// reserved one.
#[test]
fn only_the_start_needs_approvals() {
    use crate::types::Command as Ordered;
    let (signers, config) = ceremony();
    for (at, command) in commands(&signers, &config).into_iter().enumerate() {
        let ordered = Ordered::Pq(Box::new(command));
        assert_eq!(ordered.is_protected(), at == 0);
        assert_eq!(ordered.ceremony_id_rule(), Ok(()));
        assert_eq!(Ordered::decode(ordered.encode()).unwrap(), ordered);
    }
    let mut unreserved = config;
    unreserved.id = CeremonyId::new("pq-1").unwrap();
    assert!(
        Ordered::Pq(Box::new(Command::Start(unreserved)))
            .ceremony_id_rule()
            .is_err()
    );
}

/// The approvers' operation `pq-start`: the request gives the command, with the committee's
/// threshold, and the command says what it does.
#[test]
fn the_start_is_drafted_from_its_request() {
    let (_, config) = ceremony();
    let keys: Vec<_> = config
        .participants
        .iter()
        .map(crate::admin::format_key)
        .collect();
    let request = serde_json::json!({
        "ceremony_id": config.id.to_string(),
        "participants": keys,
        "dealer": crate::admin::format_key(&config.dealer),
        "log_leaves": config.log_leaves,
        "withdrawal_credentials": format!("0x{}", "01".repeat(32)),
        "vrf_depth": config.vrf_depth,
    });
    let command = crate::admin::command("pq-start", &request).unwrap();
    let expected = crate::types::Command::Pq(Box::new(Command::Start(config.clone())));
    assert_eq!(command, expected);
    assert_eq!(crate::admin::endpoint("pq-start"), Some("/pq/start"));
    let description = crate::admin::describe(&command);
    assert!(description.contains("approved.pq-1") && description.contains("3 of 4"));
    // The approvers read the withdrawal credentials, and that this tree is not a validator's.
    assert!(description.contains(&"01".repeat(32)) && description.contains("TEST ONLY"));

    // Without a depth the tree is a validator's; the withdrawal credentials are required.
    let mut whole = request.clone();
    whole.as_object_mut().unwrap().remove("vrf_depth");
    let command = crate::admin::command("pq-start", &whole).unwrap();
    let crate::types::Command::Pq(start) = &command else {
        unreachable!()
    };
    assert!(matches!(&**start, Command::Start(config) if config.vrf_depth == 32));
    assert!(!crate::admin::describe(&command).contains("TEST ONLY"));
    whole
        .as_object_mut()
        .unwrap()
        .remove("withdrawal_credentials");
    assert!(crate::admin::command("pq-start", &whole).is_err());

    let mut bad = request.clone();
    bad["log_leaves"] = serde_json::json!(256);
    assert!(crate::admin::command("pq-start", &bad).is_err());
    bad = request;
    bad["dealer"] = serde_json::json!("0x00");
    assert!(crate::admin::command("pq-start", &bad).is_err());
}

#[test]
fn the_status_shows_how_far_a_ceremony_is() {
    let (state, _, config, _) = applied(8);
    let status = state.get(&config.id).unwrap().status();
    assert_eq!(status["ceremony_id"], "approved.pq-1");
    assert_eq!(
        status["recipients"],
        serde_json::json!([true, true, true, true])
    );
    assert_eq!(
        status["ready"],
        serde_json::json!([true, true, false, false])
    );
    assert_eq!(status["installed"], false);
    assert!(status["manifest_digest"].is_string() && status["public_key"].is_null());

    let (state, ..) = applied(10);
    let status = state.get(&config.id).unwrap().status();
    assert_eq!(status["installed"], true);
    assert_eq!(status["leaves_remaining"], 1);
    assert_eq!(status["public_key"].as_str().unwrap().len(), 2 + 80);
}

#[test]
fn an_installed_key_gives_each_message_one_leaf_until_none_is_left() {
    let message = |byte| [byte; xmss::MESSAGE_LEN];
    let sign = |config: &Config, byte| Command::Sign {
        ceremony: config.id.clone(),
        message: message(byte),
    };
    // Nine commands: one acknowledgment is missing, and the key is not installed.
    let (mut state, _, config, commands) = applied(9);
    let committee = &config.participants;
    assert!(sign(&config, 1).is_protected() && !sign(&config, 1).is_start());
    assert_eq!(
        Command::decode(sign(&config, 1).encode()).unwrap(),
        sign(&config, 1)
    );
    assert_eq!(
        state.apply(&sign(&config, 1), committee, 2),
        Err(Refusal::NotInstalled)
    );
    assert_eq!(state.assigned(&config.id, &message(1)), None);
    state.apply(&commands[9], committee, 2).unwrap();

    // Two leaves: the check of the key took leaf 0.
    assert_eq!(
        state.apply(&sign(&config, 1), committee, 3),
        Ok(Progress::Assigned(1))
    );
    assert_eq!(
        state.apply(&sign(&config, 1), committee, 4),
        Ok(Progress::Assigned(1))
    );
    let first = Assigned {
        leaf: 1,
        duty: false,
    };
    assert_eq!(state.assigned(&config.id, &message(1)), Some(first));
    assert_eq!(
        state.apply(&sign(&config, 2), committee, 5),
        Err(Refusal::Exhausted)
    );
    assert_eq!(state.assigned(&config.id, &message(2)), None);
    let (_, leaves) = state.get(&config.id).unwrap().installed().unwrap();
    assert_eq!(leaves.remaining(), 0);

    let unknown = Command::Sign {
        ceremony: CeremonyId::new("approved.pq-2").unwrap(),
        message: message(1),
    };
    assert_eq!(state.apply(&unknown, committee, 6), Err(Refusal::Unknown));
}

#[test]
fn a_skip_passes_over_leaves_and_never_gives_one_back() {
    let skip = |config: &Config, leaf| Command::Skip {
        ceremony: config.id.clone(),
        leaf,
    };
    let (mut state, signers, mut config, _) = applied(0);
    // Sixteen leaves: the check of the key takes the first.
    config.log_leaves = 4;
    let committee = &config.participants;
    let commands = commands(&signers, &config);
    assert!(skip(&config, 5).is_protected() && !skip(&config, 5).is_start());
    assert_eq!(
        Command::decode(skip(&config, 5).encode()).unwrap(),
        skip(&config, 5)
    );
    for command in &commands[..9] {
        state.apply(command, committee, 1).unwrap();
    }
    assert_eq!(
        state.apply(&skip(&config, 5), committee, 2),
        Err(Refusal::NotInstalled)
    );
    state.apply(&commands[9], committee, 2).unwrap();

    assert_eq!(
        state.apply(&skip(&config, 5), committee, 3),
        Ok(Progress::Skipped(5))
    );
    // Not back, and not past the key's last leaf.
    assert_eq!(
        state.apply(&skip(&config, 2), committee, 4),
        Ok(Progress::Skipped(5))
    );
    let sign = Command::Sign {
        ceremony: config.id.clone(),
        message: [7; xmss::MESSAGE_LEN],
    };
    assert_eq!(state.apply(&sign, committee, 5), Ok(Progress::Assigned(5)));
    assert_eq!(
        state.apply(&skip(&config, 1_000), committee, 6),
        Ok(Progress::Skipped(16))
    );
    let (_, leaves) = state.get(&config.id).unwrap().installed().unwrap();
    assert_eq!(leaves.remaining(), 0);
}

#[test]
fn a_registration_signs_the_chain_the_validator_and_the_key() {
    use sha3::{Digest as _, Keccak256};
    let (mut state, _, config, _) = applied(10);
    let committee = &config.participants;
    let (key, _) = state.get(&config.id).unwrap().installed().unwrap();
    let register = |chain_id, validator| Command::Register {
        ceremony: config.id.clone(),
        chain_id,
        validator: [validator; 48],
    };
    let first = register(560_048, 0xb1);
    assert!(first.is_protected() && !first.is_start());
    assert_eq!(Command::decode(first.encode()).unwrap(), first);

    // The message of EIP-8483, made here with the hash itself.
    let domain = Keccak256::digest(b"leanXMSS registration proof of possession v1");
    let mut chain = [0u8; 32];
    chain[29..].copy_from_slice(&[0x08, 0x8b, 0xb0]);
    let root = Keccak256::new()
        .chain_update(domain)
        .chain_update(chain)
        .chain_update([0xb1; 48])
        .chain_update(key.to_bytes())
        .finalize();
    let message = registration_message(&key, 560_048, &[0xb1; 48]);
    assert_eq!(message[..32], root[..]);
    assert_eq!(message[32..], [0; 8]);
    assert_eq!(first.message(&key), Some(message));
    // Another chain, another validator and another key are other messages.
    assert_ne!(registration_message(&key, 1, &[0xb1; 48]), message);
    assert_ne!(registration_message(&key, 560_048, &[0xb2; 48]), message);
    let other = xmss::PublicKey::from_bytes(&[7; xmss::PUBLIC_KEY_LEN]);
    assert_ne!(registration_message(&other, 560_048, &[0xb1; 48]), message);

    // The state gives the message it makes the key's next leaf, once.
    assert_eq!(state.apply(&first, committee, 3), Ok(Progress::Assigned(1)));
    assert_eq!(state.apply(&first, committee, 4), Ok(Progress::Assigned(1)));
    let assigned = state.assigned(&config.id, &message).unwrap();
    assert_eq!((assigned.leaf, assigned.duty), (1, false));
    assert_eq!(
        state.apply(&register(1, 0xb1), committee, 5),
        Err(Refusal::Exhausted)
    );
}

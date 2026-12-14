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
    let dealt = threshold::deal(
        &mut StdRng::seed_from_u64(7),
        signers.len() as u8,
        config.threshold,
        config.log_leaves,
        &mut Vec::new(),
    )
    .unwrap();
    let members = signers
        .iter()
        .zip(&keys)
        .map(|(signer, key)| Member {
            identity: signer.public_key(),
            recipient: key.public().digest(),
        })
        .collect();
    let manifest = Manifest::new(config.id.clone(), config.threshold, members, &dealt.public);

    let mut commands = vec![Command::Start(config.clone())];
    for (signer, key) in signers.iter().zip(&keys) {
        let recipient = Recipient::sign(signer, config, key.public().clone());
        commands.push(Command::Recipient(recipient));
    }
    let signed = SignedManifest::sign(&signers[0], manifest.clone());
    commands.push(Command::Manifest(signed));
    for signer in signers {
        commands.push(Command::Ready(Ready::sign(signer, &manifest)));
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
    assert_eq!(leaves.remaining(), 2);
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
        let signed = SignedManifest::sign(signer, manifest.clone());
        state.apply(&Command::Manifest(signed), committee, 3)
    };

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

    let stranger = Ready::sign(&outsider(), &signed.manifest);
    assert_eq!(apply(&mut state, stranger), Err(Refusal::NotParticipant));

    let mut other = signed.manifest.clone();
    other.public[0] ^= 1;
    assert_eq!(
        apply(&mut state, Ready::sign(&signers[0], &other)),
        Err(Refusal::Manifest)
    );

    let mut forged = Ready::sign(&signers[2], &signed.manifest);
    forged.participant = signers[1].public_key();
    assert_eq!(apply(&mut state, forged), Err(Refusal::Signature));

    // Three of four: not installed.
    for signer in &signers[..3] {
        apply(&mut state, Ready::sign(signer, &signed.manifest)).unwrap();
    }
    assert!(state.get(&config.id).unwrap().installed().is_none());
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
    });
    let command = crate::admin::command("pq-start", &request).unwrap();
    let expected = crate::types::Command::Pq(Box::new(Command::Start(config.clone())));
    assert_eq!(command, expected);
    assert_eq!(crate::admin::endpoint("pq-start"), Some("/pq/start"));
    let description = crate::admin::describe(&command);
    assert!(description.contains("approved.pq-1") && description.contains("3 of 4"));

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
    assert_eq!(status["leaves_remaining"], 2);
    assert_eq!(status["public_key"].as_str().unwrap().len(), 2 + 72);
}

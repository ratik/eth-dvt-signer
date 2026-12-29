//! Unit tests of `crate::pq::state`: a child module of it (`#[path]` in `src/pq/state.rs`), so
//! private items are in scope.

use super::*;
use crate::{
    dkg::ceremony::tests::{committee, signers},
    pq::{
        dealing::{Member, RecipientKey},
        threshold,
        tprf::{Masks, Share},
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
    dealt(signers, config).commands
}

/// A key dealt for a ceremony: the ceremony's commands ([`commands`]), and what a replacement
/// of one of its keyholders needs of it.
pub(crate) struct Dealt {
    pub(crate) commands: Vec<Command>,
    /// The keyholders' shares, by index.
    pub(crate) shares: Vec<Share>,
    pub(crate) manifest: Manifest,
    /// The record and the path of the check's leaf.
    first: LeafProof,
    /// The check's randomizer.
    pub(crate) randomizer: xmss::Digest,
    pub(crate) public: threshold::Public,
    pub(crate) cpk: Vec<u8>,
}

/// The seed of the VRF tree of a key that [`dealt`] deals.
pub(crate) const VRF_SEED: vrf::Seed = [9; 32];

pub(crate) fn dealt(signers: &[PrivateKey], config: &Config) -> Dealt {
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
    let depth = u32::from(config.vrf_depth);
    let root = vrf::Tree::build(&VRF_SEED, depth, 0, 1).validator_root();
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
    let signed = SignedManifest::sign(&signers[0], manifest.clone(), first.clone());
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
    Dealt {
        commands,
        shares: dealt.shares,
        manifest,
        first,
        randomizer,
        public: dealt.public,
        cpk,
    }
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

// Replacing a keyholder of an installed key.

/// Seven signers in the order of their share indices, and a 5-of-7 ceremony of eight leaves.
pub(crate) fn seven() -> (Vec<PrivateKey>, Config) {
    let mut signers: Vec<_> = (0..7).map(PrivateKey::from_seed).collect();
    signers.sort_by_key(|signer| signer.public_key());
    let config = Config {
        id: CeremonyId::new("approved.pq-7").unwrap(),
        threshold: 5,
        participants: committee(&signers),
        dealer: signers[0].public_key(),
        log_leaves: 3,
        withdrawal_credentials: [0x01; 32],
        vrf_depth: 4,
    };
    (signers, config)
}

/// The 3-of-4 ceremony of [`ceremony`], with eight leaves.
pub(crate) fn four() -> (Vec<PrivateKey>, Config) {
    let (signers, mut config) = ceremony();
    config.log_leaves = 3;
    (signers, config)
}

/// A node that is no keyholder of the ceremonies of these tests.
pub(crate) fn node(number: u64) -> PrivateKey {
    PrivateKey::from_seed(1000 + number)
}

/// An installed key whose keyholders are replaced: the state, and each share with its holder.
pub(crate) struct Key {
    pub(crate) state: State,
    config: Config,
    holders: Vec<PrivateKey>,
    shares: Vec<Share>,
    manifest: Manifest,
    first: LeafProof,
    randomizer: xmss::Digest,
    rng: StdRng,
}

impl Key {
    pub(crate) fn installed((signers, config): (Vec<PrivateKey>, Config)) -> Self {
        let dealt = dealt(&signers, &config);
        let mut state = State::default();
        for command in &dealt.commands {
            state.apply(command, &config.participants, 1).unwrap();
        }
        assert!(state.get(&config.id).unwrap().installed().is_some());
        Self {
            state,
            config,
            holders: signers,
            shares: dealt.shares,
            manifest: dealt.manifest,
            first: dealt.first,
            randomizer: dealt.randomizer,
            rng: StdRng::seed_from_u64(11),
        }
    }

    pub(crate) fn ceremony(&self) -> &Ceremony {
        self.state.get(&self.config.id).unwrap()
    }

    pub(crate) fn apply(&mut self, command: &Command) -> Outcome {
        self.state.apply(command, &self.config.participants, 9)
    }

    fn identity(&self, index: u8) -> PublicKey {
        self.holders[usize::from(index)].public_key()
    }

    /// The other holders' indices.
    fn others(&self, without: &[u8]) -> Vec<u8> {
        let all = 0..self.holders.len() as u8;
        all.filter(|index| !without.contains(index)).collect()
    }

    /// The key's next replacement: `new` takes the share `index`, the holders `helpers` help.
    pub(crate) fn replacement(&self, index: u8, new: &PrivateKey, helpers: &[u8]) -> Replace {
        let helpers = helpers.iter().map(|helper| self.identity(*helper));
        Replace {
            ceremony: self.config.id.clone(),
            number: self.ceremony().attempts(),
            old: self.identity(index),
            new: new.public_key(),
            helpers: helpers.try_collect().unwrap(),
        }
    }

    /// One keyholder's opening of the check's message for `quorum`.
    fn opening(&self, share: &Share, quorum: Parties) -> Opening {
        let (key, digest) = (&self.manifest.key, self.manifest.digest());
        let message = check_message(&digest);
        threshold::open(share, key, quorum, CHECK_LEAF, &self.randomizer, &message).unwrap()
    }

    /// What the nodes submit for the attempt of `replace`, in order: the new keyholder's key,
    /// each helper's statement, the new keyholder's. With the share the new keyholder made of
    /// the parts. A helper without mask keys for the share makes them, and holds them at once.
    pub(crate) fn attempt(&mut self, replace: &Replace, new: &PrivateKey) -> (Vec<Command>, Share) {
        let (n, t) = (self.holders.len() as u8, self.config.threshold);
        let position = |node: &PublicKey| {
            self.holders
                .iter()
                .position(|holder| holder.public_key() == *node)
        };
        let index = position(&replace.old).unwrap() as u8;
        let helpers: Vec<u8> = replace
            .helpers
            .iter()
            .map(|helper| position(helper).unwrap() as u8)
            .collect();
        let mask = helpers
            .iter()
            .fold(0, |mask: Parties, helper| mask | 1 << helper);

        let key = RecipientKey::generate().unwrap();
        let attempt = replace.attempt(&self.config, key.public());
        let entrant = Entrant::sign(new, &self.config, replace, key.public().clone());
        let mut commands = vec![Command::Entrant(entrant)];

        let mut parts = Vec::new();
        for helper in &helpers {
            let share = &mut self.shares[usize::from(*helper)];
            let mut part = share.part(index).unwrap();
            if !part.has_masks() {
                let masks = Masks::fresh(&mut self.rng);
                part.set_masks(&masks);
                share.set_masks(index, &masks);
            }
            parts.push(part);
        }
        let share = Share::assemble(index, n, t, &parts).unwrap();

        let quorums: Vec<Parties> = check_quorums(n, t, index, mask).collect();
        for helper in &helpers {
            let of_helper = quorums.iter().filter(|quorum| *quorum >> helper & 1 == 1);
            let openings = of_helper
                .map(|quorum| self.opening(&self.shares[usize::from(*helper)], *quorum))
                .collect();
            let signer = &self.holders[usize::from(*helper)];
            let helped = Helped::sign(signer, self.config.id.clone(), attempt, openings);
            commands.push(Command::Helped(helped));
        }
        let openings = quorums
            .iter()
            .map(|quorum| self.opening(&share, *quorum))
            .collect();
        let (id, first) = (self.config.id.clone(), self.first.clone());
        let entered = Entered::sign(new, id, attempt, first, openings);
        commands.push(Command::Entered(entered));
        (commands, share)
    }

    /// A whole replacement, every command applied: what the last one did. The share and its
    /// holder are the new ones if it was installed.
    fn replace(&mut self, index: u8, new: PrivateKey, helpers: &[u8]) -> Outcome {
        let replace = self.replacement(index, &new, helpers);
        self.apply(&Command::Replace(replace.clone()))?;
        let (commands, share) = self.attempt(&replace, &new);
        let mut last = Err(Refusal::Step);
        for command in &commands {
            last = self.apply(command);
            last?;
        }
        if last == Ok(Progress::Replaced(index)) {
            self.shares[usize::from(index)] = share;
            self.holders[usize::from(index)] = new;
        }
        last
    }
}

#[test]
fn a_replacement_gives_the_share_to_the_new_keyholder_once_every_quorum_signs() {
    let mut key = Key::installed(four());
    let (old, new) = (key.identity(3), node(1));
    let replace = key.replacement(3, &new, &[0, 1, 2]);
    assert_eq!(replace.number, 0);
    let started = Command::Replace(replace.clone());
    assert!(started.is_protected());
    assert_eq!(key.apply(&started), Ok(Progress::Replacing(0)));
    // The same command again changes nothing.
    assert_eq!(key.apply(&started), Ok(Progress::Replacing(0)));
    assert_eq!(key.ceremony().attempts(), 1);

    let (commands, _) = key.attempt(&replace, &new);
    let expected = [
        Progress::Entrant,
        Progress::Helped(0),
        Progress::Helped(1),
        Progress::Helped(2),
        Progress::Replaced(3),
    ];
    for (command, progress) in commands.iter().zip(expected) {
        assert!(!command.is_protected());
        assert_eq!(&Command::decode(command.encode()).unwrap(), command);
        // Until the check the old keyholder holds the share.
        assert_eq!(key.ceremony().holds(&old), Some(3));
        assert_eq!(key.apply(command), Ok(progress), "{command:?}");
        let ceremony = key.ceremony();
        assert_eq!(&Ceremony::decode(ceremony.encode()).unwrap(), ceremony);
    }

    let ceremony = key.ceremony();
    assert_eq!(ceremony.holds(&new.public_key()), Some(3));
    assert_eq!(ceremony.holds(&old), None);
    assert_eq!(
        ceremony.holders()[..3],
        key.config.participants.iter().cloned().collect::<Vec<_>>()[..3]
    );
    // The new keyholder opens from the key's next leaf: the check's leaf is behind it.
    assert_eq!((ceremony.since(3), ceremony.since(0)), (1, 0));
    assert!(ceremony.attempt().is_none());
    let installed = &ceremony.installed_attempts()[0];
    assert_eq!(
        (installed.number, installed.index, installed.since),
        (0, 3, 1)
    );
    assert_eq!(
        (installed.helpers, &installed.holder),
        (0b0111, &new.public_key())
    );
    // Both are bound to the share for good.
    assert_eq!(
        (ceremony.bound(&old), ceremony.bound(&new.public_key())),
        (Some(3), Some(3))
    );
    assert!((0..4).all(|a| (0..4).all(|b| ceremony.has_masks(a, b) == (a != b))));

    let status = ceremony.status();
    assert_eq!(
        status["holders"][3],
        crate::admin::format_key(&new.public_key())
    );
    assert_eq!(status["since"], serde_json::json!([0, 0, 0, 1]));
    assert_eq!(status["attempts"], 1);
    assert!(status["attempt"].is_null());
    assert_eq!(status["installed_attempts"][0]["index"], 3);
    assert_eq!(status["unmasked"], serde_json::json!([]));
    // Every command of the attempt again changes nothing.
    for command in &commands {
        assert_eq!(key.apply(command), Err(Refusal::Step));
    }
}

/// The new keyholder may be ready before the helpers: the last statement makes the check.
#[test]
fn the_check_waits_for_every_helper_and_the_new_keyholder() {
    let mut key = Key::installed(four());
    let new = node(1);
    let replace = key.replacement(0, &new, &[1, 2, 3]);
    key.apply(&Command::Replace(replace.clone())).unwrap();
    let (commands, _) = key.attempt(&replace, &new);
    let order = [0, 4, 1, 3, 2];
    let expected = [
        Progress::Entrant,
        Progress::Entered,
        Progress::Helped(1),
        Progress::Helped(3),
        Progress::Replaced(0),
    ];
    for (at, progress) in order.into_iter().zip(expected) {
        assert_eq!(key.apply(&commands[at]), Ok(progress));
        let status = key.ceremony().status();
        if progress != Progress::Replaced(0) {
            assert_eq!(status["attempt"]["entered"], at != 0);
            assert_eq!(status["attempt"]["entrant"], true);
        }
    }
    assert_eq!(key.ceremony().since(0), 1);
}

#[test]
fn two_lost_of_seven_are_replaced_one_after_the_other() {
    let mut key = Key::installed(seven());
    let (f, g) = (5, 6);
    // The first by the five others: five quorums, and no mask keys with the other lost one.
    assert_eq!(
        key.replace(f, node(1), &key.others(&[f, g])),
        Ok(Progress::Replaced(f))
    );
    let ceremony = key.ceremony();
    assert!(!ceremony.has_masks(f, g) && !ceremony.has_masks(g, f));
    assert!(
        key.others(&[f, g])
            .into_iter()
            .all(|other| ceremony.has_masks(f, other))
    );
    assert_eq!(ceremony.status()["unmasked"], serde_json::json!([[f, g]]));
    assert_eq!(check_quorums(7, 5, f, 0b001_1111).count(), 5);

    // The second by those five and the first new one, which makes the pair's mask keys.
    assert_eq!(
        key.replace(g, node(2), &key.others(&[g])),
        Ok(Progress::Replaced(g))
    );
    let ceremony = key.ceremony();
    assert!((0..7).all(|a| (0..7).all(|b| ceremony.has_masks(a, b) == (a != b))));
    assert_eq!(check_quorums(7, 5, g, 0b011_1111).count(), 15);
    assert_eq!(ceremony.installed_attempts().len(), 2);
    assert_eq!(ceremony.holds(&node(1).public_key()), Some(f));
    assert_eq!(ceremony.holds(&node(2).public_key()), Some(g));
}

#[test]
fn a_replacement_needs_a_holder_enough_helpers_with_mask_keys_and_a_node_of_no_other_share() {
    // No installed key, no such ceremony.
    let (state, signers, config, _) = applied(9);
    let mut key = Key::installed(four());
    let replace = key.replacement(3, &node(1), &[0, 1, 2]);
    let mut early = state;
    let command = Command::Replace(Replace {
        ceremony: config.id.clone(),
        helpers: committee(&signers[..3]),
        ..replace.clone()
    });
    assert_eq!(
        early.apply(&command, &config.participants, 2),
        Err(Refusal::NotInstalled)
    );
    let unknown = Replace {
        ceremony: CeremonyId::new("approved.none").unwrap(),
        ..replace.clone()
    };
    assert_eq!(key.apply(&Command::Replace(unknown)), Err(Refusal::Unknown));

    let refused =
        |key: &mut Key, replace: Replace| key.apply(&Command::Replace(replace)).unwrap_err();
    // Not the next attempt.
    let late = Replace {
        number: 1,
        ..replace.clone()
    };
    assert_eq!(refused(&mut key, late), Refusal::Attempt);
    // The one to replace holds no share.
    let stranger = Replace {
        old: node(2).public_key(),
        ..replace.clone()
    };
    assert_eq!(refused(&mut key, stranger), Refusal::NotHolder);
    // Too few helpers, the one replaced among them, a node that holds no share among them.
    let helpers =
        |nodes: Vec<PublicKey>| -> Set<PublicKey> { nodes.into_iter().try_collect().unwrap() };
    let few = Replace {
        helpers: helpers(vec![key.identity(0), key.identity(1)]),
        ..replace.clone()
    };
    assert_eq!(refused(&mut key, few), Refusal::Helpers);
    let own = Replace {
        helpers: helpers((0..4).map(|index| key.identity(index)).collect()),
        ..replace.clone()
    };
    assert_eq!(refused(&mut key, own), Refusal::Helpers);
    let outside = helpers(vec![key.identity(0), key.identity(1), node(2).public_key()]);
    assert_eq!(
        refused(
            &mut key,
            Replace {
                helpers: outside,
                ..replace.clone()
            }
        ),
        Refusal::Helpers
    );
    // The new keyholder holds a share, or had another.
    let holder = Replace {
        new: key.identity(0),
        ..replace.clone()
    };
    assert_eq!(refused(&mut key, holder), Refusal::Holder);
    assert_eq!(key.ceremony().attempts(), 0);

    // A node that entered for one share takes no other, whatever became of its attempt; it may
    // try for its own again, and so may the keyholder it replaced.
    let new = node(1);
    key.apply(&Command::Replace(replace.clone())).unwrap();
    let (commands, _) = key.attempt(&replace, &new);
    assert_eq!(key.ceremony().bound(&new.public_key()), None);
    key.apply(&commands[0]).unwrap();
    assert_eq!(key.ceremony().bound(&new.public_key()), Some(3));
    let other = key.replacement(2, &new, &[0, 1, 3]);
    assert_eq!(refused(&mut key, other), Refusal::Bound);
    assert_eq!(
        key.replace(3, node(1), &[0, 1, 2]),
        Ok(Progress::Replaced(3))
    );
    let old = signers
        .iter()
        .find(|signer| key.ceremony().bound(&signer.public_key()) == Some(3))
        .unwrap()
        .clone();
    let other = key.replacement(2, &old, &[0, 1, 3]);
    assert_eq!(refused(&mut key, other), Refusal::Bound);
    assert_eq!(
        key.replace(3, old.clone(), &[0, 1, 2]),
        Ok(Progress::Replaced(3))
    );
    assert_eq!(key.ceremony().holds(&old.public_key()), Some(3));
    assert_eq!(key.ceremony().since(3), 1);
}

/// 5 of 7: two holders without mask keys with each other are not helpers together, since no
/// quorum with both signs. The pair is repaired when one of them is replaced with the other
/// helping.
#[test]
fn helpers_without_mask_keys_with_each_other_are_refused() {
    let mut key = Key::installed(seven());
    let (f, g) = (5, 6);
    key.replace(f, node(1), &key.others(&[f, g])).unwrap();
    let both = key.replacement(0, &node(2), &key.others(&[0]));
    assert_eq!(key.apply(&Command::Replace(both)), Err(Refusal::Unmasked));
    // Without one of the two it goes, and leaves a second pair without mask keys.
    assert_eq!(
        key.replace(0, node(2), &key.others(&[0, g])),
        Ok(Progress::Replaced(0))
    );
    assert_eq!(
        key.ceremony().status()["unmasked"],
        serde_json::json!([[0, g], [f, g]])
    );
    // The other is replaced with both helping: every pair has mask keys again.
    assert_eq!(
        key.replace(g, node(3), &key.others(&[g])),
        Ok(Progress::Replaced(g))
    );
    assert_eq!(key.ceremony().status()["unmasked"], serde_json::json!([]));
}

#[test]
fn the_statements_of_an_attempt_are_its_nodes_and_of_that_attempt() {
    let mut key = Key::installed(four());
    let (new, other) = (node(1), node(2));
    let replace = key.replacement(3, &new, &[0, 1, 2]);
    let id = key.config.id.clone();
    let (commands, _) = key.attempt(&replace, &new);
    let (Command::Entrant(entrant), Command::Helped(helped), Command::Entered(entered)) =
        (&commands[0], &commands[1], &commands[4])
    else {
        unreachable!()
    };
    // No attempt is open.
    assert_eq!(key.apply(&commands[0]), Err(Refusal::Step));
    key.apply(&Command::Replace(replace.clone())).unwrap();
    // Before the new keyholder's key there is no attempt to help.
    assert_eq!(key.apply(&commands[1]), Err(Refusal::Step));
    assert_eq!(key.apply(&commands[4]), Err(Refusal::Step));

    // The key: of that attempt, the new keyholder's, signed, and one.
    let late = Command::Entrant(Entrant {
        number: 1,
        ..entrant.clone()
    });
    assert_eq!(key.apply(&late), Err(Refusal::Step));
    let another = RecipientKey::generate().unwrap().public().clone();
    let foreign = Entrant::sign(&other, &key.config, &replace, another.clone());
    assert_eq!(
        key.apply(&Command::Entrant(foreign)),
        Err(Refusal::NotParticipant)
    );
    let unsigned = Entrant {
        key: another.clone(),
        ..entrant.clone()
    };
    assert_eq!(
        key.apply(&Command::Entrant(unsigned)),
        Err(Refusal::Signature)
    );
    assert_eq!(key.apply(&commands[0]), Ok(Progress::Entrant));
    assert_eq!(key.apply(&commands[0]), Ok(Progress::Entrant));
    let second = Entrant::sign(&new, &key.config, &replace, another);
    assert_eq!(key.apply(&Command::Entrant(second)), Err(Refusal::Conflict));

    // A helper's statement: of that attempt, a helper's, signed, with one opening for each quorum.
    let attempt = helped.attempt;
    let elsewhere = Helped::sign(
        &key.holders[0],
        id.clone(),
        [0; 32],
        helped.openings.clone(),
    );
    assert_eq!(key.apply(&Command::Helped(elsewhere)), Err(Refusal::Step));
    for stranger in [&key.holders[3].clone(), &new, &other] {
        let stranger = Helped::sign(stranger, id.clone(), attempt, helped.openings.clone());
        assert_eq!(
            key.apply(&Command::Helped(stranger)),
            Err(Refusal::NotParticipant)
        );
    }
    let unsigned = Helped {
        openings: helped.openings[..1].to_vec(),
        ..helped.clone()
    };
    assert_eq!(
        key.apply(&Command::Helped(unsigned)),
        Err(Refusal::Signature)
    );
    let short = Helped::sign(
        &key.holders[0],
        id.clone(),
        attempt,
        helped.openings[..1].to_vec(),
    );
    assert_eq!(key.apply(&Command::Helped(short)), Err(Refusal::Openings));

    // The new keyholder's: its own, signed, with the first leaf's proof and every quorum.
    let sign = |signer: &PrivateKey, first: &LeafProof, openings: &[Opening]| {
        Command::Entered(Entered::sign(
            signer,
            id.clone(),
            attempt,
            first.clone(),
            openings.to_vec(),
        ))
    };
    let (first, openings) = (&entered.first, &entered.openings);
    assert_eq!(
        key.apply(&sign(&key.holders[0].clone(), first, openings)),
        Err(Refusal::NotParticipant)
    );
    let unsigned = Entered {
        openings: openings[..2].to_vec(),
        ..entered.clone()
    };
    assert_eq!(
        key.apply(&Command::Entered(unsigned)),
        Err(Refusal::Signature)
    );
    assert_eq!(
        key.apply(&sign(&new, first, &openings[..2])),
        Err(Refusal::Openings)
    );
    let mut another = first.clone();
    another.path[0][0] ^= 1;
    assert_eq!(
        key.apply(&sign(&new, &another, openings)),
        Err(Refusal::Proof)
    );

    // The next approved replacement closes the attempt: its statements are of no attempt then,
    // and the node that entered stays bound to the share.
    let next = key.replacement(3, &other, &[0, 1, 2]);
    assert_eq!(next.number, 1);
    assert_eq!(
        key.apply(&Command::Replace(next)),
        Ok(Progress::Replacing(1))
    );
    for command in &commands {
        assert_eq!(key.apply(command), Err(Refusal::Step));
    }
    assert_eq!(key.ceremony().bound(&new.public_key()), Some(3));
    assert_eq!(key.ceremony().bound(&other.public_key()), None);
}

#[test]
fn a_wrong_opening_fails_the_attempt_and_the_holder_stays() {
    for wrong in [1, 4] {
        let mut key = Key::installed(four());
        let (old, new) = (key.identity(3), node(1));
        let replace = key.replacement(3, &new, &[0, 1, 2]);
        key.apply(&Command::Replace(replace.clone())).unwrap();
        let (mut commands, _) = key.attempt(&replace, &new);
        // One opening of a helper, or of the new keyholder, is wrong in every chain.
        let id = key.config.id.clone();
        commands[wrong] = match &commands[wrong] {
            Command::Helped(helped) => {
                let mut openings = helped.openings.clone();
                openings[1].iter_mut().for_each(|value| value[0] ^= 1);
                Command::Helped(Helped::sign(&key.holders[0], id, helped.attempt, openings))
            }
            Command::Entered(entered) => {
                let mut openings = entered.openings.clone();
                openings[2].iter_mut().for_each(|value| value[0] ^= 1);
                let first = entered.first.clone();
                Command::Entered(Entered::sign(&new, id, entered.attempt, first, openings))
            }
            _ => unreachable!(),
        };
        let last = commands
            .iter()
            .map(|command| key.apply(command))
            .last()
            .unwrap();
        assert_eq!(last, Ok(Progress::NotReplaced));

        let ceremony = key.ceremony().clone();
        assert_eq!(
            (ceremony.holds(&old), ceremony.holds(&new.public_key())),
            (Some(3), None)
        );
        assert_eq!(
            (ceremony.since(3), ceremony.installed_attempts().len()),
            (0, 0)
        );
        assert!(ceremony.attempt().unwrap().failed());
        assert_eq!(ceremony.status()["attempt"]["failed"], true);
        assert_eq!(Ceremony::decode(ceremony.encode()).unwrap(), ceremony);
        // Nothing reopens it: its statements, or the approved command again.
        for command in &commands {
            assert_eq!(key.apply(command), Err(Refusal::Step));
        }
        assert_eq!(
            key.apply(&Command::Replace(replace.clone())),
            Ok(Progress::NotReplaced)
        );
        assert_eq!(key.ceremony(), &ceremony);
        // The next attempt, of the same node, goes through.
        assert_eq!(key.ceremony().attempts(), 1);
        assert_eq!(key.replace(3, new, &[0, 1, 2]), Ok(Progress::Replaced(3)));
        assert_eq!(key.ceremony().installed_attempts()[0].number, 1);
    }
}

/// The new keyholder opens from the key's next leaf when the command that ends the check is
/// applied. A leaf that gets its message before that command, in the same block or not, is
/// below it; one that gets it after is at it.
#[test]
fn the_new_keyholders_first_leaf_is_by_the_order_of_commands() {
    let sign = |key: &Key, byte: u8| Command::Sign {
        ceremony: key.config.id.clone(),
        message: [byte; xmss::MESSAGE_LEN],
    };
    for leaf_first in [true, false] {
        let mut key = Key::installed(four());
        let new = node(1);
        let replace = key.replacement(3, &new, &[0, 1, 2]);
        key.apply(&Command::Replace(replace.clone())).unwrap();
        let (commands, _) = key.attempt(&replace, &new);
        let (last, before) = commands.split_last().unwrap();
        for command in before {
            key.apply(command).unwrap();
        }
        // One block, height 9: the leaf's message and the end of the check, in both orders.
        let leaf = sign(&key, 1);
        let assigned = if leaf_first {
            let assigned = key.apply(&leaf);
            assert_eq!(key.apply(last), Ok(Progress::Replaced(3)));
            assigned
        } else {
            assert_eq!(key.apply(last), Ok(Progress::Replaced(3)));
            key.apply(&leaf)
        };
        assert_eq!(assigned, Ok(Progress::Assigned(1)));
        let since = key.ceremony().since(3);
        assert_eq!(since, if leaf_first { 2 } else { 1 });
        // The next leaf is the new keyholder's in both.
        let next = sign(&key, 2);
        let Ok(Progress::Assigned(next)) = key.apply(&next) else {
            unreachable!()
        };
        assert!(next >= since);
    }
}

/// A hundred replacements of one key, one after another: what the state keeps of them, and what
/// it costs to store it, to read it at a start and to copy it for a reader.
#[test]
fn a_hundred_replacements_keep_the_stored_ceremony_small() {
    let mut key = Key::installed(four());
    let fresh = key.ceremony().encode().len();
    for number in 0..100u64 {
        let index = (number % 4) as u8;
        let helpers = key.others(&[index]);
        let replaced = key.replace(index, node(number), &helpers);
        assert_eq!(replaced, Ok(Progress::Replaced(index)), "{number}");
    }
    let ceremony = key.ceremony().clone();
    assert_eq!(ceremony.installed_attempts().len(), 100);
    assert_eq!(ceremony.holds(&node(99).public_key()), Some(3));
    assert_eq!(ceremony.holds(&node(95).public_key()), None);

    // Each replacement adds an installed attempt and an entry of the history.
    let stored = ceremony.encode();
    let each = Installed::SIZE + PublicKey::SIZE + 1;
    assert_eq!(stored.len(), fresh + 100 * each);
    assert!(stored.len() < 20_000, "{} bytes", stored.len());

    let time = |what: &mut dyn FnMut()| {
        let start = std::time::Instant::now();
        (0..20).for_each(|_| what());
        start.elapsed() / 20
    };
    let store = time(&mut || drop(ceremony.encode()));
    let read = time(&mut || drop(Ceremony::decode(stored.clone()).unwrap()));
    let copy = time(&mut || drop(ceremony.clone()));
    let holders = time(&mut || {
        drop((
            ceremony.holders(),
            ceremony.since(3),
            ceremony.has_masks(0, 3),
        ))
    });
    println!(
        "a ceremony after 100 replacements: {} bytes ({fresh} before), stored in {store:?}, \
         read in {read:?}, copied in {copy:?}, its holders found in {holders:?}",
        stored.len()
    );
    // In a debug build, where the read takes 2 ms on an idle server: it checks every identity.
    // A node reads a ceremony once, at its start, and stores and copies it at each change.
    let limit = std::time::Duration::from_millis(5);
    assert!(store < limit && copy < limit && holders < limit && read < 10 * limit);
}

#[test]
fn a_replacement_is_drafted_from_the_state_or_refused_with_the_reason() {
    let mut key = Key::installed(seven());
    let (x, y) = (node(1), node(2));
    let identity = |key: &Key, index: u8| key.identity(index);
    let text = crate::admin::format_key;

    // Without helpers given: every other holder, and the key's next attempt.
    let pair = (identity(&key, 5), x.public_key());
    let draft = key.ceremony().draft_replace(pair.clone(), None, None);
    let draft = draft.unwrap();
    assert_eq!(draft, key.replacement(5, &x, &[0, 1, 2, 3, 4, 6]));
    // What is drafted is the request of the endpoint, and the command the approvers read.
    let request = draft.request();
    let command = crate::admin::command("pq-replace", &request).unwrap();
    let expected = crate::types::Command::Pq(Box::new(Command::Replace(draft.clone())));
    assert_eq!(command, expected);
    assert_eq!(crate::admin::endpoint("pq-replace"), Some("/pq/replace"));
    assert_eq!(crate::admin::describe(&command), draft.describe());
    for missing in ["ceremony_id", "number", "old", "new", "helpers"] {
        let mut without = request.clone();
        without.as_object_mut().unwrap().remove(missing);
        assert!(crate::admin::command("pq-replace", &without).is_err());
    }

    // Another number than the next; too few helpers; a helper that is none.
    let refused = key.ceremony().draft_replace(pair.clone(), None, Some(3));
    assert!(refused.unwrap_err().ends_with("the next is 0"));
    let few = [0, 1, 2, 3].map(|index| identity(&key, index));
    let few = Some(few.into_iter().try_collect().unwrap());
    let refused = key.ceremony().draft_replace(pair.clone(), few, None);
    assert!(refused.unwrap_err().ends_with("4 are named, 5 are needed"));
    let strangers = [0, 1, 2, 3, 4].map(|index| identity(&key, index));
    let strangers = strangers.into_iter().chain([y.public_key()]);
    let strangers = Some(strangers.try_collect().unwrap());
    let refused = key.ceremony().draft_replace(pair, strangers, None);
    let ends = format!("{} cannot help", text(&y.public_key()));
    assert!(refused.unwrap_err().ends_with(&ends));

    // F is replaced without G: the two that hold their shares have no mask keys with each
    // other, and every other holder as the helpers is refused, with the two named.
    key.replace(5, x.clone(), &[0, 1, 2, 3, 4]).unwrap();
    let pair = (identity(&key, 0), y.public_key());
    let refused = key.ceremony().draft_replace(pair, None, None).unwrap_err();
    let ends = format!(
        "{} and {}, the holders of the shares 5 and 6: name one of the two",
        text(&x.public_key()),
        text(&identity(&key, 6))
    );
    assert!(refused.ends_with(&ends), "{refused}");
    // The replacement of G, with X a helper, is drafted.
    let pair = (identity(&key, 6), y.public_key());
    let draft = key.ceremony().draft_replace(pair, None, None).unwrap();
    assert_eq!(draft.number, 1);
    assert_eq!(draft.helpers.len(), 6);

    // A node that has had one share, for another; a holder as the new node; a node that
    // holds nothing as the old one.
    let helpers = [1, 2, 3, 4, 6].map(|index| identity(&key, index));
    let helpers = Some(helpers.into_iter().try_collect().unwrap());
    let pair = (identity(&key, 0), identity(&key, 5));
    let refused = key.ceremony().draft_replace(pair, helpers, None);
    assert_eq!(refused.unwrap_err(), Refusal::Holder.to_string());
    key.replace(5, y.clone(), &[0, 1, 2, 3, 4]).unwrap();
    let helpers = [1, 2, 3, 4, 5].map(|index| identity(&key, index));
    let helpers = Some(helpers.into_iter().try_collect().unwrap());
    let pair = (identity(&key, 0), x.public_key());
    let refused = key
        .ceremony()
        .draft_replace(pair, helpers, None)
        .unwrap_err();
    assert!(refused.ends_with("it has had the share 5"), "{refused}");
    let pair = (x.public_key(), node(3).public_key());
    let refused = key.ceremony().draft_replace(pair, None, None).unwrap_err();
    assert_eq!(refused, Refusal::NotHolder.to_string());
}

//! Unit tests of `crate::pq::node`: a child module of it (`#[path]` in `src/pq/node.rs`), so
//! private items are in scope.

use super::*;
use crate::pq::{
    state::{self, Progress, State},
    xmss,
};
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use rand::{SeedableRng as _, rngs::StdRng};

const MESSAGE: xmss::Message = [0x42; xmss::MESSAGE_LEN];

type TestNode = Node<deterministic::Context>;

/// A source that serves the dealer's files with one byte of each chunk of `cpk` changed.
struct Tampered<'a>(&'a TestNode);

impl Source for Tampered<'_> {
    async fn read(
        &self,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        let mut bytes = self.0.read(ceremony, file, offset, len).await?;
        if file == File::Cpk {
            bytes[0] ^= 1;
        }
        Some(bytes)
    }
}

/// The committee's nodes, node 0 the dealer, and the ceremony's configuration: 3 of 4, two
/// leaves.
pub(crate) fn nodes(
    context: &deterministic::Context,
    cipher: Option<Cipher>,
) -> (Vec<TestNode>, state::Config) {
    let (signers, config) = state::tests::ceremony();
    let nodes = signers
        .into_iter()
        .enumerate()
        .map(|(index, signer)| {
            let context = context.child("node").with_attribute("index", index);
            Node::new(context, format!("node{index}-pq"), signer, cipher.clone())
        })
        .collect();
    (nodes, config)
}

/// Runs the ceremony until no node has anything to submit. The keyholders fetch from the dealer.
pub(crate) async fn run(state: &mut State, nodes: &mut [TestNode], config: &state::Config) {
    let mut rng = StdRng::seed_from_u64(11);
    let committee = &config.participants;
    state
        .apply(&Command::Start(config.clone()), committee, 1)
        .unwrap();
    loop {
        let mut submitted = false;
        for index in 0..nodes.len() {
            let ceremony = state.get(&config.id).unwrap().clone();
            let (dealer, others) = nodes.split_first_mut().unwrap();
            let command = match index.checked_sub(1) {
                None => dealer.advance(&ceremony, &Nowhere, &mut rng).await,
                Some(other) => others[other].advance(&ceremony, &*dealer, &mut rng).await,
            };
            if let Some(command) = command.unwrap() {
                state.apply(&command, committee, 2).unwrap();
                submitted = true;
            }
        }
        if !submitted {
            return;
        }
    }
}

#[test]
fn the_committee_runs_a_ceremony_and_signs_with_the_key() {
    deterministic::Runner::default().start(|context| async move {
        // 128 leaves: two chunks of `cpk`.
        let (mut nodes, mut config) = nodes(&context, None);
        config.log_leaves = 7;
        let mut state = State::default();
        run(&mut state, &mut nodes, &config).await;

        let ceremony = state.get(&config.id).unwrap();
        let (key, leaves) = ceremony.installed().unwrap();
        assert_eq!(leaves.remaining(), 127);

        // Keyholders 1 to 3 open leaf 100; node 3, not the dealer, combines from its own files.
        let mut openings = Vec::new();
        let mut randomizer = [0; xmss::N];
        for node in &nodes[1..] {
            let mut keyholder = node.keyholder(ceremony).await.unwrap().unwrap();
            let (ground, opening) = keyholder
                .open(0b1110, 100, &[9; xmss::N], &MESSAGE)
                .await
                .unwrap();
            randomizer = ground;
            openings.push(opening);
        }
        let public = nodes[3].public_file(&config.id).await.unwrap();
        let record = nodes[3].record(&config.id, 100).await.unwrap();
        let signature =
            threshold::combine(&public, &record, 100, &randomizer, &MESSAGE, &openings).unwrap();
        assert!(xmss::verify(&key, &MESSAGE, &signature));
        assert!(nodes[3].record(&config.id, 128).await.is_none());

        // Every node makes the validator's VRF proofs alone, under the manifest's root.
        let root = ceremony.manifest().unwrap().vrf_root;
        for node in &nodes {
            let proof = node.vrf_proof(&config.id, 9).await.unwrap();
            assert!(vrf::verify(&root, 9, &proof));
            assert!(node.vrf_proof(&config.id, 16).await.is_none());
        }
    });
}

#[test]
fn a_keyholder_refuses_files_that_do_not_match_the_manifest() {
    deterministic::Runner::default().start(|context| async move {
        let (mut nodes, config) = nodes(&context, None);
        let committee = &config.participants;
        let mut rng = StdRng::seed_from_u64(11);
        let mut state = State::default();
        state
            .apply(&Command::Start(config.clone()), committee, 1)
            .unwrap();
        // Every key, then the dealer's manifest.
        for index in [0, 1, 2, 3, 0] {
            let ceremony = state.get(&config.id).unwrap().clone();
            let command = nodes[index].advance(&ceremony, &Nowhere, &mut rng).await;
            state
                .apply(&command.unwrap().unwrap(), committee, 2)
                .unwrap();
        }
        let ceremony = state.get(&config.id).unwrap().clone();
        assert!(ceremony.manifest().is_some());

        let (dealer, others) = nodes.split_first_mut().unwrap();
        let keyholder = &mut others[0];
        let missing = keyholder.advance(&ceremony, &Nowhere, &mut rng).await;
        assert!(matches!(missing, Err(Error::Missing("public file"))));
        let tampered = keyholder
            .advance(&ceremony, &Tampered(dealer), &mut rng)
            .await;
        assert!(matches!(tampered, Err(Error::Dealer("cpk"))));
        // Nothing was stored, and the dealer's real files are accepted.
        assert!(keyholder.public_file(&config.id).await.is_none());
        let ready = keyholder
            .advance(&ceremony, &*dealer, &mut rng)
            .await
            .unwrap();
        assert!(matches!(ready, Some(Command::Ready(_))));
        assert_eq!(
            state.apply(&ready.unwrap(), committee, 3),
            Ok(Progress::Ready(1))
        );
    });
}

#[test]
fn a_restarted_keyholder_cannot_finish_the_ceremony() {
    deterministic::Runner::default().start(|context| async move {
        let (mut nodes, config) = nodes(&context, None);
        let committee = &config.participants;
        let mut rng = StdRng::seed_from_u64(11);
        let mut state = State::default();
        state
            .apply(&Command::Start(config.clone()), committee, 1)
            .unwrap();
        let ceremony = state.get(&config.id).unwrap().clone();
        let command = nodes[1]
            .advance(&ceremony, &Nowhere, &mut rng)
            .await
            .unwrap()
            .unwrap();
        // Not committed yet: the same key is submitted again.
        let again = nodes[1]
            .advance(&ceremony, &Nowhere, &mut rng)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, command);
        state.apply(&command, committee, 2).unwrap();

        // The same node after a restart: its key is in the state, and it no longer has it.
        let (mut restarted, _) = self::nodes(&context, None);
        let ceremony = state.get(&config.id).unwrap().clone();
        let lost = restarted[1].advance(&ceremony, &Nowhere, &mut rng).await;
        assert!(matches!(lost, Err(Error::Lost)));
    });
}

#[test]
fn a_sealed_vault_seals_the_share_at_rest() {
    deterministic::Runner::default().start(|context| async move {
        let cipher = Cipher::for_tests([7; 32]);
        let (mut nodes, config) = nodes(&context, Some(cipher));
        let mut state = State::default();
        run(&mut state, &mut nodes, &config).await;
        let ceremony = state.get(&config.id).unwrap();
        assert!(nodes[1].keyholder(ceremony).await.unwrap().is_some());

        // The same files without the vault's key, or under another one.
        let (plain, _) = self::nodes(&context, None);
        assert!(matches!(
            plain[1].keyholder(ceremony).await,
            Err(Error::Share)
        ));
        let (other, _) = self::nodes(&context, Some(Cipher::for_tests([8; 32])));
        assert!(matches!(
            other[1].keyholder(ceremony).await,
            Err(Error::Share)
        ));
    });
}

#[test]
fn a_keyholder_with_a_policy_demands_the_dealers_attestation_of_the_manifest() {
    use crate::attestation::{
        Evidence, GCP_TDX, Keys,
        testing::{Issuer, Vm},
    };
    deterministic::Runner::default().start(|context| async move {
        let (mut nodes, config) = nodes(&context, None);
        let committee = &config.participants;
        let mut rng = StdRng::seed_from_u64(11);
        let mut state = State::default();
        state
            .apply(&Command::Start(config.clone()), committee, 1)
            .unwrap();
        for index in [0, 1, 2, 3, 0] {
            let ceremony = state.get(&config.id).unwrap().clone();
            let command = nodes[index].advance(&ceremony, &Nowhere, &mut rng).await;
            state
                .apply(&command.unwrap().unwrap(), committee, 2)
                .unwrap();
        }
        let ceremony = state.get(&config.id).unwrap().clone();
        let digest = ceremony.manifest().unwrap().digest();

        // The issuer's tokens for a VM of the image the policy allows.
        let (issuer, vm) = (Issuer::new("test"), Vm::new("dealer"));
        let policy = serde_json::json!({
            "issuer": issuer.issuer,
            "audience": "eth-mpc-signer",
            "hwmodel": vm.hwmodel,
            "dbgstat": vm.dbgstat,
            "rtmr1": [vm.rtmr1],
            "rtmr2": [vm.rtmr2],
            "max_age_seconds": 300,
        });
        let policy = Policy::from_json(&policy.to_string()).unwrap();
        let now = context.current().duration_since(UNIX_EPOCH).unwrap();
        let statement = |identity: &PrivateKey, nonce: &[u8]| {
            let keys = Keys::new(&identity.public_key(), None, None);
            let binding = hex::encode(keys.binding(nonce));
            let claims = issuer.claims(&vm, "eth-mpc-signer", &[binding], now.as_secs());
            let statement = Statement {
                index: 0,
                vault: GCP_TDX.into(),
                keys: keys.clone(),
                tls_certificate: None,
                evidence: Some(Evidence {
                    platform: GCP_TDX.into(),
                    keys,
                    nonce: crate::import::hex0x(nonce),
                    token: issuer.sign(&claims),
                    vcek: None,
                }),
            };
            serde_json::to_vec(&statement).unwrap()
        };

        let (dealer, others) = nodes.split_first_mut().unwrap();
        let (keyholder, plain) = others.split_first_mut().unwrap();
        keyholder.trust = Some(Trust::new(policy, Some(issuer.jwks())));
        let file = File::Attestation.name(&config.id);
        let dealer_key = dealer.signer.clone();
        let other_key = plain[0].signer.clone();

        // The dealer here is not sealed: a keyholder without a policy takes its manifest.
        let ready = plain[0].advance(&ceremony, &*dealer, &mut rng).await;
        assert!(matches!(ready, Ok(Some(Command::Ready(_)))));
        let refused = keyholder.advance(&ceremony, &*dealer, &mut rng).await;
        assert!(matches!(refused, Err(Error::Attestation(_))), "{refused:?}");

        // Evidence for another manifest, or of another identity, is refused.
        for bytes in [
            statement(&dealer_key, &[7; 32]),
            statement(&other_key, &digest),
        ] {
            dealer.put(&file, bytes).await.unwrap();
            let refused = keyholder.advance(&ceremony, &*dealer, &mut rng).await;
            assert!(matches!(refused, Err(Error::Attestation(_))), "{refused:?}");
        }
        assert!(keyholder.public_file(&config.id).await.is_none());

        // The dealer's evidence for this manifest is accepted and kept.
        let attested = statement(&dealer_key, &digest);
        dealer.put(&file, attested.clone()).await.unwrap();
        let ready = keyholder.advance(&ceremony, &*dealer, &mut rng).await;
        assert!(matches!(ready, Ok(Some(Command::Ready(_)))), "{ready:?}");
        assert_eq!(keyholder.get(&file, None).await, Some(attested));
    });
}

#[test]
fn a_keyholder_refuses_a_seed_of_another_vrf_root() {
    deterministic::Runner::default().start(|context| async move {
        let (mut nodes, config) = nodes(&context, None);
        let committee = &config.participants;
        let mut rng = StdRng::seed_from_u64(11);
        let mut state = State::default();
        state
            .apply(&Command::Start(config.clone()), committee, 1)
            .unwrap();
        for node in &mut nodes {
            let ceremony = state.get(&config.id).unwrap().clone();
            let command = node.advance(&ceremony, &Nowhere, &mut rng).await;
            state
                .apply(&command.unwrap().unwrap(), committee, 2)
                .unwrap();
        }
        let ceremony = state.get(&config.id).unwrap().clone();
        let recipients = ceremony.recipients().unwrap();

        // The test deals in the dealer's place: the manifest has the root of one seed, and the
        // shares carry another.
        let mut cpk = Vec::new();
        let (threshold, leaves) = (config.threshold, config.log_leaves);
        let dealt = threshold::deal(&mut rng, 4, threshold, leaves, &mut cpk).unwrap();
        let root = vrf::Tree::build(&[1; 32], u32::from(config.vrf_depth), 0, 1).validator_root();
        let members = config.participants.iter().zip(&recipients);
        let members = members
            .map(|(identity, key)| Member {
                identity: identity.clone(),
                recipient: key.digest(),
            })
            .collect();
        let manifest = Manifest::new(config.id.clone(), threshold, members, &dealt.public, root);
        let (dealer, others) = nodes.split_first_mut().unwrap();
        for (share, recipient) in dealt.shares.iter().zip(recipients) {
            let sealed = dealing::seal(share, &[2; 32], &manifest, recipient).unwrap();
            let file = File::Sealed(share.index()).name(&config.id);
            dealer.put(&file, sealed.encode().to_vec()).await.unwrap();
        }
        let public = dealt.public.encode().to_vec();
        dealer
            .put(&File::Public.name(&config.id), public)
            .await
            .unwrap();
        dealer
            .put(&File::Cpk.name(&config.id), cpk.clone())
            .await
            .unwrap();
        let record = cpk[..RECORD_LEN].try_into().unwrap();
        let first = dealt
            .public
            .proof(crate::pq::state::CHECK_LEAF, record)
            .unwrap();
        let signed = SignedManifest::sign(&dealer.signer, manifest, first);
        let key = signed.manifest.key;
        state
            .apply(&Command::Manifest(signed), committee, 3)
            .unwrap();

        let ceremony = state.get(&config.id).unwrap().clone();
        let refused = others[0].advance(&ceremony, &*dealer, &mut rng).await;
        assert!(
            matches!(refused, Err(Error::Dealer("VRF seed"))),
            "{refused:?}"
        );
        // It kept neither the share nor the seed.
        assert!(
            others[0]
                .keyholder_of(&config.id, key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(others[0].vrf_proof(&config.id, 0).await.is_none());
    });
}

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

/// A source that serves the dealer's files with one byte of chunk 0 changed.
struct Tampered<'a>(&'a TestNode);

impl Source for Tampered<'_> {
    async fn public(&self, ceremony: &CeremonyId) -> Option<Vec<u8>> {
        self.0.public(ceremony).await
    }

    async fn chunk(&self, ceremony: &CeremonyId, index: usize) -> Option<Vec<u8>> {
        let mut chunk = self.0.chunk(ceremony, index).await?;
        chunk[0] ^= 1;
        Some(chunk)
    }

    async fn sealed(&self, ceremony: &CeremonyId, index: u8) -> Option<Vec<u8>> {
        self.0.sealed(ceremony, index).await
    }
}

/// The committee's nodes, node 0 the dealer, and the ceremony's configuration: 3 of 4, two
/// leaves.
fn nodes(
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
async fn run(state: &mut State, nodes: &mut [TestNode], config: &state::Config) {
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
        assert_eq!(leaves.remaining(), 128);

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

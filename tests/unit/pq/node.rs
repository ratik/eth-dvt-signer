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
        peer: &PublicKey,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        let mut bytes = self.0.read(peer, ceremony, file, offset, len).await?;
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
            let proof = node.vrf_proof(ceremony, 9).await.unwrap();
            assert!(vrf::verify(&root, 9, &proof));
            assert!(node.vrf_proof(ceremony, 16).await.is_none());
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

/// A write that stops after the file has its size leaves a file that is not whole, and the
/// node's actor tries the step again. A node takes no such file for its share or for its VRF
/// tree, with a vault's cipher and without: it makes both again.
#[test]
fn a_node_makes_again_a_file_that_was_not_written_whole() {
    for cipher in [None, Some(Cipher::for_tests([7; 32]))] {
        deterministic::Runner::default().start(|context| async move {
            let (mut nodes, config) = nodes(&context, cipher);
            let (id, committee) = (&config.id, &config.participants);
            let mut rng = StdRng::seed_from_u64(11);
            let mut state = State::default();
            state
                .apply(&Command::Start(config.clone()), committee, 1)
                .unwrap();
            // Every key, then the dealer's manifest.
            for index in [0, 1, 2, 3, 0] {
                let ceremony = state.get(id).unwrap().clone();
                let command = nodes[index].advance(&ceremony, &Nowhere, &mut rng).await;
                state
                    .apply(&command.unwrap().unwrap(), committee, 2)
                    .unwrap();
            }
            // A keyholder's tree and share, each with a size and nothing in it. The dealer's
            // tree with one byte of a node changed: it parses, and the proof of the seed's
            // first slot does not read that node.
            for file in ["vrf", SHARE] {
                let (blob, _) = context.open("node1-pq", &name(id, file)).await.unwrap();
                blob.resize(100).await.unwrap();
                blob.sync().await.unwrap();
            }
            assert!(nodes[1].get(&name(id, SHARE), None).await.is_some());
            let tree = nodes[0].get(&name(id, "vrf"), None).await.unwrap();
            let mut damaged = tree.clone();
            damaged[2] ^= 1;
            assert!(vrf::Tree::from_bytes(&damaged).is_some());
            nodes[0].put(&name(id, "vrf"), damaged).await.unwrap();

            let (dealer, others) = nodes.split_first_mut().unwrap();
            for index in 0..4usize {
                let ceremony = state.get(id).unwrap().clone();
                let ready = match index.checked_sub(1) {
                    None => dealer.advance(&ceremony, &Nowhere, &mut rng).await,
                    Some(other) => others[other].advance(&ceremony, &*dealer, &mut rng).await,
                };
                assert!(matches!(ready, Ok(Some(Command::Ready(_)))), "{ready:?}");
                state.apply(&ready.unwrap().unwrap(), committee, 3).unwrap();
            }
            // The key is installed, and both nodes have their share and the manifest's tree.
            let ceremony = state.get(id).unwrap();
            assert!(ceremony.installed().is_some());
            assert_eq!(nodes[0].get(&name(id, "vrf"), None).await, Some(tree));
            let root = ceremony.manifest().unwrap().vrf_root;
            for node in &nodes[..2] {
                assert!(node.keyholder(ceremony).await.unwrap().is_some());
                let proof = node.vrf_proof(ceremony, 9).await.unwrap();
                assert!(vrf::verify(&root, 9, &proof));
            }
        });
    }
}

/// A policy, the issuer's key set, and what makes a node's attestation of a nonce as a file: the
/// issuer's token for a VM of the image the policy allows.
fn attestations(
    context: &deterministic::Context,
) -> (Policy, Jwks, impl Fn(&PrivateKey, &[u8]) -> Vec<u8>) {
    use crate::attestation::{
        Evidence, GCP_TDX, Keys,
        testing::{Issuer, Vm},
    };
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
    let jwks = issuer.jwks();
    let statement = move |identity: &PrivateKey, nonce: &[u8]| {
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
    (policy, jwks, statement)
}

#[test]
fn a_keyholder_with_a_policy_demands_the_dealers_attestation_of_the_manifest() {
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

        let (policy, jwks, statement) = attestations(&context);

        let (dealer, others) = nodes.split_first_mut().unwrap();
        let (keyholder, plain) = others.split_first_mut().unwrap();
        keyholder.trust = Some(Trust::new(policy, Some(jwks)));
        let file = File::Attestation.name(&config.id);
        let dealer_key = dealer.signer.clone();
        let other_key = plain[0].signer.clone();

        // The dealer here is not sealed: a keyholder without a policy takes its manifest.
        let ready = plain[0].advance(&ceremony, &*dealer, &mut rng).await;
        assert!(matches!(ready, Ok(Some(Command::Ready(_)))));
        let refused = keyholder.advance(&ceremony, &*dealer, &mut rng).await;
        assert!(
            matches!(refused, Err(Error::Attestation(..))),
            "{refused:?}"
        );

        // Evidence for another manifest, or of another identity, is refused.
        for bytes in [
            statement(&dealer_key, &[7; 32]),
            statement(&other_key, &digest),
        ] {
            dealer.put(&file, bytes).await.unwrap();
            let refused = keyholder.advance(&ceremony, &*dealer, &mut rng).await;
            assert!(
                matches!(refused, Err(Error::Attestation(..))),
                "{refused:?}"
            );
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
                .keyholder_of(&ceremony, key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(others[0].vrf_proof(&ceremony, 0).await.is_none());
    });
}

// The replacement of a keyholder.

use crate::{dkg::approval, pq::state::tests as chain};
use commonware_utils::Probability;
use std::collections::BTreeSet;

/// The leaf the tests sign `MESSAGE` at: the first that a new keyholder opens.
const LEAF: u32 = 1;
/// Bytes of a leaf in a keyholder's record of openings.
const OPENED_LEN: u64 = crate::pq::keyholder::RECORD_LEN as u64;

/// What the nodes that are up serve, each from its partition, as a node's receiver does.
pub(crate) struct Served {
    nodes: Vec<TestNode>,
    pub(crate) down: BTreeSet<usize>,
}

impl Source for Served {
    async fn read(
        &self,
        peer: &PublicKey,
        ceremony: &CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    ) -> Option<Vec<u8>> {
        let nodes = self.nodes.iter().enumerate();
        let mut up = nodes.filter(|(position, _)| !self.down.contains(position));
        let (_, node) = up.find(|(_, node)| node.signer.public_key() == *peer)?;
        node.read(peer, ceremony, file, offset, len).await
    }
}

/// Nodes, their committed state and their anchor, around one installed key whose keyholders are
/// replaced. A node is named by its position: the ceremony's keyholders by share index, then the
/// nodes that hold nothing yet.
pub(crate) struct Net {
    context: deterministic::Context,
    pub(crate) state: State,
    pub(crate) config: state::Config,
    /// The commands of the ceremony: applied again, they are the state as an acknowledged
    /// rollback leaves it.
    ceremony: Vec<Command>,
    pub(crate) signers: Vec<PrivateKey>,
    /// A restart puts a new node in a node's place: what it had in memory is gone.
    nodes: Vec<TestNode>,
    pub(crate) served: Served,
    anchor: Arc<AnchorStore>,
    /// The operators' approvals, one file for all the nodes.
    approvals: std::path::PathBuf,
    /// Whether a node tidies its files before each step, as its actor does at every change.
    tidies: bool,
    rng: StdRng,
    /// The randomizer of `MESSAGE` at `LEAF`.
    randomizer: xmss::Digest,
}

impl Net {
    /// A key dealt by the test, installed, with each keyholder's files as a ceremony leaves
    /// them, and `spares` nodes that hold nothing.
    pub(crate) async fn new(
        context: &deterministic::Context,
        test: &str,
        (holders, config): (Vec<PrivateKey>, state::Config),
        spares: u64,
    ) -> Self {
        let dealt = chain::dealt(&holders, &config);
        let mut signers = holders;
        signers.extend((0..spares).map(chain::node));
        let approvals = std::env::temp_dir().join(format!(
            "eth-mpc-signer-pq-replace-{}-{test}",
            std::process::id()
        ));
        std::fs::write(&approvals, "").unwrap();
        let key = dealt.manifest.key;
        let mut net = Self {
            context: context.child("net"),
            state: State::default(),
            config,
            ceremony: dealt.commands,
            signers,
            nodes: Vec::new(),
            served: Served {
                nodes: Vec::new(),
                down: BTreeSet::new(),
            },
            anchor: Arc::new(AnchorStore::in_memory(&[7; 32].into())),
            approvals,
            tidies: true,
            rng: StdRng::seed_from_u64(11),
            randomizer: key.grind(LEAF, &[9; xmss::N], &MESSAGE).unwrap().0,
        };
        net.roll_back();
        net.nodes = (0..net.signers.len()).map(|at| net.node(at)).collect();
        net.served.nodes = (0..net.signers.len()).map(|at| net.node(at)).collect();

        let (id, ceremony) = (net.config.id.clone(), net.committed());
        let message = state::check_message(&dealt.manifest.digest());
        for (node, share) in net.nodes.iter().zip(&dealt.shares) {
            let public = dealt.public.encode().to_vec();
            node.put(&name(&id, "public"), public).await.unwrap();
            node.put(&name(&id, "cpk"), dealt.cpk.clone())
                .await
                .unwrap();
            let tree = node.vrf_tree(&chain::VRF_SEED, net.config.vrf_depth);
            let tree = tree.await.unwrap().to_bytes();
            node.put(&name(&id, "vrf"), tree).await.unwrap();
            let secrets = Zeroizing::new([&chain::VRF_SEED[..], &share.encode()].concat());
            node.seal(&name(&id, SHARE), &secrets).await.unwrap();
            // The first leaf has the check's pair in its record.
            let mut keyholder = node.keyholder(&ceremony).await.unwrap().unwrap();
            keyholder
                .open_with(state::CHECK_LEAF, &dealt.randomizer, &message)
                .await
                .unwrap();
        }
        net
    }

    /// A node as its process starts it, over the files it left.
    pub(crate) fn node(&self, position: usize) -> TestNode {
        let context = self.context.child("node");
        let context = context.with_attribute("index", position);
        let signer = self.signers[position].clone();
        let approvals = Approvals::new(Some(self.approvals.clone()));
        Node::new(context, format!("node{position}-pq"), signer, None)
            .guarded(approvals, Some(self.anchor.clone()))
    }

    fn restart(&mut self, position: usize) {
        self.nodes[position] = self.node(position);
    }

    /// The state as an acknowledged rollback to the installed key leaves it: without any
    /// attempt.
    fn roll_back(&mut self) {
        self.state = State::default();
        for command in &self.ceremony {
            self.state
                .apply(command, &self.config.participants, 1)
                .unwrap();
        }
    }

    fn committed(&self) -> Ceremony {
        self.state.get(&self.config.id).unwrap().clone()
    }

    fn apply(&mut self, command: &Command) -> state::Outcome {
        self.state.apply(command, &self.config.participants, 9)
    }

    fn identity(&self, position: usize) -> PublicKey {
        self.signers[position].public_key()
    }

    /// The node that holds the share `index` now.
    fn holder(&self, index: u8) -> usize {
        let holder = &self.committed().holders()[usize::from(index)];
        let found = self
            .signers
            .iter()
            .position(|signer| signer.public_key() == *holder);
        found.unwrap()
    }

    /// The approved replacement of the holder of the share `index` by the node `new`, with the
    /// holders of the shares `helpers`: the key's next attempt is open.
    fn replace(&mut self, index: u8, new: usize, helpers: &[u8]) -> Replace {
        let ceremony = self.committed();
        let holders = ceremony.holders();
        let helpers = helpers.iter().map(|at| holders[usize::from(*at)].clone());
        let replace = Replace {
            ceremony: self.config.id.clone(),
            number: ceremony.attempts(),
            old: holders[usize::from(index)].clone(),
            new: self.identity(new),
            helpers: helpers.try_collect().unwrap(),
        };
        self.apply(&Command::Replace(replace.clone())).unwrap();
        replace
    }

    /// The operators approve the key's holders as they are after `replace`.
    fn approve(&self, replace: &Replace) {
        let ceremony = self.committed();
        let mut after = ceremony.holders();
        after[usize::from(ceremony.holds(&replace.old).unwrap())] = replace.new.clone();
        let after: Set<PublicKey> = after.into_iter().try_collect().unwrap();
        let key = state::validator_key(&ceremony.installed().unwrap().0);
        let mut approved = std::fs::read_to_string(&self.approvals).unwrap();
        approved.push_str(&format!("{}\n", approval::line(&key, &after)));
        std::fs::write(&self.approvals, approved).unwrap();
    }

    /// One step of the node on the state as committed.
    async fn step(&mut self, position: usize) -> Result<Option<Command>, Error> {
        let ceremony = self.committed();
        let node = &mut self.nodes[position];
        if self.tidies {
            node.tidy(&ceremony).await.unwrap();
        }
        node.advance(&ceremony, &self.served, &mut self.rng).await
    }

    /// One step of the node, and what it submits is committed.
    async fn submit(&mut self, position: usize) -> state::Outcome {
        let command = self.step(position).await.unwrap().unwrap();
        self.apply(&command)
    }

    /// Every node that is up steps, and what it submits is committed, round after round until a
    /// round changes nothing. A node that could not do its step steps no more, as its actor
    /// leaves an attempt it cannot finish: what stopped each node.
    async fn settle(&mut self) -> Vec<Option<Error>> {
        let mut stopped: Vec<Option<Error>> = self.nodes.iter().map(|_| None).collect();
        loop {
            let before = self.committed();
            for (position, stopped) in stopped.iter_mut().enumerate() {
                if self.served.down.contains(&position) || stopped.is_some() {
                    continue;
                }
                match self.step(position).await {
                    Ok(Some(command)) => drop(self.apply(&command)),
                    Ok(None) => {}
                    Err(error) => *stopped = Some(error),
                }
            }
            if self.committed() == before {
                return stopped;
            }
        }
    }

    /// A whole replacement, approved by the approvers and the operators: the holder of the
    /// share `index` by the node `new`.
    pub(crate) async fn replaced(&mut self, index: u8, new: usize, helpers: &[u8]) {
        let replace = self.replace(index, new, helpers);
        self.approve(&replace);
        let errors = self.settle().await;
        assert!(errors.iter().all(Option::is_none), "{errors:?}");
        assert_eq!(self.holder(index), new);
    }

    /// The openings of `MESSAGE` at `LEAF` that the holder of the share `index` gives, with what
    /// its node finds in its files: one for each quorum it is in. `None` if it finds no share.
    async fn openings(&self, index: u8) -> Option<Vec<Opening>> {
        let node = &self.nodes[self.holder(index)];
        let mut keyholder = node.keyholder(&self.committed()).await.ok()??;
        let opened = keyholder.open_with(LEAF, &self.randomizer, &MESSAGE);
        Some(opened.await.unwrap())
    }

    /// Whether the signature of `quorum` verifies, from each holder's openings, by share index.
    async fn combines(&self, quorum: Parties, openings: &[Option<Vec<Opening>>]) -> bool {
        let (id, ceremony) = (&self.config.id, self.committed());
        let (key, _) = ceremony.installed().unwrap();
        let (n, t) = (self.config.participants.len() as u8, self.config.threshold);
        let members = (0..n).filter(|index| quorum >> index & 1 == 1);
        let of_quorum: Option<Vec<Opening>> = members
            .clone()
            .map(|index| {
                let at = state::quorums_of(n, t, index).position(|own| own == quorum);
                Some(openings[usize::from(index)].as_ref()?[at.unwrap()])
            })
            .collect();
        let Some(of_quorum) = of_quorum else {
            return false;
        };
        let node = &self.nodes[self.holder(members.clone().next().unwrap())];
        let public = node.public_file(id).await.unwrap();
        let record = node.record(id, LEAF).await.unwrap();
        let randomizer = &self.randomizer;
        threshold::combine(&public, &record, LEAF, randomizer, &MESSAGE, &of_quorum)
            .is_some_and(|signature| xmss::verify(&key, &MESSAGE, &signature))
    }

    /// Whether the holders of the shares `quorum` sign `MESSAGE` at `LEAF`.
    async fn signs(&self, quorum: &[u8]) -> bool {
        let mut openings = vec![None; self.config.participants.len()];
        for index in quorum {
            openings[usize::from(*index)] = self.openings(*index).await;
        }
        let quorum = quorum.iter().fold(0, |mask: Parties, at| mask | 1 << at);
        self.combines(quorum, &openings).await
    }

    /// Whether every quorum of the key signs.
    async fn all_sign(&self) -> bool {
        let (n, t) = (self.config.participants.len() as u8, self.config.threshold);
        let mut openings = Vec::new();
        for index in 0..n {
            openings.push(self.openings(index).await);
        }
        for quorum in crate::pq::tprf::quorums(n, t) {
            if !self.combines(quorum, &openings).await {
                return false;
            }
        }
        true
    }

    /// The node's files of the key that hold anything, sorted, a file of an attempt without the
    /// attempt's digest.
    async fn files(&self, position: usize) -> Vec<String> {
        let (id, node) = (&self.config.id, &self.nodes[position]);
        let mut files = Vec::new();
        for file in node.context.scan(&node.partition).await.unwrap_or_default() {
            if node.get(&file, Some((0, 1))).await.is_none() {
                continue;
            }
            let name = String::from_utf8(file.clone()).unwrap();
            let name = name.strip_prefix(&format!("{id}.")).unwrap().to_string();
            files.push(match attempt_of(id, &file) {
                Some((number, _, kind)) => format!("attempt.{number}.{kind}"),
                None => name,
            });
        }
        files.sort();
        files
    }

    /// The bytes of the node's file of the attempt `number` of the kind `kind`.
    async fn attempt_file(&self, position: usize, number: u32, kind: &str) -> Option<Vec<u8>> {
        let (id, node) = (&self.config.id, &self.nodes[position]);
        for file in node.context.scan(&node.partition).await.unwrap_or_default() {
            if attempt_of(id, &file).is_some_and(|(of, _, its)| (of, its) == (number, kind)) {
                return node.get(&file, None).await;
            }
        }
        None
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.approvals);
    }
}

/// What a keyholder of the ceremony keeps, what a node keeps that took a share by the attempt
/// `number`, and what a node keeps that holds none any more.
const DEALT: [&str; 4] = ["cpk", "public", "share", "vrf"];
fn entered_files(number: u32) -> Vec<String> {
    let share = format!("attempt.{number}.share");
    vec![share, "cpk".into(), "public".into(), "vrf".into()]
}
const REPLACED: [&str; 2] = ["cpk", "public"];

#[test]
fn a_lost_keyholder_is_replaced_and_the_new_one_signs() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "replaced", chain::four(), 1).await;
        let (id, key) = (
            net.config.id.clone(),
            net.committed().installed().unwrap().0,
        );
        assert!(net.signs(&[0, 1, 3]).await);
        let root = net.committed().manifest().unwrap().vrf_root;

        // D is lost. E, which has no file of the key, takes its share from A, B and C. Each of
        // them has its record of openings open, as a node that signs has: a record has one
        // handle, and a helper needs none.
        net.served.down.insert(3);
        let mut signing = Vec::new();
        for helper in 0..3 {
            let keyholder = net.nodes[helper].keyholder(&net.committed()).await;
            signing.push(keyholder.unwrap().unwrap());
        }
        net.replaced(3, 4, &[0, 1, 2]).await;
        drop(signing);
        let ceremony = net.committed();
        assert_eq!(ceremony.since(3), 1);
        assert_eq!(ceremony.installed_attempts().len(), 1);
        assert!(net.all_sign().await);
        // The anchor has E for that share, and for no other.
        let e = net.identity(4);
        assert!(
            net.anchor
                .bind_holder(&key.to_bytes(), &e, 3)
                .await
                .unwrap()
        );
        assert!(
            !net.anchor
                .bind_holder(&key.to_bytes(), &e, 2)
                .await
                .unwrap()
        );

        // E's VRF proof is of the validator's tree, which the replacement does not change.
        let proof = net.nodes[4].vrf_proof(&ceremony, 9).await.unwrap();
        assert!(vrf::verify(&root, 9, &proof));
        assert_eq!(ceremony.manifest().unwrap().vrf_root, root);

        // What is left: nothing of the attempt on a helper, and on E its share.
        for helper in 0..3 {
            assert_eq!(net.files(helper).await, DEALT);
        }
        assert_eq!(net.files(4).await, entered_files(0));

        // D comes back. It holds no share: its secrets go, and it keeps what a coordinator
        // signs with, and its record of openings.
        assert_eq!(net.files(3).await, DEALT);
        net.served.down.remove(&3);
        net.restart(3);
        assert!(net.settle().await.iter().all(Option::is_none));
        assert_eq!(net.files(3).await, REPLACED);
        assert!(net.nodes[3].keyholder(&ceremony).await.unwrap().is_none());
        assert!(net.nodes[3].vrf_proof(&ceremony, 9).await.is_none());
        assert!(net.nodes[3].public_file(&id).await.is_some());
        assert!(net.nodes[3].record(&id, LEAF).await.is_some());
        let record = net.context.open("node3-pq-openings", &key.to_bytes()).await;
        assert_eq!(record.unwrap().1, 2 * OPENED_LEN);
        // Its return changed nothing for the others.
        assert!(net.all_sign().await);
    });
}

#[test]
fn a_helper_waits_for_its_operators_approval() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "approval", chain::four(), 1).await;
        let replace = net.replace(3, 4, &[0, 1, 2]);
        // Until the new keyholder's key is in the state a helper has nothing to do.
        assert!(matches!(net.step(0).await, Ok(None)));
        net.submit(4).await.unwrap();

        // No approval file, and a file without this key and these holders.
        let anchor = Some(net.anchor.clone());
        net.nodes[0] = net.node(0).guarded(Approvals::default(), anchor);
        let refused = net.step(0).await;
        assert!(
            matches!(refused, Err(Error::NotApproved(NotApproved::NoFile))),
            "{refused:?}"
        );
        let refused = net.step(1).await;
        assert!(
            matches!(refused, Err(Error::NotApproved(NotApproved::NotListed))),
            "{refused:?}"
        );
        // Nothing was sealed.
        for helper in 0..3 {
            assert_eq!(net.files(helper).await, DEALT);
        }

        // Approved, without a restart. The node whose operator has no file still gives nothing,
        // and the attempt waits for it.
        net.approve(&replace);
        assert_eq!(net.submit(1).await, Ok(state::Progress::Helped(1)));
        assert_eq!(net.submit(2).await, Ok(state::Progress::Helped(2)));
        let errors = net.settle().await;
        assert!(matches!(errors[0], Some(Error::NotApproved(_))));
        assert!(net.committed().attempt().is_some());
        assert_eq!(net.holder(3), 3);
    });
}

#[test]
fn a_helper_gives_nothing_to_a_node_the_anchor_has_for_another_share() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "bound", chain::four(), 1).await;
        // D is down. E takes its share, and the helpers bind it to that share.
        net.served.down.insert(3);
        net.replaced(3, 4, &[0, 1, 2]).await;

        // An acknowledged rollback of the state to before the replacement, and D is up: the
        // state has forgotten E, and takes its replacement of C. The anchor has not: no helper
        // gives a part, and nothing is sealed.
        net.roll_back();
        net.served.down.clear();
        let replace = net.replace(2, 4, &[0, 1, 3]);
        net.approve(&replace);
        let errors = net.settle().await;
        for helper in [0, 1, 3] {
            assert!(matches!(errors[helper], Some(Error::Bound)), "{errors:?}");
            assert_eq!(net.attempt_file(helper, 0, PART).await, None);
        }
        assert!(
            net.committed()
                .attempt()
                .is_some_and(|attempt| attempt.key().is_some())
        );
        assert_eq!(net.holder(2), 2);

        // The state has E for the share of C now, from its key on: it takes E for no other.
        let helpers = [0, 1, 2].map(|helper| net.identity(helper));
        let refused = net.apply(&Command::Replace(Replace {
            number: 1,
            old: net.identity(3),
            helpers: helpers.into_iter().try_collect().unwrap(),
            ..replace
        }));
        assert_eq!(refused, Err(state::Refusal::Bound));
        // In a state without that attempt, for the share the anchor has it for, the helpers
        // give their parts again.
        net.roll_back();
        net.replaced(3, 4, &[0, 1, 2]).await;
        assert!(net.all_sign().await);
    });
}

#[test]
fn a_helper_with_a_policy_demands_the_new_keyholders_attestation_of_the_attempt() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "attested", chain::four(), 1).await;
        let (policy, jwks, statement) = attestations(&context);
        let replace = net.replace(3, 4, &[0, 1, 2]);
        net.approve(&replace);
        net.submit(4).await.unwrap();
        let ceremony = net.committed();
        let digest = ceremony.attempt().unwrap().digest(&net.config).unwrap();
        let file = File::Entrant(0, digest).name(&net.config.id);
        net.nodes[0].trust = Some(Trust::new(policy, Some(jwks)));
        let (new, other) = (net.signers[4].clone(), net.signers[1].clone());

        // The new keyholder here is not sealed: a helper without a policy gives its part.
        assert_eq!(net.nodes[4].get(&file, None).await.unwrap(), b"null");
        assert_eq!(net.submit(1).await, Ok(state::Progress::Helped(1)));
        // One with a policy refuses it, and evidence of another attempt, or of another node.
        let refused = net.step(0).await;
        assert!(
            matches!(refused, Err(Error::Attestation(..))),
            "{refused:?}"
        );
        for bytes in [statement(&new, &[7; 32]), statement(&other, &digest)] {
            net.nodes[4].put(&file, bytes).await.unwrap();
            let refused = net.step(0).await;
            assert!(
                matches!(refused, Err(Error::Attestation(..))),
                "{refused:?}"
            );
        }
        assert_eq!(net.attempt_file(0, 0, PART).await, None);

        // Its evidence for this attempt is accepted.
        net.nodes[4]
            .put(&file, statement(&new, &digest))
            .await
            .unwrap();
        assert_eq!(net.submit(0).await, Ok(state::Progress::Helped(0)));
        assert!(net.settle().await.iter().all(Option::is_none));
        assert_eq!(net.holder(3), 4);
        // The copy the helper kept of it goes with the attempt.
        assert_eq!(net.files(0).await, DEALT);
    });
}

#[test]
fn a_wrong_seed_or_share_of_a_helper_ends_the_attempt() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "wrong", chain::four(), 1).await;
        let share = name(&net.config.id, SHARE);
        // The helper's stored secrets with another VRF seed.
        async fn reseed(node: &TestNode, share: &[u8], seed: u8) {
            let mut secrets = node.unseal(share).await.unwrap().unwrap();
            secrets[..32].fill(seed);
            node.seal(share, &secrets).await.unwrap();
        }

        // One helper has another seed: the new keyholder takes none.
        reseed(&net.nodes[0], &share, 1).await;
        let replace = net.replace(3, 4, &[0, 1, 2]);
        net.approve(&replace);
        let errors = net.settle().await;
        assert!(
            matches!(errors[4], Some(Error::Parts("two VRF seeds"))),
            "{errors:?}"
        );
        assert_eq!(net.attempt_file(4, 0, SHARE).await, None);

        // All have one seed, and it is not the validator's: the tree of it has another root.
        // The new keyholder erases the share it made, and keeps no tree.
        reseed(&net.nodes[1], &share, 1).await;
        reseed(&net.nodes[2], &share, 1).await;
        net.replace(3, 4, &[0, 1, 2]);
        let errors = net.settle().await;
        assert!(
            matches!(errors[4], Some(Error::Dealer("VRF seed"))),
            "{errors:?}"
        );
        assert_eq!(net.attempt_file(4, 1, SHARE).await, None);
        assert_eq!(
            net.files(4).await,
            ["attempt.1.attestation", "cpk", "public"]
        );

        // The same, and the new keyholder has the validator's tree from before: the tree is
        // not taken for the seed's.
        net.replace(3, 4, &[0, 1, 2]);
        let tree = name(&net.config.id, "vrf");
        let kept = net.nodes[0].get(&tree, None).await.unwrap();
        net.nodes[4].put(&tree, kept).await.unwrap();
        let errors = net.settle().await;
        assert!(
            matches!(errors[4], Some(Error::Dealer("VRF seed"))),
            "{errors:?}"
        );
        assert_eq!(net.attempt_file(4, 2, SHARE).await, None);

        // The right seed, and one helper with a share of another key: the check fails, the
        // holder stays, and nobody keeps a file of the attempt.
        for helper in 0..3 {
            reseed(&net.nodes[helper], &share, chain::VRF_SEED[0]).await;
        }
        let mut cpk = Vec::new();
        let other = threshold::deal(&mut net.rng, 4, 3, 3, &mut cpk).unwrap();
        let secrets = [&chain::VRF_SEED[..], &other.shares[0].encode()].concat();
        let secrets = Zeroizing::new(secrets);
        net.nodes[0].seal(&share, &secrets).await.unwrap();
        net.replace(3, 4, &[0, 1, 2]);
        assert!(net.settle().await.iter().all(Option::is_none));
        assert!(net.committed().attempt().unwrap().failed());
        assert_eq!(net.holder(3), 3);
        for helper in 0..3 {
            assert_eq!(net.files(helper).await, DEALT);
        }
        assert_eq!(net.files(4).await, REPLACED);
    });
}

#[test]
fn a_node_that_restarts_goes_on_from_its_files() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "restarts", chain::four(), 1).await;
        let replace = net.replace(3, 4, &[0, 1, 2]);
        net.approve(&replace);

        // The new keyholder stops before its key is in the state: it makes another and goes on.
        let first = net.step(4).await.unwrap().unwrap();
        net.restart(4);
        let second = net.step(4).await.unwrap().unwrap();
        assert!(matches!(second, Command::Entrant(_)) && second != first);
        // But the key of the process that stopped reaches a block after all: the state has a
        // key that the node has not, and the attempt cannot finish.
        net.apply(&first).unwrap();
        assert!(matches!(net.step(4).await, Err(Error::Lost)));
        assert_eq!(net.apply(&second), Err(state::Refusal::Conflict));

        // The next attempt. It stops after its key is in the state and before it has the
        // share: the same.
        net.replace(3, 4, &[0, 1, 2]);
        net.submit(4).await.unwrap();
        net.submit(0).await.unwrap();
        net.restart(4);
        assert!(matches!(net.step(4).await, Err(Error::Lost)));

        // The next attempt. A helper stops after it wrote its part: the same part, and its
        // statement again.
        net.replace(3, 4, &[0, 1, 2]);
        net.submit(4).await.unwrap();
        let helped = net.step(0).await.unwrap().unwrap();
        let part = net.attempt_file(0, 2, PART).await.unwrap();
        net.restart(0);
        assert_eq!(net.step(0).await.unwrap().unwrap(), helped);
        assert_eq!(net.attempt_file(0, 2, PART).await.unwrap(), part);
        for helper in 0..3 {
            net.submit(helper).await.unwrap();
        }

        // The new keyholder stops after it stored the share: it goes on from the file, the
        // tree again if it had not written it, and reads no part again.
        let entered = net.step(4).await.unwrap().unwrap();
        assert!(matches!(entered, Command::Entered(_)));
        net.served.down.extend([0, 1, 2]);
        let tree = name(&net.config.id, "vrf");
        net.nodes[4].erase(&tree).await.unwrap();
        net.restart(4);
        assert_eq!(net.step(4).await.unwrap().unwrap(), entered);
        assert!(net.nodes[4].get(&tree, None).await.is_some());
        // And after its statement, before the state has it: the same statement.
        net.restart(4);
        assert_eq!(net.step(4).await.unwrap().unwrap(), entered);
        net.served.down.clear();

        // Every node stops right after the replacement: each reads its share and signs.
        assert_eq!(net.apply(&entered), Ok(state::Progress::Replaced(3)));
        for position in 0..5 {
            net.restart(position);
        }
        assert!(net.settle().await.iter().all(Option::is_none));
        assert!(net.all_sign().await);
        assert_eq!(net.files(4).await, entered_files(2));
    });
}

#[test]
fn a_share_changes_hands_three_times_and_more() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "chain", chain::four(), 4).await;
        // D, then each node that took its share, is replaced; then A, with the last of them a
        // helper. Every node restarts after each.
        let mut last = 3;
        for (number, new) in (4..7).enumerate() {
            net.served.down.insert(last);
            net.replaced(3, new, &[0, 1, 2]).await;
            net.served.down.remove(&last);
            for position in 0..net.nodes.len() {
                net.restart(position);
            }
            assert!(net.settle().await.iter().all(Option::is_none));
            assert!(net.all_sign().await);
            assert_eq!(net.files(new).await, entered_files(number as u32));
            assert_eq!(net.files(last).await, REPLACED);
            for helper in 0..3 {
                assert_eq!(net.files(helper).await, DEALT);
            }
            last = new;
        }
        net.replaced(0, 7, &[1, 2, 3]).await;
        assert!(net.all_sign().await);
        assert_eq!(net.files(7).await, entered_files(3));
        assert_eq!(net.files(0).await, REPLACED);
        assert_eq!(net.files(6).await, entered_files(2));
        assert_eq!(net.committed().since(3), 1);
    });
}

/// 5 of 7 with F and G lost: F by X, then G by Y, then X by X', then Y by Y'. Positions: the
/// ceremony's keyholders 0 to 6, then X, Y, X' and Y' at 7 to 10.
async fn two_lost_of_seven(net: &mut Net) -> Vec<Ceremony> {
    let mut states = vec![net.committed()];
    net.served.down.extend([5, 6]);
    // G is lost: X has no mask keys with it.
    net.replaced(5, 7, &[0, 1, 2, 3, 4]).await;
    states.push(net.committed());
    assert!(net.signs(&[0, 1, 2, 3, 5]).await);
    assert!(!net.signs(&[0, 1, 2, 5, 6]).await);
    // X makes mask keys for the pair, and keeps them in a file of the attempt.
    net.replaced(6, 8, &[0, 1, 2, 3, 4, 5]).await;
    states.push(net.committed());
    assert!(net.all_sign().await);
    // Y has the pair's keys in its share, and gives them to X'; X' gives them to Y'.
    net.replaced(5, 9, &[0, 1, 2, 3, 4, 6]).await;
    states.push(net.committed());
    assert!(net.all_sign().await);
    net.replaced(6, 10, &[0, 1, 2, 3, 4, 5]).await;
    states.push(net.committed());
    assert!(net.all_sign().await);
    states
}

#[test]
fn two_lost_of_seven_are_replaced_and_replaced_again() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "seven", chain::seven(), 4).await;
        let mut states = vec![net.committed()];
        net.served.down.extend([5, 6]);
        net.replaced(5, 7, &[0, 1, 2, 3, 4]).await;
        states.push(net.committed());
        assert_eq!(net.files(7).await, entered_files(0));

        // One file of mask keys in all: X's, for the share of G. It goes when X is replaced.
        net.replaced(6, 8, &[0, 1, 2, 3, 4, 5]).await;
        let mut of_x = entered_files(0);
        of_x.insert(1, "attempt.1.masks".into());
        assert_eq!(net.files(7).await, of_x);
        assert_eq!(net.files(8).await, entered_files(1));
        assert!(net.all_sign().await);
        // X restarts: it reads the mask keys with its share.
        net.restart(7);
        assert!(net.signs(&[0, 1, 2, 5, 6]).await);

        net.replaced(5, 9, &[0, 1, 2, 3, 4, 6]).await;
        assert_eq!(net.files(7).await, REPLACED);
        assert_eq!(net.files(9).await, entered_files(2));
        assert!(net.all_sign().await);
        net.replaced(6, 10, &[0, 1, 2, 3, 4, 5]).await;
        assert!(net.all_sign().await);
        for helper in 0..5 {
            assert_eq!(net.files(helper).await, DEALT);
        }
        for (position, files) in [(8, REPLACED.to_vec()), (5, DEALT.to_vec())] {
            assert_eq!(net.files(position).await, files);
        }
        assert_eq!(net.files(9).await, entered_files(2));
        assert_eq!(net.files(10).await, entered_files(3));
    });
}

#[test]
fn a_node_finds_its_files_from_the_state_it_has() {
    deterministic::Runner::default().start(|context| async move {
        // The same chain, and no node tidies until its end.
        let mut net = Net::new(&context, "untidy", chain::seven(), 4).await;
        net.tidies = false;
        let states = two_lost_of_seven(&mut net).await;
        let mut kept = Vec::new();
        for position in 0..net.nodes.len() {
            kept.push(net.files(position).await);
        }
        assert!(kept[7].contains(&"attempt.1.masks".to_string()));
        assert!(kept[0].contains(&"attempt.3.part".to_string()));

        // A state that has not reached an attempt erases nothing of it: X' and Y' at the state
        // before either came, and at the one where X' is taking its share.
        for (position, state) in [(9, &states[0]), (10, &states[0]), (10, &states[3])] {
            net.nodes[position].tidy(state).await.unwrap();
            assert_eq!(net.files(position).await, kept[position]);
        }
        // The state put in place, without its commands: each node has the files it would have
        // had by following them.
        let last = net.committed();
        for node in &net.nodes {
            node.tidy(&last).await.unwrap();
        }
        for helper in 0..5 {
            assert_eq!(net.files(helper).await, DEALT);
        }
        for replaced in [7, 8] {
            assert_eq!(net.files(replaced).await, REPLACED);
        }
        assert_eq!(net.files(9).await, entered_files(2));
        assert_eq!(net.files(10).await, entered_files(3));
        // F and G, which were down through it all, hold nothing.
        for lost in [5, 6] {
            assert_eq!(kept[lost], DEALT);
            assert_eq!(net.files(lost).await, REPLACED);
        }
        assert!(net.all_sign().await);
    });
}

#[test]
fn a_keyholder_that_comes_back_takes_its_share_again() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "back", chain::four(), 1).await;
        // D is down while E takes its share, and starts when it is to take it back: it sees
        // the last state only.
        net.served.down.insert(3);
        net.replaced(3, 4, &[0, 1, 2]).await;
        let dealt = net.nodes[3].unseal(&name(&net.config.id, SHARE)).await;
        assert!(dealt.unwrap().is_some());
        net.served.down.remove(&3);
        net.restart(3);
        net.replaced(3, 3, &[0, 1, 2]).await;

        // It uses the share of the last attempt. Its dealt share is gone, and E's files.
        assert_eq!(net.files(3).await, entered_files(1));
        assert_eq!(net.files(4).await, REPLACED);
        assert!(net.all_sign().await);
        assert!(
            net.nodes[4]
                .keyholder(&net.committed())
                .await
                .unwrap()
                .is_none()
        );
        // Its record of openings is the one it had.
        let key = net.committed().installed().unwrap().0.to_bytes();
        let record = net.context.open("node3-pq-openings", &key).await;
        assert_eq!(record.unwrap().1, 2 * OPENED_LEN);
    });
}

#[test]
fn a_file_of_a_branch_that_was_rolled_back_is_not_used() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "branch", chain::four(), 1).await;
        net.replaced(3, 4, &[0, 1, 2]).await;
        let before = net.attempt_file(4, 0, SHARE).await.unwrap();

        // An acknowledged rollback to before the replacement. The state has not reached the
        // attempt: its files stay. D, which saw itself replaced and erased its share, is a
        // holder without one.
        net.roll_back();
        assert!(net.settle().await.iter().all(Option::is_none));
        assert_eq!(net.files(4).await, entered_files(0));
        let keyholder = net.nodes[3].keyholder(&net.committed()).await;
        assert!(keyholder.unwrap().is_none());
        // The replacement again: the number comes again, the attempt is another. Until the new
        // keyholder's key is in the state the old file stays; then it goes.
        net.restart(4);
        let replace = net.replace(3, 4, &[0, 1, 2]);
        let entrant = net.step(4).await.unwrap().unwrap();
        assert_eq!(net.attempt_file(4, 0, SHARE).await, Some(before.clone()));
        net.apply(&entrant).unwrap();
        net.approve(&replace);
        assert!(matches!(net.step(4).await, Ok(None)));
        assert_eq!(net.attempt_file(4, 0, SHARE).await, None);

        // The share it holds in the end is made of the parts of this attempt.
        assert!(net.settle().await.iter().all(Option::is_none));
        assert_eq!(net.holder(3), 4);
        assert_eq!(net.files(4).await, entered_files(0));
        assert!(net.all_sign().await);
    });
}

/// A write that stops after the file has its size leaves a file that is not whole. The step is
/// tried again, and takes no such file for the key's public file or for the node's share.
#[test]
fn a_file_that_was_not_written_whole_is_written_again() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "torn", chain::four(), 1).await;
        let id = net.config.id.clone();
        // A file of the new keyholder with its size and nothing in it.
        let torn = async |net: &Net, file: &[u8], len: usize| {
            let (blob, _) = net.context.open("node4-pq", file).await.unwrap();
            blob.resize(len as u64).await.unwrap();
            blob.sync().await.unwrap();
        };
        let public = name(&id, "public");
        let len = net.nodes[0].get(&public, None).await.unwrap().len();
        torn(&net, &public, len).await;
        assert!(net.nodes[4].get(&public, Some((0, 1))).await.is_some());

        // The public file: fetched again.
        let replace = net.replace(3, 4, &[0, 1, 2]);
        net.approve(&replace);
        net.submit(4).await.unwrap();
        assert!(net.nodes[4].public_file(&id).await.is_some());
        for helper in 0..3 {
            net.submit(helper).await.unwrap();
        }

        // The share: the node has its key for the attempt still, and makes the share of the
        // parts again.
        let digest = net.committed().attempt().unwrap().digest(&net.config);
        let share = of_attempt(&id, 0, &digest.unwrap(), SHARE);
        torn(&net, &share, 100).await;
        assert!(net.nodes[4].unseal(&share).await.unwrap().is_some());
        let entered = net.step(4).await.unwrap().unwrap();
        assert_eq!(net.apply(&entered), Ok(state::Progress::Replaced(3)));
        assert!(net.settle().await.iter().all(Option::is_none));
        assert!(net.all_sign().await);
    });
}

/// A node that cannot list its files does not say that it tidied them: its actor tries again,
/// and then the files that are not in use go.
#[test]
fn a_node_that_cannot_list_its_files_erases_them_at_a_later_try() {
    deterministic::Runner::default().start(|context| async move {
        let mut net = Net::new(&context, "scan", chain::four(), 1).await;
        // D is down while E takes its share: it has its dealt share still.
        net.served.down.insert(3);
        net.replaced(3, 4, &[0, 1, 2]).await;
        assert_eq!(net.files(3).await, DEALT);

        let (ceremony, faults) = (net.committed(), net.context.storage_fault_config());
        let always = Probability::new(1, 1).unwrap();
        *faults.write() = deterministic::FaultConfig::default().scan(always);
        let tidied = net.nodes[3].tidy(&ceremony).await;
        assert!(matches!(tidied, Err(Error::Storage(_))));
        *faults.write() = deterministic::FaultConfig::default();
        assert_eq!(net.files(3).await, DEALT);
        net.nodes[3].tidy(&ceremony).await.unwrap();
        assert_eq!(net.files(3).await, REPLACED);
    });
}

#[test]
fn a_file_of_an_attempt_has_its_number_and_digest_in_its_name() {
    let (_, config) = chain::four();
    let id = &config.id;
    for (file, kind) in [
        (File::Part(7, [3; 32]), PART),
        (File::Entrant(7, [3; 32]), ATTESTATION),
    ] {
        assert_eq!(attempt_of(id, &file.name(id)), Some((7, [3; 32], kind)));
        let encoded = commonware_codec::Encode::encode(&file);
        assert_eq!(File::decode(encoded).unwrap(), file);
    }
    assert_eq!(
        attempt_of(id, &of_attempt(id, 0, &[0; 32], SHARE)),
        Some((0, [0; 32], SHARE))
    );
    // No file of the ceremony, and no file of another ceremony, reads as one.
    for other in [File::Public, File::Cpk, File::Sealed(3), File::Attestation] {
        assert_eq!(attempt_of(id, &other.name(id)), None);
        let encoded = commonware_codec::Encode::encode(&other);
        assert_eq!(File::decode(encoded).unwrap(), other);
    }
    let other = CeremonyId::new("approved.pq-1.attempt").unwrap();
    assert_eq!(attempt_of(id, &name(&other, SHARE)), None);
    assert_eq!(
        attempt_of(&other, &of_attempt(id, 0, &[0; 32], SHARE)),
        None
    );
}

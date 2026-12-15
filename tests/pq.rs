//! A leanXMSS dealer ceremony over the simulated network: four whole nodes, consensus, the
//! leanXMSS p2p channel, and a signature by the installed key.

mod common;

use common::{RETENTION, start_network};
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{
    TryCollect as _,
    ordered::{Quorum as _, Set},
};
use eth_dvt_signer::{
    dkg::CeremonyId,
    pq::{
        node::Node,
        signing::SignError,
        state::{self, Config},
        threshold, xmss,
    },
    types::Command,
};
use std::time::Duration;

const MESSAGE: xmss::Message = [0x42; xmss::MESSAGE_LEN];

/// The approvers start a ceremony of 128 leaves (two chunks of `cpk`, fetched over p2p) that
/// node 0 deals. Every node installs the same key, and three keyholders sign with it; then the
/// approvers give a message a leaf and the nodes sign it by the signing protocol.
#[test]
fn the_network_installs_a_leanxmss_key_and_signs_with_it() {
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let cluster = start_network(&context, RETENTION).await;
        let participants: Set<_> = cluster.keys.iter().cloned().try_collect().unwrap();
        let config = Config {
            id: CeremonyId::new("approved.pq-1").unwrap(),
            threshold: 3,
            participants,
            dealer: cluster.keys[0].clone(),
            log_leaves: 7,
            withdrawal_credentials: [0x01; 32],
            vrf_depth: 10,
        };
        let start = state::Command::Start(config.clone());

        // Without approvals the start never enters a block.
        cluster.clients[1].submit_pq(start.clone(), None).unwrap();
        context.sleep(Duration::from_secs(5)).await;
        let unapproved = cluster.clients[0].pq_ceremony(config.id.clone()).await;
        assert!(unapproved.unwrap().is_none());

        let endorsement = cluster.endorse(1, &Command::Pq(Box::new(start.clone())));
        cluster.clients[1]
            .submit_pq(start, Some(endorsement))
            .unwrap();

        let mut installed = Vec::new();
        for client in &cluster.clients {
            loop {
                let ceremony = client.pq_ceremony(config.id.clone()).await.unwrap();
                if let Some(ceremony) = ceremony.filter(|ceremony| ceremony.installed().is_some()) {
                    installed.push(ceremony);
                    break;
                }
                context.sleep(Duration::from_millis(200)).await;
            }
        }
        assert!(installed.windows(2).all(|pair| pair[0] == pair[1]));
        let ceremony = &installed[0];
        let (key, leaves) = ceremony.installed().unwrap();
        assert_eq!(leaves.remaining(), 127);

        // Each node's files, read as the node would: the share it stored, and `cpk`.
        let files = |index: u64| {
            Node::new(
                context.child("files").with_attribute("index", index),
                format!("node-{index}-pq"),
                PrivateKey::from_seed(index),
                None,
            )
        };
        let quorum = cluster.keys[1..]
            .iter()
            .map(|key| 1u16 << config.participants.index(key).unwrap().get())
            .sum();
        let mut openings = Vec::new();
        let mut randomizer = [0; xmss::N];
        for index in 1..4 {
            let mut keyholder = files(index).keyholder(ceremony).await.unwrap().unwrap();
            let (ground, opening) = keyholder
                .open(quorum, 100, &[9; xmss::N], &MESSAGE)
                .await
                .unwrap();
            randomizer = ground;
            openings.push(opening);
        }
        let combiner = files(3);
        let public = combiner.public_file(&config.id).await.unwrap();
        let record = combiner.record(&config.id, 100).await.unwrap();
        let signature =
            threshold::combine(&public, &record, 100, &randomizer, &MESSAGE, &openings).unwrap();
        assert!(xmss::verify(&key, &MESSAGE, &signature));
        assert_eq!(PrivateKey::from_seed(0).public_key(), cluster.keys[0]);

        // The signing protocol: nothing is signed until the approvers give the message a leaf.
        let approved: xmss::Message = [0x51; xmss::MESSAGE_LEN];
        let unapproved = cluster.pq[2].sign(config.id.clone(), approved).await;
        assert_eq!(unapproved.unwrap_err(), SignError::NotAssigned);
        let sign = state::Command::Sign {
            ceremony: config.id.clone(),
            message: approved,
        };
        let endorsement = cluster.endorse(2, &Command::Pq(Box::new(sign.clone())));
        cluster.clients[1]
            .submit_pq(sign, Some(endorsement))
            .unwrap();
        let signed = loop {
            match cluster.pq[2].sign(config.id.clone(), approved).await {
                Ok(signed) => break signed,
                Err(SignError::NotAssigned) => context.sleep(Duration::from_millis(200)).await,
                Err(error) => panic!("{error}"),
            }
        };
        assert_eq!(signed.leaf, 1);
        assert!(xmss::verify(&key, &approved, &signed.signature));
        // Another node gives the same signature: the keyholders opened the leaf once.
        let again = cluster.pq[0]
            .sign(config.id.clone(), approved)
            .await
            .unwrap();
        assert_eq!(again.signature.to_bytes(), signed.signature.to_bytes());
        let unknown = CeremonyId::new("approved.pq-2").unwrap();
        let unknown = cluster.pq[0].sign(unknown, approved).await;
        assert_eq!(unknown.unwrap_err(), SignError::Unknown);
    });
}

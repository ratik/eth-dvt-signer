//! Real-process end-to-end tests: the actual binary, one OS process per node, real authenticated
//! p2p, real HTTP, real storage. Slow; built only with the `test-hooks` feature:
//!
//! ```sh
//! cargo test --features test-hooks --test e2e
//! cargo test --release --features test-hooks,pq --test e2e   # with leanXMSS: docs/internals.md
//! cargo test --release --features test-hooks --test e2e latency -- --ignored --nocapture
//! ```

mod admin;
mod adversarial;
mod anchor;
mod bench;
mod clock;
mod concurrency;
mod crash;
mod eth2;
mod exits;
mod failures;
mod floor;
mod follower;
mod forks;
mod gateway;
mod gloas;
mod harness;
mod horizon;
mod import;
mod lag;
mod lifecycle;
mod limits;
#[cfg(feature = "pq")]
mod lodestar;
#[cfg(feature = "pq")]
mod pq;
#[cfg(feature = "pq")]
mod pq_replace;
mod readiness;
mod reconfigure;
mod recovery;
mod registrations;
mod replace;
mod reshare;
mod rollback;
mod signing;
mod tee;

/// Ceremony every scenario signs with.
pub const KEY: &str = "validator-001";

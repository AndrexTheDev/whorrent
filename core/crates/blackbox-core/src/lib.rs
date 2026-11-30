//! # blackbox-core
//!
//! The engine of the *BlackBox* Android client: a peer to peer client that
//! replaces Tor, VPN and classical proxies with four cooperating layers.
//!
//! | layer | module | guarantee |
//! |---|---|---|
//! | 1 - zero knowledge discovery | [`discovery`] | the index operator cannot learn which keyword was searched (information theoretic, split PIR) |
//! | 2 - embedded private transport | [`node`], [`transport`], [`net`] | sender and receiver anonymity through safety and private routes, per hop key agreement, no relay knows the complete path |
//! | 3 - plausible deniability storage | [`storage`] | every byte on disk is XOR blinded, no file name and no chunk is readable |
//! | 4 - adaptive mid latency mode | [`transport`] | constant frame and packet sizes plus Poisson shaped delays |
//!
//! The crate has no runtime specific dependencies, so the same code runs on
//! Android (through the JNI bridge in `blackbox-ffi`), on the command line and
//! inside a browser (compiled to `wasm32-unknown-unknown` for the QA console).

#![warn(missing_docs)]

pub mod bt;
pub mod crypto;
pub mod discovery;
pub mod engine;
pub mod engine_standard;
pub mod error;
pub mod ffi;
pub mod guard;
pub mod net;
pub mod node;
pub mod sim;
pub mod storage;
pub mod torrent;
pub mod transport;
pub mod wire;

pub use error::{Error, Result};

/// Version of the core.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

//! # blackbox-core
//!
//! The engine of the **BlackBox - anonymous torrents** Android client: a
//! peer to peer client that replaces Tor, VPN and classical proxies with
//! four cooperating layers.
//!
//! | layer | module | guarantee |
//! |---|---|---|
//! | 1 - zero knowledge discovery | [`discovery`] | the index operator cannot learn which keyword was searched (information theoretic, split PIR) |
//! | 2 - embedded private transport | [`node`], [`transport`], [`net`] | the relays of the route do not learn the sender and no relay knows the complete path: per hop key agreement.  The peer that answers a request reads the identity and the address of the sender from the reply path |
//! | 3 - plausible deniability storage | [`storage`] | every byte on disk is XOR blinded, no file name and no chunk is readable |
//! | 4 - adaptive mid latency mode | [`transport`] | constant frame and packet sizes plus Poisson shaped delays |
//!
//! # The one network of the client
//!
//! The crate speaks **one** protocol: the private overlay of BlackBox.  It
//! does **not** speak the public protocol of BitTorrent, and it has no
//! tracker, no distributed hash table and no peer that it connects to
//! directly.  A tracker of the public network and the peers of a public
//! swarm see the address of the client, and the content of a public swarm
//! is public to everybody who knows its identifier; a client that keeps
//! that promise cannot be anonymous.
//!
//! The magnet links of the public network are still accepted by the private
//! mode: the link is mapped onto a content id of the overlay and it is
//! resolved inside the overlay, without a tracker of the public network
//! ever learning what was looked for.  See [`torrent`].
//!
//! # What the layers do not hide
//!
//! The table above names one guarantee per layer, and every one of them
//! has a limit that the README of the project names next to it.  The
//! route does not hide the receiver from the sender: the sender knows the
//! provider it downloads from, and the directory knows the receiver of
//! every route it hands out.  The operator of the first hop of a route
//! sees the address of the client.  The operator of an index shard sees
//! the immediate address of a relay, the size of the query and its time.
//! The answering shard also reads the sender's identity and advertised
//! address from the reply path; split PIR protects the keyword only under
//! its non-collusion and other assumptions.
//!
//! The crate has no runtime specific dependencies, so the same code runs on
//! Android (through the JNI bridge in `blackbox-ffi`), on the command line and
//! inside a browser (compiled to `wasm32-unknown-unknown` for the QA console).

#![warn(missing_docs)]

pub mod crypto;
pub mod discovery;
pub mod engine;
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

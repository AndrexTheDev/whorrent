//! The standard protocol of BitTorrent.
//!
//! This module holds the parts of the protocol that a client needs to
//! speak with the other clients of the network:
//!
//! | module | what it reads |
//! |---|---|
//! | [`bencode`] | the encoding of the metainfo and of the extended handshake |
//! | [`sha1`] | the hash that the format of BitTorrent names |
//! | [`metainfo`] | the document of a torrent and the magnet link |
//! | [`piece`] | the geometry of the pieces and of the blocks |
//! | [`peer`] | the handshake and the messages of the peer protocol |
//! | [`metadata`] | the extension that carries the plan of a magnet link |
//! | [`tracker`] | the directories of a swarm, over HTTP and over UDP |
//! | [`store`] | the files of a torrent and the state of its pieces |
//! | [`swarm`] | the peers of a swarm, the requests and the pieces |
//! | [`transport`] | the connections to the peers and to the trackers |
//! | [`dht`] | the distributed hash table of BEP 5 |
//! | [`client`] | the session that holds the torrents of the client |
//!
//! The modules of the private overlay of BlackBox ([`crate::wire`],
//! [`crate::transport`], [`crate::discovery`]) are **not** part of this
//! protocol and are not compatible with it.  A standard client of
//! BitTorrent cannot talk to a private peer of BlackBox and a private
//! peer cannot talk to a standard client: the two networks are separate
//! on purpose.

pub mod bencode;
pub mod client;
pub mod dht;
pub mod metadata;
pub mod metainfo;
pub mod peer;
pub mod piece;
pub mod sha1;
pub mod store;
pub mod swarm;
#[cfg(test)]
pub mod testkit;
pub mod tracker;
pub mod transport;

pub use client::{Session, SessionConfig, TorrentProgress, TorrentState};
pub use metadata::MetadataCollector;
pub use metainfo::{MagnetLink, Metainfo, TrackerTiers};
pub use peer::{PeerMessage, PeerState};
pub use piece::{BLOCK_SIZE, MAX_PIECE_LEN};
pub use store::PieceStore;
pub use swarm::Swarm;
pub use tracker::{Peer, TrackerKind, TrackerResponse};

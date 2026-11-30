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
//!
//! The modules of the private overlay of BlackBox ([`crate::wire`],
//! [`crate::transport`], [`crate::discovery`]) are **not** part of this
//! protocol and are not compatible with it.  A standard client of
//! BitTorrent cannot talk to a private peer of BlackBox and a private
//! peer cannot talk to a standard client: the two networks are separate
//! on purpose.

pub mod bencode;
pub mod metainfo;
pub mod peer;
pub mod piece;
pub mod sha1;

pub use metainfo::{MagnetLink, Metainfo};
pub use peer::{PeerMessage, PeerState};
pub use piece::{BLOCK_SIZE, MAX_PIECE_LEN};

//! The peer wire protocol of BitTorrent (BEP 3) with the extension
//! handshake of BEP 10.
//!
//! The protocol is a stream of messages.  Every message is a length of four
//! bytes in big endian, the identifier of the message in one byte and the
//! body of the message.  The length counts the identifier and the body but
//! not the length itself.  A length of zero is a keep alive.
//!
//! The first thing two peers say to each other is the handshake: the name
//! of the protocol, eight reserved bytes that carry the capabilities of the
//! peer, the identifier of the content and the identifier of the peer.
//!
//! Everything that comes from a peer is hostile.  A length of four bytes
//! announces up to four gigabytes, therefore the length of a message is
//! bounded before the body is read, and the body of a message is bounded by
//! the length that is meaningful for its type.

use crate::bt::bencode;
use crate::error::{Error, Result};
use std::collections::BTreeMap;

/// The name of the protocol, as it is written in the handshake.
pub const PROTOCOL: &[u8; 19] = b"BitTorrent protocol";

/// The length of a handshake.
pub const HANDSHAKE_LEN: usize = 68;

/// The length of the identifier of a content.
pub const INFO_HASH_LEN: usize = 20;

/// The length of the identifier of a peer.
pub const PEER_ID_LEN: usize = 20;

/// The longest message that the client reads.
///
/// The longest message that a peer may send is the answer to a request of a
/// block: the identifier, the index, the offset and the block itself.  A
/// peer that announces more is refused instead of being believed.
pub const MAX_MESSAGE_LEN: usize = 131_085;

/// The identifier of the message that carries the extended handshake.
pub const EXTENDED_HANDSHAKE_ID: u8 = 0;

/// The identifier of the extension of the metadata of BEP 9.
///
/// The identifier is the one that every client of the protocol names
/// the extension with: a peer that reads the handshake of the client
/// learns the number from it and answers with that number.
pub const METADATA_EXTENSION_ID: u8 = 1;

/// The version of the client, as the extended handshake names it.
pub const CLIENT_VERSION: &str = "BlackBox 1.0";

/// The handshake of the peer protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    /// The eight reserved bytes; the capabilities of the peer live in them.
    pub reserved: [u8; 8],
    /// The identifier of the content that the peers talk about.
    pub info_hash: [u8; INFO_HASH_LEN],
    /// The identifier of the peer.
    pub peer_id: [u8; PEER_ID_LEN],
}

impl Handshake {
    /// A handshake for the given content and peer.
    pub fn new(info_hash: [u8; INFO_HASH_LEN], peer_id: [u8; PEER_ID_LEN]) -> Self {
        Handshake {
            reserved: [0u8; 8],
            info_hash,
            peer_id,
        }
    }

    /// Announce that the peer speaks the extension protocol (BEP 10).
    pub fn with_extensions(mut self) -> Self {
        self.reserved[5] |= 0x10;
        self
    }

    /// Announce that the peer speaks the distributed hash table (BEP 5).
    pub fn with_dht(mut self) -> Self {
        self.reserved[7] |= 0x01;
        self
    }

    /// Whether the peer speaks the extension protocol.
    pub fn supports_extensions(&self) -> bool {
        self.reserved[5] & 0x10 != 0
    }

    /// Whether the peer speaks the distributed hash table.
    pub fn supports_dht(&self) -> bool {
        self.reserved[7] & 0x01 != 0
    }

    /// The bytes of the handshake.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_LEN);
        out.push(PROTOCOL.len() as u8);
        out.extend_from_slice(PROTOCOL);
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&self.info_hash);
        out.extend_from_slice(&self.peer_id);
        out
    }

    /// Read a handshake.
    ///
    /// The handshake must be exactly [`HANDSHAKE_LEN`] bytes long: a peer
    /// that says something else is not a peer of this protocol.  A peer
    /// that sends more bytes in the same piece of the network is not
    /// refused here: the reader of the connection takes the handshake out
    /// of the buffer and reads the rest as messages.
    pub fn decode(data: &[u8]) -> Result<Handshake> {
        if data.len() < HANDSHAKE_LEN {
            return Err(Error::Protocol("the handshake is too short".into()));
        }
        if data.len() > HANDSHAKE_LEN {
            return Err(Error::Protocol("the handshake is too long".into()));
        }
        if data[0] as usize != PROTOCOL.len() {
            return Err(Error::Protocol(
                "the handshake names another protocol".into(),
            ));
        }
        if &data[1..1 + PROTOCOL.len()] != &PROTOCOL[..] {
            return Err(Error::Protocol(
                "the handshake names another protocol".into(),
            ));
        }
        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&data[1 + PROTOCOL.len()..1 + PROTOCOL.len() + 8]);
        let mut info_hash = [0u8; INFO_HASH_LEN];
        info_hash.copy_from_slice(&data[28..48]);
        let mut peer_id = [0u8; PEER_ID_LEN];
        peer_id.copy_from_slice(&data[48..68]);
        Ok(Handshake {
            reserved,
            info_hash,
            peer_id,
        })
    }
}

/// A message of the peer wire protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerMessage {
    /// A message with no body; it keeps the connection alive.
    KeepAlive,
    /// The peer refuses to send anything.
    Choke,
    /// The peer is willing to send.
    Unchoke,
    /// The peer is interested in the pieces of the other one.
    Interested,
    /// The peer is not interested in the pieces of the other one.
    NotInterested,
    /// The peer has the piece with the given index.
    Have {
        /// The number of the piece.
        index: u32,
    },
    /// The pieces that the peer has.
    Bitfield {
        /// The bits of the pieces, one bit per piece.
        bits: Vec<u8>,
    },
    /// The peer asks for a block.
    Request {
        /// The number of the piece.
        index: u32,
        /// The offset of the block in the piece.
        begin: u32,
        /// The length of the block.
        length: u32,
    },
    /// The peer answers with a block.
    Piece {
        /// The number of the piece.
        index: u32,
        /// The offset of the block in the piece.
        begin: u32,
        /// The bytes of the block.
        block: Vec<u8>,
    },
    /// The peer takes back a request.
    Cancel {
        /// The number of the piece.
        index: u32,
        /// The offset of the block in the piece.
        begin: u32,
        /// The length of the block.
        length: u32,
    },
    /// The peer announces the port it listens on (BEP 5).
    Port {
        /// The port on which the peer waits.
        port: u16,
    },
    /// A message of the extension protocol (BEP 10).
    Extended {
        /// The number of the extension.
        id: u8,
        /// The body of the message.
        payload: Vec<u8>,
    },
    /// A message that this client does not know.
    ///
    /// A peer may send a message that this client does not know: the
    /// message is remembered and skipped, and the connection stays.
    Unknown {
        /// The number of the message that the peer sent.
        id: u8,
        /// The body of the message.
        payload: Vec<u8>,
    },
}

impl PeerMessage {
    /// The identifier of the message.
    pub fn id(&self) -> u8 {
        match self {
            PeerMessage::KeepAlive => 0,
            PeerMessage::Choke => 0,
            PeerMessage::Unchoke => 1,
            PeerMessage::Interested => 2,
            PeerMessage::NotInterested => 3,
            PeerMessage::Have { .. } => 4,
            PeerMessage::Bitfield { .. } => 5,
            PeerMessage::Request { .. } => 6,
            PeerMessage::Piece { .. } => 7,
            PeerMessage::Cancel { .. } => 8,
            PeerMessage::Port { .. } => 9,
            PeerMessage::Extended { .. } => 20,
            PeerMessage::Unknown { id, .. } => *id,
        }
    }

    /// The bytes of the message, with the length.
    pub fn encode(&self) -> Vec<u8> {
        if let PeerMessage::KeepAlive = self {
            // A keep alive is a length of zero: the reader waits for the
            // next message and the connection stays alive.
            return vec![0u8; 4];
        }
        let mut body = Vec::new();
        match self {
            PeerMessage::KeepAlive
            | PeerMessage::Choke
            | PeerMessage::Unchoke
            | PeerMessage::Interested
            | PeerMessage::NotInterested => {}
            PeerMessage::Have { index } => body.extend_from_slice(&index.to_be_bytes()),
            PeerMessage::Bitfield { bits } => body.extend_from_slice(bits),
            PeerMessage::Request {
                index,
                begin,
                length,
            }
            | PeerMessage::Cancel {
                index,
                begin,
                length,
            } => {
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
            }
            PeerMessage::Piece {
                index,
                begin,
                block,
            } => {
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(block);
            }
            PeerMessage::Port { port } => body.extend_from_slice(&port.to_be_bytes()),
            PeerMessage::Extended { id, payload } => {
                body.push(*id);
                body.extend_from_slice(payload);
            }
            PeerMessage::Unknown { payload, .. } => {
                // The identifier of the message is written by the code
                // below: the body of the message is the payload alone.
                body.extend_from_slice(payload);
            }
        }
        let mut out = Vec::with_capacity(body.len() + 5);
        out.extend_from_slice(&((body.len() + 1) as u32).to_be_bytes());
        out.push(self.id());
        out.extend_from_slice(&body);
        out
    }
}

/// Read one message of the peer protocol.
///
/// The result is `None` when the buffer does not hold a whole message yet:
/// the reader waits for more bytes.  A message that announces a length that
/// is longer than [`MAX_MESSAGE_LEN`] is refused before its body is read,
/// because a peer may announce four gigabytes.
pub fn decode(data: &[u8]) -> Result<Option<(PeerMessage, usize)>> {
    if data.len() < 4 {
        return Ok(None);
    }
    let length = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if length > MAX_MESSAGE_LEN {
        return Err(Error::Protocol(format!(
            "the peer announces a message of {length} bytes, at most {MAX_MESSAGE_LEN} are allowed"
        )));
    }
    if length == 0 {
        return Ok(Some((PeerMessage::KeepAlive, 4)));
    }
    if data.len() < 4 + length {
        return Ok(None);
    }
    let id = data[4];
    let body = &data[5..4 + length];
    let message = match id {
        0 => PeerMessage::Choke,
        1 => PeerMessage::Unchoke,
        2 => PeerMessage::Interested,
        3 => PeerMessage::NotInterested,
        4 => {
            if body.len() != 4 {
                return Err(Error::Protocol("the message of a piece index is too short".into()));
            }
            PeerMessage::Have {
                index: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
            }
        }
        5 => PeerMessage::Bitfield {
            bits: body.to_vec(),
        },
        6 | 8 => {
            if body.len() != 12 {
                return Err(Error::Protocol(
                    "the message of a request is too short".into(),
                ));
            }
            let index = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let begin = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let length = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
            if id == 6 {
                PeerMessage::Request {
                    index,
                    begin,
                    length,
                }
            } else {
                PeerMessage::Cancel {
                    index,
                    begin,
                    length,
                }
            }
        }
        7 => {
            if body.len() < 8 {
                return Err(Error::Protocol("the message of a block is too short".into()));
            }
            let index = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let begin = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            PeerMessage::Piece {
                index,
                begin,
                block: body[8..].to_vec(),
            }
        }
        9 => {
            if body.len() != 2 {
                return Err(Error::Protocol("the message of a port is too short".into()));
            }
            PeerMessage::Port {
                port: u16::from_be_bytes([body[0], body[1]]),
            }
        }
        20 => {
            if body.is_empty() {
                return Err(Error::Protocol(
                    "the message of the extension protocol is empty".into(),
                ));
            }
            PeerMessage::Extended {
                id: body[0],
                payload: body[1..].to_vec(),
            }
        }
        other => PeerMessage::Unknown {
            id: other,
            payload: body.to_vec(),
        },
    };
    Ok(Some((message, 4 + length)))
}

/// The pieces that a peer has.
///
/// The bitfield is a bitmap: the bit of the piece with the index `n` is
/// the bit `n % 8` of the byte `n / 8`, counted from the least significant
/// bit.  The bits that stand for a piece that does not exist are ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bitfield {
    bits: Vec<u8>,
    pieces: u64,
}

impl Bitfield {
    /// A bitfield for a content with the given number of pieces.
    pub fn new(pieces: u64) -> Bitfield {
        Bitfield {
            bits: vec![0u8; ((pieces + 7) / 8) as usize],
            pieces,
        }
    }

    /// Read a bitfield that a peer sent.
    ///
    /// The number of the bytes has to be the one that the number of the
    /// pieces asks for: a peer that sends a longer bitfield is refused
    /// instead of being believed.
    pub fn from_bytes(bytes: &[u8], pieces: u64) -> Result<Bitfield> {
        let expected = ((pieces + 7) / 8) as usize;
        if bytes.len() != expected {
            return Err(Error::Protocol(format!(
                "the peer sent a bitfield of {} bytes, {expected} are expected",
                bytes.len()
            )));
        }
        Ok(Bitfield {
            bits: bytes.to_vec(),
            pieces,
        })
    }

    /// The bytes of the bitfield.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bits.clone()
    }

    /// The number of the pieces that the bitfield describes.
    pub fn pieces(&self) -> u64 {
        self.pieces
    }

    /// Whether the peer has the piece with the given index.
    pub fn has(&self, index: u64) -> bool {
        if index >= self.pieces {
            return false;
        }
        let byte = self.bits[(index / 8) as usize];
        byte & (1 << (index % 8)) != 0
    }

    /// Mark the piece with the given index as present.
    pub fn set(&mut self, index: u64) -> Result<()> {
        if index >= self.pieces {
            return Err(Error::Protocol("the piece is outside of the content".into()));
        }
        self.bits[(index / 8) as usize] |= 1 << (index % 8);
        Ok(())
    }

    /// The number of the pieces that the peer has.
    pub fn count(&self) -> u64 {
        (0..self.pieces).filter(|index| self.has(*index)).count() as u64
    }
}

/// The state of a connection with a peer.
///
/// The protocol of the peer has four states on each side: the peer is
/// either choking or unchoking, and it is either interested or not
/// interested.  The client keeps the state of the other one and its own
/// state, so that it never sends a request to a peer that is choking and
/// never announces an interest that it does not mean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerState {
    /// Whether the client chokes the other peer.
    ///
    /// The client chokes a peer until it has something that the peer
    /// wants; the peer that is choked may not send anything.
    pub choking: bool,
    /// Whether the other peer is interested in the client.
    pub peer_interested: bool,
    /// Whether the other peer chokes the client.
    ///
    /// The client may not ask for a block while the peer chokes it: a
    /// request in that state is ignored by the peer and the client waits
    /// for the `unchoke`.
    pub peer_choking: bool,
    /// Whether the client is interested in the other peer.
    pub interested: bool,
}

impl Default for PeerState {
    fn default() -> Self {
        // A new connection starts choked on both sides: nobody may send
        // anything before the other one has announced that it may.
        PeerState {
            choking: true,
            peer_interested: false,
            peer_choking: true,
            interested: false,
        }
    }
}

impl PeerState {
    /// Apply a message of the other peer to the state.
    ///
    /// The state changes only with the messages that the protocol defines
    /// for it: a bitfield or a piece does not make a peer unchoking.
    pub fn apply(&mut self, message: &PeerMessage) {
        match message {
            PeerMessage::Choke => self.peer_choking = true,
            PeerMessage::Unchoke => self.peer_choking = false,
            PeerMessage::Interested => self.peer_interested = true,
            PeerMessage::NotInterested => self.peer_interested = false,
            _ => {}
        }
    }

    /// Apply a message that the client sends to the other peer.
    ///
    /// The state of the client changes only with the messages that the
    /// client sends itself: the client that sends `unchoke` lets the
    /// peer download from it, and the client that sends `interested`
    /// wants to download from the peer.
    pub fn apply_sent(&mut self, message: &PeerMessage) {
        match message {
            PeerMessage::Choke => self.choking = true,
            PeerMessage::Unchoke => self.choking = false,
            PeerMessage::Interested => self.interested = true,
            PeerMessage::NotInterested => self.interested = false,
            _ => {}
        }
    }

    /// Whether the client may ask the peer for a block.
    ///
    /// The client asks only a peer that does not choke it and that it is
    /// interested in: a request to a peer that chokes the client is
    /// ignored by the peer and the block never arrives.
    pub fn may_request(&self) -> bool {
        !self.peer_choking && self.interested
    }
}

/// The extended handshake of BEP 10.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtendedHandshake {
    /// The identifiers of the extensions of the peer, by name.
    pub extensions: BTreeMap<String, u8>,
    /// The version of the client of the peer.
    pub client: Option<String>,
    /// The size of the metadata of the content, if the peer has it.
    pub metadata_size: Option<u64>,
    /// The port of the peer, if it announced one.
    pub port: Option<u16>,
}

impl ExtendedHandshake {
    /// The identifier of an extension of the peer.
    pub fn extension(&self, name: &str) -> Option<u8> {
        self.extensions.get(name).copied()
    }
}

/// Build the extended handshake of BEP 10.
///
/// The body of the message is a bencoded dictionary that names the
/// extensions that the client speaks, the size of the plan of the
/// content and the version of the client.  A peer that does not read
/// the handshake of the client does not know that the client speaks the
/// protocol of the extensions, and a peer that does not know it sends
/// nothing: the plan of a magnet link never arrives.
///
/// The size of the plan is only named when the client knows it: a
/// client that is still collecting the plan does not know how many
/// bytes it has.
pub fn encode_extended_handshake(metadata_size: Option<u64>, version: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'd');
    // The map of the extensions names the identifier that the client
    // uses for the extension of the metadata.  The keys of a dictionary
    // are written in the order of their bytes.
    out.extend_from_slice(b"1:m");
    out.push(b'd');
    out.extend_from_slice(b"11:ut_metadata");
    out.extend_from_slice(b"i");
    out.extend_from_slice(METADATA_EXTENSION_ID.to_string().as_bytes());
    out.push(b'e');
    out.push(b'e');
    if let Some(size) = metadata_size {
        // The size of the plan is named on its own: a peer that has the
        // plan sends it in pieces of that size.  The key
        // "metadata_size" is thirteen bytes long.
        out.extend_from_slice(b"13:metadata_size");
        out.extend_from_slice(b"i");
        out.extend_from_slice(size.to_string().as_bytes());
        out.push(b'e');
    }
    // The version of the client.
    out.extend_from_slice(b"1:v");
    out.extend_from_slice(version.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(version.as_bytes());
    out.push(b'e');
    out
}

/// Read the extended handshake of BEP 10.
///
/// The body of the message is a bencoded dictionary.  A peer that sends
/// something else is refused: the client does not guess what a dictionary
/// that it does not understand holds.
pub fn parse_extended_handshake(payload: &[u8]) -> Result<ExtendedHandshake> {
    let value = bencode::decode(payload)?;
    let entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the extended handshake is not a dictionary".into()))?;
    let mut handshake = ExtendedHandshake::default();
    for entry in entries {
        match entry.key.as_slice() {
            b"m" => {
                let map = entry
                    .value
                    .as_dict()
                    .ok_or_else(|| Error::Protocol("the extensions of the peer are not a dictionary".into()))?;
                for extension in map {
                    let name = String::from_utf8(extension.key.clone()).map_err(|_| {
                        Error::Protocol("the name of an extension is not text".into())
                    })?;
                    let id = extension.value.as_int().ok_or_else(|| {
                        Error::Protocol("the identifier of an extension is not a number".into())
                    })?;
                    if !(0..=255).contains(&id) {
                        return Err(Error::Protocol(
                            "the identifier of an extension is out of range".into(),
                        ));
                    }
                    handshake.extensions.insert(name, id as u8);
                }
            }
            b"v" => {
                if let Some(bytes) = entry.value.as_bytes() {
                    handshake.client = Some(String::from_utf8_lossy(bytes).into_owned());
                }
            }
            b"metadata_size" => {
                handshake.metadata_size = entry.value.as_int().filter(|size| *size >= 0).map(
                    |size| size as u64,
                );
            }
            b"p" => {
                handshake.port = entry
                    .value
                    .as_int()
                    .filter(|port| (0..=65535).contains(port))
                    .map(|port| port as u16);
            }
            _ => {}
        }
    }
    Ok(handshake)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handshake_is_sixty_eight_bytes() {
        let handshake = Handshake::new([7u8; 20], [9u8; 20])
            .with_extensions()
            .with_dht();
        let bytes = handshake.encode();
        assert_eq!(bytes.len(), HANDSHAKE_LEN);
        assert_eq!(&bytes[1..20], &PROTOCOL[..]);
        assert!(handshake.supports_extensions());
        assert!(handshake.supports_dht());
        assert_eq!(Handshake::decode(&bytes).unwrap(), handshake);
    }

    #[test]
    fn a_handshake_of_another_protocol_is_refused() {
        let mut bytes = Handshake::new([1u8; 20], [2u8; 20]).encode();
        bytes[1] = b'X';
        assert!(Handshake::decode(&bytes).is_err());
        // A handshake that is too short is refused as well.
        assert!(Handshake::decode(&bytes[..10]).is_err());
    }

    #[test]
    fn a_handshake_that_is_too_long_is_refused() {
        // The bytes that follow a handshake belong to another message:
        // a handshake that is longer than the protocol is not a handshake.
        let mut too_long = Handshake::new([1u8; 20], [2u8; 20]).encode();
        too_long.push(0);
        assert!(Handshake::decode(&too_long).is_err());
    }

    #[test]
    fn a_new_peer_is_choked_on_both_sides() {
        // Nobody may send anything before the other one has announced
        // that it may: a new connection is choked in both directions.
        let state = PeerState::default();
        assert!(state.choking);
        assert!(state.peer_choking);
        assert!(!state.interested);
        assert!(!state.peer_interested);
        // A client that is choked by the peer may not ask for anything.
        assert!(!state.may_request());
    }

    #[test]
    fn the_messages_of_the_peer_change_the_state_of_the_client() {
        let mut state = PeerState::default();
        // The peer unchokes the client: the client may ask now.
        state.apply(&PeerMessage::Unchoke);
        assert!(!state.peer_choking);
        // The client is not interested yet: it may not ask.
        assert!(!state.may_request());
        // The client says that it wants to download: the request is
        // allowed now.
        state.apply_sent(&PeerMessage::Interested);
        assert!(state.interested);
        assert!(state.may_request());
        // The peer chokes the client again: the request is not allowed
        // any more, even though the client is still interested.
        state.apply(&PeerMessage::Choke);
        assert!(state.peer_choking);
        assert!(state.interested);
        assert!(!state.may_request());
        // The peer says that it is not interested in the client: the
        // client may stop the pieces that it shares.
        state.apply(&PeerMessage::NotInterested);
        assert!(!state.peer_interested);
        state.apply(&PeerMessage::Interested);
        assert!(state.peer_interested);
    }

    #[test]
    fn a_bitfield_does_not_unchoke_a_peer() {
        // Only the messages that the protocol defines for the state
        // change it: a piece that arrives does not unchoke a peer.
        let mut state = PeerState::default();
        state.apply(&PeerMessage::Unchoke);
        state.apply(&PeerMessage::Bitfield { bits: vec![0xff] });
        assert!(!state.peer_choking);
        state.apply(&PeerMessage::Choke);
        state.apply(&PeerMessage::Have { index: 0 });
        assert!(state.peer_choking);
    }

    #[test]
    fn every_message_travels_and_is_read_back() {
        let messages = vec![
            PeerMessage::KeepAlive,
            PeerMessage::Choke,
            PeerMessage::Unchoke,
            PeerMessage::Interested,
            PeerMessage::NotInterested,
            PeerMessage::Have { index: 42 },
            PeerMessage::Bitfield {
                bits: vec![0b1010_0101, 0xff],
            },
            PeerMessage::Request {
                index: 3,
                begin: 16_384,
                length: 16_384,
            },
            PeerMessage::Piece {
                index: 3,
                begin: 16_384,
                block: vec![0xab; 16_384],
            },
            PeerMessage::Cancel {
                index: 3,
                begin: 16_384,
                length: 16_384,
            },
            PeerMessage::Port { port: 6881 },
            PeerMessage::Extended {
                id: 0,
                payload: b"d1:me".to_vec(),
            },
            PeerMessage::Unknown {
                id: 42,
                payload: vec![1, 2, 3],
            },
        ];
        for message in messages {
            let bytes = message.encode();
            let (read, used) = decode(&bytes).unwrap().unwrap();
            assert_eq!(read, message);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn a_buffer_that_is_too_short_waits_for_more_bytes() {
        let bytes = PeerMessage::Have { index: 7 }.encode();
        assert!(decode(&bytes[..3]).unwrap().is_none());
        assert!(decode(&bytes[..bytes.len() - 1]).unwrap().is_none());
        assert!(decode(&[]).unwrap().is_none());
    }

    #[test]
    fn a_message_that_announces_four_gigabytes_is_refused() {
        // A peer may announce a length of 0xffffffff: the length is checked
        // before the body is read.
        let bytes = vec![0xff, 0xff, 0xff, 0xff, 0x00];
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn a_message_with_a_broken_body_is_refused() {
        // The message of a piece index holds four bytes: the message
        // below announces three of them.
        let broken = vec![0, 0, 0, 4, 4, 1, 2, 3];
        assert!(decode(&broken).is_err());
        // The message of a request holds twelve bytes: the message
        // below announces eleven of them.
        let broken = vec![0, 0, 0, 12, 6, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        assert!(decode(&broken).is_err());
    }

    #[test]
    fn a_bitfield_holds_the_pieces_that_a_peer_has() {
        let mut bitfield = Bitfield::new(10);
        assert!(!bitfield.has(0));
        bitfield.set(0).unwrap();
        bitfield.set(9).unwrap();
        assert!(bitfield.has(0));
        assert!(bitfield.has(9));
        assert!(!bitfield.has(1));
        assert_eq!(bitfield.count(), 2);
        // A piece that does not exist cannot be set.
        assert!(bitfield.set(10).is_err());
        // The bytes of the bitfield are read back with the same number of
        // the pieces.
        let bytes = bitfield.to_bytes();
        assert_eq!(bytes.len(), 2);
        assert_eq!(Bitfield::from_bytes(&bytes, 10).unwrap(), bitfield);
        assert!(Bitfield::from_bytes(&bytes, 8).is_err());
    }

    #[test]
    fn the_extended_handshake_names_the_extensions_of_the_peer() {
        // The handshake of a peer that speaks the metadata extension.
        let payload = b"d1:md11:ut_metadatai2ee13:metadata_sizei1000e1:v12:BlackBox 1.0e";
        let handshake = parse_extended_handshake(payload).unwrap();
        assert_eq!(handshake.extension("ut_metadata"), Some(2));
        assert_eq!(handshake.client.as_deref(), Some("BlackBox 1.0"));
        assert_eq!(handshake.metadata_size, Some(1000));
    }

    #[test]
    fn the_extended_handshake_of_the_client_travels_and_is_read_back() {
        // The handshake of the client names the extension of the
        // metadata, the size of the plan and the version of the client.
        let payload = encode_extended_handshake(Some(1000), CLIENT_VERSION);
        let handshake = parse_extended_handshake(&payload).unwrap();
        assert_eq!(
            handshake.extension("ut_metadata"),
            Some(METADATA_EXTENSION_ID)
        );
        assert_eq!(handshake.client.as_deref(), Some(CLIENT_VERSION));
        assert_eq!(handshake.metadata_size, Some(1000));
        // A client that does not know the size of the plan does not
        // name it: the peer sends the plan anyway.
        let payload = encode_extended_handshake(None, CLIENT_VERSION);
        let handshake = parse_extended_handshake(&payload).unwrap();
        assert_eq!(
            handshake.extension("ut_metadata"),
            Some(METADATA_EXTENSION_ID)
        );
        assert_eq!(handshake.metadata_size, None);
    }

    #[test]
    fn an_extended_handshake_that_is_not_a_dictionary_is_refused() {
        assert!(parse_extended_handshake(b"i1e").is_err());
        assert!(parse_extended_handshake(b"not bencode").is_err());
    }
}

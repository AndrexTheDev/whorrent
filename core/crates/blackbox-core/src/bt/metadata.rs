//! The metadata extension of BEP 9.
//!
//! A magnet link names the content with its identifier but not with its
//! plan: the name of the files, the length of the pieces and the hashes
//! of the pieces are still unknown.  The extension of BEP 9 lets a peer
//! send that plan: the peer answers with the metainfo of the torrent,
//! piece by piece.
//!
//! The messages of the extension are bencoded dictionaries:
//!
//! | message | fields |
//! |---|---|
//! | request | `msg_type` = 0, `piece` |
//! | data | `msg_type` = 1, `piece`, `total_size`, `data` |
//! | reject | `msg_type` = 2, `piece` |
//!
//! The metadata travels in pieces of 16 KiB, like the blocks of a
//! torrent.  The last piece is shorter than the others.

use crate::bt::bencode;
use crate::error::{Error, Result};

/// The name of the extension, as it is written in the handshake.
pub const EXTENSION_NAME: &str = "ut_metadata";

/// The length of a piece of the metadata.
pub const METADATA_PIECE_SIZE: usize = 16 * 1024;

/// The largest metadata that the client accepts.
///
/// A torrent whose plan is larger than this is refused: the client would
/// have to keep it in the memory of the process.
pub const MAX_METADATA_LEN: usize = 16 * 1024 * 1024;

/// The kind of a message of the extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataMessage {
    /// The client asks for a piece of the metadata.
    Request {
        /// The number of the piece that the client wants.
        piece: u32,
    },
    /// The peer answers with a piece of the metadata.
    Data {
        /// The number of the piece.
        piece: u32,
        /// The length of the whole metadata.
        total_size: u32,
        /// The bytes of the piece.
        data: Vec<u8>,
    },
    /// The peer refuses to send the piece.
    Reject {
        /// The number of the refused piece.
        piece: u32,
    },
}

/// Read a message of the metadata extension.
pub fn parse_message(payload: &[u8]) -> Result<MetadataMessage> {
    let value = bencode::decode(payload)?;
    let entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the message of the metadata is not a dictionary".into()))?;
    let message_type = entries
        .iter()
        .find(|entry| entry.has_key(b"msg_type"))
        .and_then(|entry| entry.value.as_int())
        .ok_or_else(|| Error::Protocol("the message of the metadata has no type".into()))?;
    let piece = entries
        .iter()
        .find(|entry| entry.has_key(b"piece"))
        .and_then(|entry| entry.value.as_int())
        .filter(|value| *value >= 0)
        .map(|value| value as u32)
        .ok_or_else(|| Error::Protocol("the message of the metadata has no piece".into()))?;
    match message_type {
        0 => Ok(MetadataMessage::Request { piece }),
        1 => {
            let total_size = entries
                .iter()
                .find(|entry| entry.has_key(b"total_size"))
                .and_then(|entry| entry.value.as_int())
                .filter(|value| *value >= 0)
                .map(|value| value as u32)
                .ok_or_else(|| {
                    Error::Protocol("the message of the metadata has no total size".into())
                })?;
            if total_size as usize > MAX_METADATA_LEN {
                return Err(Error::Protocol(
                    "the metadata of the peer is longer than the bound".into(),
                ));
            }
            let data = entries
                .iter()
                .find(|entry| entry.has_key(b"data"))
                .and_then(|entry| entry.value.as_bytes())
                .ok_or_else(|| {
                    Error::Protocol("the message of the metadata has no data".into())
                })?;
            if data.len() > METADATA_PIECE_SIZE {
                return Err(Error::Protocol(
                    "the piece of the metadata is longer than a piece".into(),
                ));
            }
            Ok(MetadataMessage::Data {
                piece,
                total_size,
                data: data.to_vec(),
            })
        }
        2 => Ok(MetadataMessage::Reject { piece }),
        _ => Err(Error::Protocol(
            "the message of the metadata has an unknown type".into(),
        )),
    }
}

/// The bytes of a request of the metadata extension.
pub fn encode_request(piece: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'd');
    out.extend_from_slice(b"8:msg_typei0e");
    out.extend_from_slice(b"5:piecei");
    out.extend_from_slice(piece.to_string().as_bytes());
    out.push(b'e');
    out.push(b'e');
    out
}

/// The bytes of an answer with a piece of the metadata.
pub fn encode_data(piece: u32, total_size: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'd');
    out.extend_from_slice(b"4:data");
    out.extend_from_slice(data.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(data);
    out.extend_from_slice(b"8:msg_typei1e");
    out.extend_from_slice(b"5:piecei");
    out.extend_from_slice(piece.to_string().as_bytes());
    out.push(b'e');
    // The key "total_size" is ten bytes long: a document that names it
    // with nine is not a document of this format.
    out.extend_from_slice(b"10:total_sizei");
    out.extend_from_slice(total_size.to_string().as_bytes());
    out.push(b'e');
    out.push(b'e');
    out
}

/// The bytes of a refusal of the metadata extension.
pub fn encode_reject(piece: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'd');
    out.extend_from_slice(b"8:msg_typei2e");
    out.extend_from_slice(b"5:piecei");
    out.extend_from_slice(piece.to_string().as_bytes());
    out.push(b'e');
    out.push(b'e');
    out
}

/// The number of the pieces of a metadata of the given length.
pub fn piece_count(total_size: u32) -> u32 {
    if total_size == 0 {
        return 0;
    }
    total_size.div_ceil(METADATA_PIECE_SIZE as u32)
}

/// The metadata that the client collects from the peers.
///
/// The client asks for the pieces one after the other and keeps the ones
/// that arrived.  The metadata is complete when every piece of it is
/// there.
#[derive(Clone, Debug, Default)]
pub struct MetadataCollector {
    /// The length of the metadata, when the peer announced it.
    total_size: Option<u32>,
    /// The pieces that arrived, by their number.
    pieces: Vec<(u32, Vec<u8>)>,
}

impl MetadataCollector {
    /// A collector for a metadata of the given length.
    pub fn new(total_size: u32) -> MetadataCollector {
        MetadataCollector {
            total_size: Some(total_size),
            pieces: Vec::new(),
        }
    }

    /// The length of the metadata, when it is known.
    pub fn total_size(&self) -> Option<u32> {
        self.total_size
    }

    /// The number of the pieces that the metadata has.
    pub fn piece_count(&self) -> u32 {
        match self.total_size {
            Some(size) => piece_count(size),
            None => 0,
        }
    }

    /// The number of the pieces that arrived.
    pub fn received(&self) -> u32 {
        self.pieces.len() as u32
    }

    /// The number of the piece that the client has to ask for next.
    ///
    /// The client asks for the piece that comes next in the order: a peer
    /// that answers the pieces in the order they are asked for delivers
    /// the metadata sooner.
    pub fn next_piece(&self) -> Option<u32> {
        let total = self.piece_count();
        for piece in 0..total {
            if !self.pieces.iter().any(|(index, _)| *index == piece) {
                return Some(piece);
            }
        }
        None
    }

    /// Take a piece of the metadata.
    ///
    /// The piece is refused when it is outside of the metadata or when it
    /// is longer than a piece of the metadata: a peer that sends more
    /// than it announced is not believed.
    pub fn accept(&mut self, piece: u32, total_size: u32, data: &[u8]) -> Result<()> {
        if total_size as usize > MAX_METADATA_LEN {
            return Err(Error::Protocol(
                "the metadata of the peer is longer than the bound".into(),
            ));
        }
        match self.total_size {
            Some(size) if size != total_size => {
                return Err(Error::Protocol(
                    "the peer announces another length of the metadata".into(),
                ))
            }
            _ => self.total_size = Some(total_size),
        }
        let total = self.piece_count();
        if piece >= total {
            return Err(Error::Protocol(
                "the piece of the metadata is outside of the metadata".into(),
            ));
        }
        // The last piece of the metadata is the only one that can be
        // shorter than the others.
        let expected = if piece + 1 == total {
            (total_size as usize) % METADATA_PIECE_SIZE
        } else {
            METADATA_PIECE_SIZE
        };
        let expected = if expected == 0 && total_size as usize > 0 {
            METADATA_PIECE_SIZE
        } else {
            expected
        };
        if data.len() != expected {
            return Err(Error::Protocol(
                "the piece of the metadata has the wrong length".into(),
            ));
        }
        if !self.pieces.iter().any(|(index, _)| *index == piece) {
            self.pieces.push((piece, data.to_vec()));
        }
        Ok(())
    }

    /// Whether the metadata is complete.
    pub fn is_complete(&self) -> bool {
        self.total_size.is_some() && self.next_piece().is_none()
    }

    /// The bytes of the metadata.
    ///
    /// The pieces are put in the order of their number: the metadata is
    /// the metainfo of a torrent and every client reads it the same way.
    pub fn assemble(&self) -> Option<Vec<u8>> {
        let total = self.total_size? as usize;
        if total > MAX_METADATA_LEN {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        for piece in 0..self.piece_count() {
            let data = self
                .pieces
                .iter()
                .find(|(index, _)| *index == piece)
                .map(|(_, data)| data.as_slice())?;
            out.extend_from_slice(data);
        }
        out.truncate(total);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_of_the_metadata_is_read_back() {
        let bytes = encode_request(3);
        assert_eq!(parse_message(&bytes).unwrap(), MetadataMessage::Request { piece: 3 });
    }

    #[test]
    fn an_answer_with_a_piece_is_read_back() {
        let bytes = encode_data(1, 20000, &[7u8; METADATA_PIECE_SIZE]);
        match parse_message(&bytes).unwrap() {
            MetadataMessage::Data {
                piece,
                total_size,
                data,
            } => {
                assert_eq!(piece, 1);
                assert_eq!(total_size, 20000);
                assert_eq!(data.len(), METADATA_PIECE_SIZE);
            }
            other => panic!("the message is {other:?}"),
        }
    }

    #[test]
    fn a_refusal_of_the_metadata_is_read_back() {
        let bytes = encode_reject(5);
        assert_eq!(parse_message(&bytes).unwrap(), MetadataMessage::Reject { piece: 5 });
    }

    #[test]
    fn a_message_that_is_not_a_dictionary_is_refused() {
        assert!(parse_message(b"i1e").is_err());
        assert!(parse_message(b"not bencode").is_err());
    }

    #[test]
    fn the_pieces_of_a_metadata_are_counted() {
        assert_eq!(piece_count(0), 0);
        assert_eq!(piece_count(1), 1);
        assert_eq!(piece_count(METADATA_PIECE_SIZE as u32), 1);
        assert_eq!(piece_count(METADATA_PIECE_SIZE as u32 + 1), 2);
    }

    #[test]
    fn the_metadata_is_collected_from_the_pieces() {
        let mut collector = MetadataCollector::new(20_000);
        assert_eq!(collector.piece_count(), 2);
        assert_eq!(collector.next_piece(), Some(0));
        // The first piece is full.
        collector.accept(0, 20_000, &[1u8; METADATA_PIECE_SIZE]).unwrap();
        assert_eq!(collector.next_piece(), Some(1));
        assert!(!collector.is_complete());
        // The last piece holds the rest.
        collector.accept(1, 20_000, &[2u8; 20_000 % METADATA_PIECE_SIZE]).unwrap();
        assert!(collector.is_complete());
        let bytes = collector.assemble().unwrap();
        assert_eq!(bytes.len(), 20_000);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[METADATA_PIECE_SIZE], 2);
    }

    #[test]
    fn a_piece_that_does_not_fit_is_refused() {
        let mut collector = MetadataCollector::new(20_000);
        // A piece that is too long is refused.
        assert!(collector.accept(0, 20_000, &[1u8; METADATA_PIECE_SIZE + 1]).is_err());
        // A piece that is outside of the metadata is refused.
        assert!(collector.accept(5, 20_000, &[1u8; METADATA_PIECE_SIZE]).is_err());
        // A peer that announces another length is refused.
        assert!(collector.accept(0, 30_000, &[1u8; METADATA_PIECE_SIZE]).is_err());
    }

    #[test]
    fn a_metadata_that_is_not_complete_is_not_assembled() {
        let mut collector = MetadataCollector::new(20_000);
        collector.accept(0, 20_000, &[1u8; METADATA_PIECE_SIZE]).unwrap();
        assert!(collector.assemble().is_none());
    }
}

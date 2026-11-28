//! The wire format of the private routing plane.
//!
//! The messages that travel through a private route were JSON documents.
//! That is convenient, but it is very wasteful for bulk data: a JSON array
//! of bytes spends up to four characters per byte (`123,`), so a chunk of
//! 32 KiB became 181 KiB of text.  The text had to be split into nineteen
//! frames of ten KiB, and every frame was wrapped into a fresh onion with a
//! fresh key agreement per hop.
//!
//! The compact format carries the bulk data as raw bytes.  It is
//! *versioned* and *negotiated*:
//!
//! * a request announces the wire version that the sender understands,
//! * a peer that does not know the version answers with the JSON document
//!   of the first protocol version,
//! * the format of an answer is detected by its first byte, and a JSON
//!   document never starts with the tag of the compact format.
//!
//! A new client can therefore still talk to an old peer and the other way
//! round.  The confidentiality of the tunnel is not touched by the format:
//! the compact document is encrypted and authenticated exactly like the
//! JSON document was.

use crate::error::{Error, Result};
use crate::node::{ChunkData, Message, ResponsePayload};

/// Tag that introduces the compact format.
///
/// The tag is chosen so that it cannot start a JSON document: the compact
/// format is detected without any out of band information.
pub const COMPACT_TAG: u8 = 0x02;

/// Version of the compact format.
pub const COMPACT_VERSION: u8 = 1;

/// The wire version that this client announces in its requests.
///
/// A peer that does not know the version answers with the JSON document of
/// the first protocol version, so the two generations of clients can talk to
/// each other.
pub const WIRE_VERSION: u8 = COMPACT_VERSION;

/// A compact message that carries a single chunk.
const KIND_CHUNK: u8 = 0x01;
/// A compact message that carries several chunks.
const KIND_CHUNKS: u8 = 0x02;
/// A compact message that carries an encrypted descriptor.
const KIND_DESCRIPTOR: u8 = 0x03;
/// A compact acknowledgement.
const KIND_OK: u8 = 0x04;
/// A compact error message.
const KIND_ERROR: u8 = 0x05;

/// Largest number of bytes that a single length field can describe.
const MAX_FIELD_LEN: usize = u32::MAX as usize;

/// Encode a message in the compact format.
///
/// The messages that carry bulk data are the ones that matter: a chunk, a
/// batch of chunks and a descriptor.  Everything else is small enough that
/// the JSON document does not matter, but the acknowledgements and the
/// errors are encoded as well so that a whole conversation stays in one
/// format.
pub fn encode(message: &Message) -> Result<Vec<u8>> {
    match message {
        Message::Response {
            payload: ResponsePayload::Chunk { index, data },
            ..
        } => {
            if data.len() > MAX_FIELD_LEN {
                return Err(Error::InvalidArgument("the chunk is too large".into()));
            }
            let mut out = Vec::with_capacity(14 + data.len());
            out.push(COMPACT_TAG);
            out.push(KIND_CHUNK);
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
            Ok(out)
        }
        Message::Response {
            payload: ResponsePayload::Chunks { chunks },
            ..
        } => {
            if chunks.len() > MAX_FIELD_LEN {
                return Err(Error::InvalidArgument("the batch is too large".into()));
            }
            let total: usize = chunks.iter().map(|chunk| chunk.data.len()).sum();
            let mut out = Vec::with_capacity(6 + total + chunks.len() * 12);
            out.push(COMPACT_TAG);
            out.push(KIND_CHUNKS);
            out.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
            for chunk in chunks {
                if chunk.data.len() > MAX_FIELD_LEN {
                    return Err(Error::InvalidArgument("the chunk is too large".into()));
                }
                out.extend_from_slice(&chunk.index.to_be_bytes());
                out.extend_from_slice(&(chunk.data.len() as u32).to_be_bytes());
                out.extend_from_slice(&chunk.data);
            }
            Ok(out)
        }
        Message::Response {
            payload: ResponsePayload::Descriptor { blob, secret },
            ..
        } => {
            if blob.len() > MAX_FIELD_LEN {
                return Err(Error::InvalidArgument(
                    "the descriptor is too large".into(),
                ));
            }
            let mut out = Vec::with_capacity(6 + blob.len() + 21);
            out.push(COMPACT_TAG);
            out.push(KIND_DESCRIPTOR);
            out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            out.extend_from_slice(blob);
            match secret {
                Some(secret) => {
                    out.push(1);
                    out.extend_from_slice(secret);
                }
                None => out.push(0),
            }
            Ok(out)
        }
        Message::Response {
            payload: ResponsePayload::Ok,
            ..
        } => Ok(vec![COMPACT_TAG, KIND_OK]),
        Message::Error { message, .. } => {
            if message.len() > MAX_FIELD_LEN {
                return Err(Error::InvalidArgument("the message is too long".into()));
            }
            let mut out = Vec::with_capacity(6 + message.len());
            out.push(COMPACT_TAG);
            out.push(KIND_ERROR);
            out.extend_from_slice(&(message.len() as u32).to_be_bytes());
            out.extend_from_slice(message.as_bytes());
            Ok(out)
        }
        other => Err(Error::Unsupported(format!(
            "the message cannot be written in the compact format: {other:?}"
        ))),
    }
}

/// Decode a message that arrived in the tunnel.
///
/// Both formats are accepted.  The compact one is recognised by its tag,
/// everything else is a JSON document of the first protocol version.
pub fn decode(plaintext: &[u8], request_id: u64) -> Result<Message> {
    if plaintext.first() == Some(&COMPACT_TAG) {
        return decode_compact(plaintext, request_id);
    }
    Ok(serde_json::from_slice(plaintext)?)
}

/// Decode a message of the compact format.
fn decode_compact(raw: &[u8], request_id: u64) -> Result<Message> {
    if raw.len() < 2 {
        return Err(Error::Protocol("the compact message is truncated".into()));
    }
    match raw[1] {
        KIND_CHUNK => {
            if raw.len() < 14 {
                return Err(Error::Protocol("the compact chunk is truncated".into()));
            }
            let index = u64::from_be_bytes(raw[2..10].try_into().expect("8 bytes"));
            let len = u32::from_be_bytes(raw[10..14].try_into().expect("4 bytes")) as usize;
            if raw.len() != 14 + len {
                return Err(Error::Protocol(
                    "the compact chunk does not have the announced length".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Chunk {
                    index,
                    data: raw[14..].to_vec(),
                },
            })
        }
        KIND_CHUNKS => {
            if raw.len() < 6 {
                return Err(Error::Protocol("the compact batch is truncated".into()));
            }
            let count = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes")) as usize;
            let mut offset = 6usize;
            let mut chunks: Vec<ChunkData> = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                if raw.len() < offset + 12 {
                    return Err(Error::Protocol(
                        "the compact batch is truncated".into(),
                    ));
                }
                let index = u64::from_be_bytes(raw[offset..offset + 8].try_into().expect("8 bytes"));
                let len =
                    u32::from_be_bytes(raw[offset + 8..offset + 12].try_into().expect("4 bytes"))
                        as usize;
                offset += 12;
                if raw.len() < offset + len {
                    return Err(Error::Protocol(
                        "the compact batch is truncated".into(),
                    ));
                }
                let data = raw[offset..offset + len].to_vec();
                offset += len;
                chunks.push(ChunkData { index, data });
            }
            if offset != raw.len() {
                return Err(Error::Protocol(
                    "the compact batch has trailing bytes".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Chunks { chunks },
            })
        }
        KIND_DESCRIPTOR => {
            if raw.len() < 6 {
                return Err(Error::Protocol(
                    "the compact descriptor is truncated".into(),
                ));
            }
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes")) as usize;
            if raw.len() < 6 + len + 1 {
                return Err(Error::Protocol(
                    "the compact descriptor is truncated".into(),
                ));
            }
            let blob = raw[6..6 + len].to_vec();
            let flag = raw[6 + len];
            let secret = match flag {
                0 => None,
                1 => {
                    if raw.len() != 6 + len + 1 + crate::torrent::SECRET_LEN {
                        return Err(Error::Protocol(
                            "the compact descriptor is truncated".into(),
                        ));
                    }
                    let mut secret = [0u8; crate::torrent::SECRET_LEN];
                    secret.copy_from_slice(&raw[6 + len + 1..]);
                    Some(secret)
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "the compact descriptor has an unknown flag {other}"
                    )))
                }
            };
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Descriptor { blob, secret },
            })
        }
        KIND_OK => Ok(Message::Response {
            request_id,
            payload: ResponsePayload::Ok,
        }),
        KIND_ERROR => {
            if raw.len() < 6 {
                return Err(Error::Protocol("the compact error is truncated".into()));
            }
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes")) as usize;
            if raw.len() != 6 + len {
                return Err(Error::Protocol(
                    "the compact error does not have the announced length".into(),
                ));
            }
            let message = String::from_utf8(raw[6..].to_vec())
                .map_err(|_| Error::Protocol("the compact error is not utf-8".into()))?;
            Ok(Message::Error {
                request_id,
                message,
            })
        }
        other => Err(Error::Protocol(format!(
            "unknown compact message kind {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunk_is_smaller_in_the_compact_format() {
        // A JSON array of bytes spends three or four characters per byte,
        // so a chunk of 32 KiB becomes more than 100 KiB of text.
        let data: Vec<u8> = (0..32 * 1024u32).map(|i| (100 + (i % 156)) as u8).collect();
        let message = Message::Response {
            request_id: 42,
            payload: ResponsePayload::Chunk {
                index: 3,
                data: data.clone(),
            },
        };
        let compact = encode(&message).expect("the message can be encoded");
        let json = serde_json::to_vec(&message).expect("the message can be encoded");
        assert!(
            compact.len() * 3 < json.len(),
            "the compact format has to be much smaller: {} against {}",
            compact.len(),
            json.len()
        );
        let decoded = decode(&compact, 42).expect("the message can be decoded");
        match decoded {
            Message::Response {
                payload: ResponsePayload::Chunk { index, data: decoded },
                ..
            } => {
                assert_eq!(index, 3);
                assert_eq!(decoded, data);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn a_batch_of_chunks_survives_the_round_trip() {
        let chunks = vec![
            ChunkData {
                index: 0,
                data: vec![1u8; 16],
            },
            ChunkData {
                index: 5,
                data: vec![2u8; 300],
            },
        ];
        let message = Message::Response {
            request_id: 9,
            payload: ResponsePayload::Chunks {
                chunks: chunks.clone(),
            },
        };
        let compact = encode(&message).expect("the message can be encoded");
        match decode(&compact, 9).expect("the message can be decoded") {
            Message::Response {
                payload: ResponsePayload::Chunks { chunks: decoded },
                ..
            } => {
                assert_eq!(decoded.len(), chunks.len());
                assert_eq!(decoded[0].index, 0);
                assert_eq!(decoded[1].index, 5);
                assert_eq!(decoded[1].data, chunks[1].data);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn a_json_document_is_still_accepted() {
        let message = Message::Response {
            request_id: 1,
            payload: ResponsePayload::Ok,
        };
        let json = serde_json::to_vec(&message).expect("the message can be encoded");
        assert_ne!(json.first(), Some(&COMPACT_TAG));
        match decode(&json, 1).expect("the message can be decoded") {
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            } => {}
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn a_truncated_compact_message_is_refused() {
        let message = Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunk {
                index: 1,
                data: vec![0u8; 64],
            },
        };
        let compact = encode(&message).expect("the message can be encoded");
        for length in 0..compact.len() {
            assert!(
                decode(&compact[..length], 1).is_err(),
                "a truncated message of {length} bytes must not be accepted"
            );
        }
    }

    #[test]
    fn the_descriptor_keeps_its_secret() {
        let message = Message::Response {
            request_id: 4,
            payload: ResponsePayload::Descriptor {
                blob: vec![9u8; 128],
                secret: Some([3u8; crate::torrent::SECRET_LEN]),
            },
        };
        let compact = encode(&message).expect("the message can be encoded");
        match decode(&compact, 4).expect("the message can be decoded") {
            Message::Response {
                payload: ResponsePayload::Descriptor { blob, secret },
                ..
            } => {
                assert_eq!(blob.len(), 128);
                assert_eq!(secret, Some([3u8; crate::torrent::SECRET_LEN]));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }
}

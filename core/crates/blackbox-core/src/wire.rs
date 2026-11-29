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

/// Whether a length that comes from the network fits in the bytes that
/// are left of a message.
///
/// The comparison is made in 64 bits on purpose.  The lengths of the
/// compact format are 32 bits wide, but they are added to the offset of
/// the message: on a 32 bit target (the browser build and the 32 bit
/// build of the client) that addition wraps around, and a message that
/// announces `0xffffffff` bytes would be taken for a message that
/// announces thirteen of them.
fn fits(remaining: usize, announced: u32) -> bool {
    u64::from(announced) <= remaining as u64
}

/// Whether a length that comes from the network describes exactly the
/// bytes that are left of a message.
///
/// The comparison is made in 64 bits, for the same reason as in
/// [`fits`].
fn describes(remaining: usize, announced: u32) -> bool {
    u64::from(announced) == remaining as u64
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
            let len = u32::from_be_bytes(raw[10..14].try_into().expect("4 bytes"));
            // The announced length comes from the network: it is compared
            // in 64 bits, so that it cannot wrap around on a 32 bit
            // target and let the slice below run out of the message.
            if !describes(raw.len() - 14, len) {
                return Err(Error::Protocol(
                    "the compact chunk does not have the announced length".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Chunk {
                    index,
                    // The announced length is the length of the message, so
                    // the data is what is left of it.
                    data: raw[14..].to_vec(),
                },
            })
        }
        KIND_CHUNKS => {
            if raw.len() < 6 {
                return Err(Error::Protocol("the compact batch is truncated".into()));
            }
            let count = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes")) as usize;
            // The batch of a peer that is honest is small.  A peer that
            // announces a huge batch must not make the receiver reserve
            // the memory of the whole batch.
            if count > crate::node::MAX_CHUNK_BATCH {
                return Err(Error::Protocol(format!(
                    "the compact batch announces {count} chunks, at most {} are allowed",
                    crate::node::MAX_CHUNK_BATCH
                )));
            }
            let mut offset = 6usize;
            let mut chunks: Vec<ChunkData> = Vec::with_capacity(count);
            let mut bytes = 0u64;
            for position in 0..count {
                // The offset never passes the end of the message, so the
                // bytes that are left can be counted with a subtraction.
                if !fits(raw.len() - offset, 12) {
                    return Err(Error::Protocol(
                        "the compact batch is truncated".into(),
                    ));
                }
                let index = u64::from_be_bytes(raw[offset..offset + 8].try_into().expect("8 bytes"));
                let len =
                    u32::from_be_bytes(raw[offset + 8..offset + 12].try_into().expect("4 bytes"));
                offset += 12;
                // The announced length of a chunk is compared in 64 bits:
                // on a 32 bit target the addition of the length to the
                // offset wraps around.
                if !fits(raw.len() - offset, len) {
                    return Err(Error::Protocol(
                        "the compact batch is truncated".into(),
                    ));
                }
                // The first chunk of a batch is the one that the request
                // asked for, it is never refused because of its size: the
                // limit of the batch only bounds what is sent along.
                let total = bytes + u64::from(len);
                if position > 0 && total > crate::node::MAX_BATCH_BYTES as u64 {
                    return Err(Error::Protocol(format!(
                        "the compact batch carries {} bytes, at most {} are allowed",
                        total,
                        crate::node::MAX_BATCH_BYTES
                    )));
                }
                bytes = total;
                let len = len as usize;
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
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes"));
            // The announced length comes from the network.  It is compared
            // in 64 bits, so that it cannot wrap around on a 32 bit target
            // and let the slices below run out of the message.
            if raw.len() < 7 || !fits(raw.len() - 7, len) {
                return Err(Error::Protocol(
                    "the compact descriptor is truncated".into(),
                ));
            }
            let len = len as usize;
            let blob = raw[6..6 + len].to_vec();
            let flag = raw[6 + len];
            let secret = match flag {
                0 => None,
                1 => {
                    if !describes(raw.len() - 7 - len, crate::torrent::SECRET_LEN as u32) {
                        return Err(Error::Protocol(
                            "the compact descriptor is truncated".into(),
                        ));
                    }
                    let mut secret = [0u8; crate::torrent::SECRET_LEN];
                    secret.copy_from_slice(&raw[7 + len..]);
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
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes"));
            // The announced length comes from the network: it is compared
            // in 64 bits, so that it cannot wrap around on a 32 bit
            // target and let the slice below run out of the message.
            if !describes(raw.len() - 6, len) {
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

    #[test]
    fn a_batch_with_trailing_bytes_is_refused() {
        // A peer that appends bytes to a batch tries to smuggle data past
        // the decoder of the receiver.
        let message = Message::Response {
            request_id: 7,
            payload: ResponsePayload::Chunks {
                chunks: vec![ChunkData {
                    index: 1,
                    data: vec![7u8; 32],
                }],
            },
        };
        let mut compact = encode(&message).expect("the message can be encoded");
        compact.extend_from_slice(b"tail");
        let error = decode(&compact, 7).expect_err("the trailing bytes must be refused");
        assert!(
            error.to_string().contains("trailing"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_batch_that_announces_too_many_chunks_is_refused() {
        // The count comes from the network.  A peer that announces four
        // billion chunks must not make the receiver reserve the memory of
        // the whole batch.
        let mut raw = vec![COMPACT_TAG, KIND_CHUNKS];
        raw.extend_from_slice(&u32::MAX.to_be_bytes());
        let error = decode(&raw, 1).expect_err("the huge batch must be refused");
        assert!(
            error.to_string().contains("at most"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_batch_that_announces_too_many_bytes_is_refused() {
        // The first chunk may be large, the chunks that follow are bounded
        // by the limit of a batch.
        let mut raw = vec![COMPACT_TAG, KIND_CHUNKS];
        raw.extend_from_slice(&2u32.to_be_bytes());
        let size = crate::node::MAX_BATCH_BYTES + 1;
        raw.extend_from_slice(&0u64.to_be_bytes());
        raw.extend_from_slice(&(size as u32).to_be_bytes());
        raw.extend_from_slice(&vec![0u8; size]);
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.push(0u8);
        let error = decode(&raw, 1).expect_err("the huge batch must be refused");
        assert!(
            error.to_string().contains("at most"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_descriptor_with_an_unknown_flag_is_refused() {
        let mut raw = vec![COMPACT_TAG, KIND_DESCRIPTOR];
        raw.extend_from_slice(&4u32.to_be_bytes());
        raw.extend_from_slice(b"blob");
        raw.push(7u8);
        let error = decode(&raw, 1).expect_err("the unknown flag must be refused");
        assert!(
            error.to_string().contains("flag"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn an_unknown_compact_kind_is_refused() {
        let raw = vec![COMPACT_TAG, 0x7f];
        let error = decode(&raw, 1).expect_err("the unknown kind must be refused");
        assert!(
            error.to_string().contains("kind"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_two_formats_describe_the_same_chunk() {
        // The interoperability of the two generations of the protocol: a
        // client of the second version reads the answer of a peer of the
        // first version and the other way round.
        let data = vec![5u8; 1000];
        let message = Message::Response {
            request_id: 11,
            payload: ResponsePayload::Chunk {
                index: 2,
                data: data.clone(),
            },
        };
        let json = serde_json::to_vec(&message).expect("the message can be encoded");
        let compact = encode(&message).expect("the message can be encoded");
        for document in [json, compact] {
            match decode(&document, 11).expect("the message can be decoded") {
                Message::Response {
                    payload: ResponsePayload::Chunk { index, data: decoded },
                    ..
                } => {
                    assert_eq!(index, 2);
                    assert_eq!(decoded, data);
                }
                other => panic!("unexpected message: {other:?}"),
            }
        }
    }

    #[test]
    fn a_length_that_does_not_fit_is_refused() {
        // The comparison of the lengths is made in 64 bits, so that it
        // gives the same answer on every target.  The largest length that
        // a field of the format can announce is the largest number that a
        // length can hold on a 32 bit target: adding it to an offset
        // wraps around there, and a message that announces it would be
        // taken for a short one.
        assert!(!fits(0, u32::MAX));
        assert!(!fits(1024, u32::MAX));
        assert!(fits(0, 0));
        assert!(fits(4096, 4096));
        assert!(fits(4096, 4095));
        assert!(!fits(4096, 4097));

        // On a 32 bit target the largest length is the whole address
        // space: it fits only in a message that holds every byte of it.
        if usize::BITS == 32 {
            assert!(fits(usize::MAX, u32::MAX));
            assert!(!fits(usize::MAX - 1, u32::MAX));
        }

        assert!(!describes(0, 1));
        assert!(describes(0, 0));
        assert!(describes(4096, 4096));
        assert!(!describes(4096, 4095));
        assert!(!describes(4096, 4097));
    }

    #[test]
    fn a_message_that_announces_the_largest_length_is_refused() {
        // A peer that announces the largest length that a field can hold
        // must be refused with an ordinary error.  On a 32 bit target the
        // length used to be added to the offset of the message, and that
        // addition wrapped around: the decoder then believed that the
        // message was short and sliced out of it.
        let largest = u32::MAX.to_be_bytes();

        // A chunk that announces the largest length.
        let mut chunk = vec![COMPACT_TAG, KIND_CHUNK];
        chunk.extend_from_slice(&0u64.to_be_bytes());
        chunk.extend_from_slice(&largest);
        assert!(decode(&chunk, 1).is_err());

        // The same chunk without its last byte: the length of the header
        // is one byte short of what the decoder reads.
        assert!(decode(&chunk[..chunk.len() - 1], 1).is_err());

        // A batch whose chunk announces the largest length.
        let mut batch = vec![COMPACT_TAG, KIND_CHUNKS];
        batch.extend_from_slice(&1u32.to_be_bytes());
        batch.extend_from_slice(&0u64.to_be_bytes());
        batch.extend_from_slice(&largest);
        assert!(decode(&batch, 1).is_err());

        // A descriptor that announces the largest length.
        let mut descriptor = vec![COMPACT_TAG, KIND_DESCRIPTOR];
        descriptor.extend_from_slice(&largest);
        descriptor.push(0);
        assert!(decode(&descriptor, 1).is_err());

        // A descriptor that announces the largest length and asks for the
        // secret of the content.
        let mut secret = vec![COMPACT_TAG, KIND_DESCRIPTOR];
        secret.extend_from_slice(&largest);
        secret.push(1);
        secret.extend_from_slice(&[0u8; crate::torrent::SECRET_LEN]);
        assert!(decode(&secret, 1).is_err());

        // An error that announces the largest length.
        let mut error = vec![COMPACT_TAG, KIND_ERROR];
        error.extend_from_slice(&largest);
        assert!(decode(&error, 1).is_err());
    }

    #[test]
    fn a_malformed_message_never_panics() {
        // Every byte of a message is chosen by the peer that sends it.
        // The decoder has to refuse all of them with an ordinary error
        // and must never slice out of the message.  The bytes are drawn
        // from a fixed generator, so a failure is reproducible.
        fn next(state: &mut u32) -> u32 {
            *state ^= *state << 13;
            *state ^= *state >> 17;
            *state ^= *state << 5;
            *state
        }
        let mut state = 0x1234_5678u32;
        for round in 0..4096usize {
            let mut raw = Vec::with_capacity(round % 48);
            for _ in 0..(round % 48) {
                raw.push((next(&mut state) >> 16) as u8);
            }
            if raw.len() < 2 {
                continue;
            }
            // The tag of the compact format, so that the decoder does not
            // take the bytes for a JSON document.
            raw[0] = COMPACT_TAG;
            // The decoder may accept the message or refuse it, but it must
            // not panic: a peer that sends nonsense must not be able to
            // stop the receiver.
            let _ = decode(&raw, 1);
        }
    }
}

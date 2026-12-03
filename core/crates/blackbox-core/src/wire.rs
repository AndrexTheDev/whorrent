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
use crate::node::{ChunkBuffers, ChunkData, Message, RequestPayload, ResponsePayload};
use crate::transport::{NodeAddr, NodeId, NodeInfo, ONION_HOST_LEN};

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
/// A compact message that carries the answer of a blind query.
///
/// The answer of a blind query is the block of one bucket of the keyword
/// directory, and the block is the biggest answer of the protocol: it is
/// carried as raw bytes, exactly like the chunks of a content.
const KIND_BLIND_ANSWER: u8 = 0x06;
/// A compact message that carries a letter for a reply box.
///
/// The body of a letter is the sealed answer of a request, so it is bulk
/// data of the same order as a batch of chunks.  A JSON document of bytes
/// would spend four characters per byte and push an answer of a megabyte
/// past the size of a message, so the body travels as raw bytes.
const KIND_LETTER: u8 = 0x07;
/// A compact answer that carries the letter of a box.
///
/// The relay hands the body on, so the body has to survive the format
/// unchanged - and it is bulk data, so it travels as raw bytes.
const KIND_LETTER_ANSWER: u8 = 0x08;
/// A compact request that carries a blind query.
///
/// The request of a blind query carries one scalar per slot (or per
/// bucket), so it is the biggest request of the protocol as well.  The
/// kinds of the requests live in their own range, so that a request and
/// an answer can never be mixed up.
const KIND_REQ_BLIND_QUERY: u8 = 0x10;

/// Length of the header of a compact request.
///
/// The header carries the tag, the kind, the identifier of the request,
/// the wire version, the ephemeral key of the sender and the number of
/// hops of the reply path.
const REQUEST_HEADER_LEN: usize = 2 + 8 + 1 + 32 + 2;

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
        Message::Response {
            payload: ResponsePayload::BlindAnswer { answer },
            ..
        } => {
            // The answer of a blind query is the block of one bucket of
            // the keyword directory.  The block is bounded by the
            // protocol, and a peer that announces a bigger one is
            // refused instead of making the receiver reserve the memory
            // of the whole block.
            if answer.len() > crate::discovery::MAX_BLIND_ANSWER {
                return Err(Error::InvalidArgument(
                    "the answer of the blind query is too large".into(),
                ));
            }
            let mut out = Vec::with_capacity(6 + answer.len());
            out.push(COMPACT_TAG);
            out.push(KIND_BLIND_ANSWER);
            out.extend_from_slice(&(answer.len() as u32).to_be_bytes());
            out.extend_from_slice(answer);
            Ok(out)
        }
        Message::Request {
            session_pub,
            reply_path,
            request_id,
            payload: RequestPayload::BlindQuery { kind, scalars },
            wire_version,
            reply_box,
        } => {
            // The compact format has no room for a reply box, and a box is
            // the anonymous way home: a request that carries one falls back
            // to the JSON document instead of losing the box.
            if reply_box.is_some() {
                return Err(Error::InvalidArgument(
                    "a request with a reply box is not sent in the compact format".into(),
                ));
            }
            // The blind query carries one scalar per slot (or per bucket)
            // of the index.  A JSON array of bytes would spend up to four
            // characters per scalar, so the query travels as raw bytes,
            // exactly like the answer of it.
            if scalars.len() > crate::discovery::MAX_BLIND_SCALARS {
                return Err(Error::InvalidArgument(
                    "the blind query is too large".into(),
                ));
            }
            if reply_path.len() > crate::node::MAX_REPLY_PATH {
                return Err(Error::InvalidArgument(
                    "the reply path is too long".into(),
                ));
            }
            let mut out = Vec::with_capacity(
                REQUEST_HEADER_LEN + reply_path.len() * (64 + ONION_HOST_LEN + 3) + scalars.len(),
            );
            out.push(COMPACT_TAG);
            out.push(KIND_REQ_BLIND_QUERY);
            out.extend_from_slice(&request_id.to_be_bytes());
            out.push(*wire_version);
            out.extend_from_slice(session_pub);
            out.extend_from_slice(&(reply_path.len() as u16).to_be_bytes());
            for hop in reply_path {
                out.extend_from_slice(hop.node_id.as_bytes());
                out.extend_from_slice(&hop.public_key);
                let host = hop.addr.host.as_bytes();
                if host.len() > ONION_HOST_LEN {
                    return Err(Error::InvalidArgument(
                        "the address of a hop of the reply path is too long".into(),
                    ));
                }
                out.push(host.len() as u8);
                out.extend_from_slice(host);
                out.extend_from_slice(&hop.addr.port.to_be_bytes());
            }
            out.push(*kind);
            out.extend_from_slice(&(scalars.len() as u32).to_be_bytes());
            out.extend_from_slice(scalars);
            Ok(out)
        }
        Message::Response {
            payload: ResponsePayload::Letter { body },
            ..
        } => {
            if body.len() > crate::node::MAX_LETTER_BYTES {
                return Err(Error::InvalidArgument(
                    "the letter is too large".into(),
                ));
            }
            let mut out = Vec::with_capacity(6 + body.len());
            out.push(COMPACT_TAG);
            out.push(KIND_LETTER_ANSWER);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            Ok(out)
        }
        Message::Letter {
            box_id,
            body,
            expires_in,
        } => {
            if body.len() > crate::node::MAX_LETTER_BYTES {
                return Err(Error::InvalidArgument(
                    "the letter is too large".into(),
                ));
            }
            let mut out = Vec::with_capacity(4 + 32 + 4 + body.len() + 4);
            out.push(COMPACT_TAG);
            out.push(KIND_LETTER);
            out.extend_from_slice(box_id);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(&expires_in.to_be_bytes());
            Ok(out)
        }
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

/// Decode a request that arrived in the tunnel.
///
/// Both formats are accepted.  The compact one is recognised by its tag,
/// everything else is a JSON document of the first protocol version.
pub fn decode_request(plaintext: &[u8]) -> Result<Message> {
    if plaintext.first() == Some(&COMPACT_TAG) {
        // The compact format of a request is the blind query, and the compact
        // format of a message is everything else that the receiver of a
        // request may see: a letter for a reply box travels the same way, so
        // the decoder of a request has to know both.
        if plaintext.get(1) == Some(&KIND_REQ_BLIND_QUERY) {
            return decode_compact_request(plaintext);
        }
        return decode_compact(plaintext, 0);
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
            let mut chunks = ChunkBuffers(Vec::with_capacity(count));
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
                chunks.0.push(ChunkData { index, data });
            }
            if offset != raw.len() {
                return Err(Error::Protocol(
                    "the compact batch has trailing bytes".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Chunks { chunks: std::mem::take(&mut chunks.0) },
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
        KIND_BLIND_ANSWER => {
            if raw.len() < 6 {
                return Err(Error::Protocol(
                    "the compact blind answer is truncated".into(),
                ));
            }
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes"));
            // The announced length comes from the network.  It is
            // compared against the bound of the protocol first, so that a
            // peer cannot make the receiver reserve the memory of a
            // block that the protocol does not allow.
            if len > crate::discovery::MAX_BLIND_ANSWER as u32 {
                return Err(Error::Protocol(format!(
                    "the blind answer announces {len} bytes, at most {} are allowed",
                    crate::discovery::MAX_BLIND_ANSWER
                )));
            }
            if !describes(raw.len() - 6, len) {
                return Err(Error::Protocol(
                    "the compact blind answer does not have the announced length".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::BlindAnswer {
                    answer: raw[6..].to_vec(),
                },
            })
        }
        KIND_LETTER_ANSWER => {
            if raw.len() < 6 {
                return Err(Error::Protocol(
                    "the compact letter answer is truncated".into(),
                ));
            }
            let len = u32::from_be_bytes(raw[2..6].try_into().expect("4 bytes"));
            // The announced length comes from the network: it is compared
            // against the bound of the protocol before the receiver
            // reserves anything for it.
            if len as usize > crate::node::MAX_LETTER_BYTES {
                return Err(Error::Protocol(format!(
                    "the letter answer announces {len} bytes, at most {} are allowed",
                    crate::node::MAX_LETTER_BYTES
                )));
            }
            if !describes(raw.len() - 6, len) {
                return Err(Error::Protocol(
                    "the compact letter answer does not have the announced length".into(),
                ));
            }
            Ok(Message::Response {
                request_id,
                payload: ResponsePayload::Letter {
                    body: raw[6..].to_vec(),
                },
            })
        }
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
        KIND_LETTER => {
            // The header is the tag, the kind, the identifier of the box and
            // the length of the body; the lifetime follows the body.
            if raw.len() < 4 + 32 + 4 + 4 {
                return Err(Error::Protocol(
                    "the compact letter is truncated".into(),
                ));
            }
            let mut box_id = [0u8; 32];
            box_id.copy_from_slice(&raw[2..34]);
            let len = u32::from_be_bytes(raw[34..38].try_into().expect("4 bytes"));
            // The announced length comes from the network and is compared
            // against the bound of the protocol first, so that a peer cannot
            // make the receiver reserve the memory of a letter that the
            // protocol does not allow.
            if len as usize > crate::node::MAX_LETTER_BYTES {
                return Err(Error::Protocol(format!(
                    "the letter announces {len} bytes, at most {} are allowed",
                    crate::node::MAX_LETTER_BYTES
                )));
            }
            if !describes(raw.len() - 42, len) {
                return Err(Error::Protocol(
                    "the compact letter does not have the announced length".into(),
                ));
            }
            let body = raw[38..38 + len as usize].to_vec();
            let expires_in = u32::from_be_bytes(
                raw[38 + len as usize..42 + len as usize]
                    .try_into()
                    .expect("4 bytes"),
            );
            Ok(Message::Letter {
                box_id,
                body,
                expires_in,
            })
        }
        other => Err(Error::Protocol(format!(
            "unknown compact message kind {other}"
        ))),
    }
}

/// Decode a request of the compact format.
///
/// Only the blind query has a compact form: it is the only request that
/// carries bulk data.  Every other request is a JSON document, and a peer
/// of the first protocol version does not know the compact form at all.
fn decode_compact_request(raw: &[u8]) -> Result<Message> {
    if raw.len() < 2 {
        return Err(Error::Protocol("the compact request is truncated".into()));
    }
    if raw[1] != KIND_REQ_BLIND_QUERY {
        return Err(Error::Protocol(format!(
            "unknown compact request kind {}",
            raw[1]
        )));
    }
    if raw.len() < REQUEST_HEADER_LEN {
        return Err(Error::Protocol("the compact request is truncated".into()));
    }
    let request_id = u64::from_be_bytes(raw[2..10].try_into().expect("8 bytes"));
    let wire_version = raw[10];
    let mut session_pub = [0u8; 32];
    session_pub.copy_from_slice(&raw[11..43]);
    let path_len = u16::from_be_bytes([raw[43], raw[44]]) as usize;
    // The number of hops of the reply path comes from the network.  It is
    // checked before anything is read, so that a peer cannot make the
    // receiver walk a path of thousands of hops.
    if path_len > crate::node::MAX_REPLY_PATH {
        return Err(Error::Protocol(format!(
            "the reply path has {path_len} hops, at most {} are allowed",
            crate::node::MAX_REPLY_PATH
        )));
    }
    let mut offset = REQUEST_HEADER_LEN;
    let mut reply_path: Vec<NodeInfo> = Vec::with_capacity(path_len);
    for _ in 0..path_len {
        // The node id, the public key and the length of the host.
        if !fits(raw.len() - offset, 65) {
            return Err(Error::Protocol("the compact request is truncated".into()));
        }
        let mut node_id = [0u8; 32];
        node_id.copy_from_slice(&raw[offset..offset + 32]);
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&raw[offset + 32..offset + 64]);
        let host_len = raw[offset + 64] as usize;
        offset += 65;
        // The host of a hop is bounded by the length that the header of
        // an onion layer allows.
        if host_len > ONION_HOST_LEN {
            return Err(Error::Protocol(
                "the host of a hop of the reply path is too long".into(),
            ));
        }
        if !fits(raw.len() - offset, host_len as u32 + 2) {
            return Err(Error::Protocol("the compact request is truncated".into()));
        }
        let host = std::str::from_utf8(&raw[offset..offset + host_len])
            .map_err(|_| Error::Protocol("the host of a hop is not utf-8".into()))?
            .to_string();
        offset += host_len;
        let port = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        offset += 2;
        reply_path.push(NodeInfo {
            node_id: NodeId(node_id),
            public_key,
            addr: NodeAddr::new(host, port),
        });
    }
    if !fits(raw.len() - offset, 5) {
        return Err(Error::Protocol("the compact request is truncated".into()));
    }
    let kind = raw[offset];
    offset += 1;
    let scalars_len = u32::from_be_bytes(raw[offset..offset + 4].try_into().expect("4 bytes")) as usize;
    offset += 4;
    // The number of scalars decides how much memory the receiver has to
    // keep.  It is bounded by the protocol before it is used.
    if scalars_len > crate::discovery::MAX_BLIND_SCALARS {
        return Err(Error::Protocol(format!(
            "the blind query carries {scalars_len} scalars, at most {} are allowed",
            crate::discovery::MAX_BLIND_SCALARS
        )));
    }
    if !describes(raw.len() - offset, scalars_len as u32) {
        return Err(Error::Protocol(
            "the compact request does not have the announced length".into(),
        ));
    }
    Ok(Message::Request {
        session_pub,
        reply_path,
        request_id,
        payload: RequestPayload::BlindQuery {
            kind,
            scalars: raw[offset..].to_vec(),
        },
        wire_version,
        // The compact format has no field for a reply box; a sender that
        // wants one sends the JSON document.
        reply_box: None,
    })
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
    fn a_letter_survives_the_compact_format() {
        // The body of a letter is the sealed answer of a request: bulk data
        // of the same order as a batch of chunks.  It travels as raw bytes,
        // and the relay hands the bytes on unchanged.
        let body: Vec<u8> = (0..4096u32).map(|index| index as u8).collect();
        let message = Message::Letter {
            box_id: [3u8; 32],
            body: body.clone(),
            expires_in: 120,
        };
        let compact = encode(&message).expect("the letter can be encoded");
        // The compact form is far smaller than the JSON document of the same
        // letter, and it is what the relay stores.
        let json = serde_json::to_vec(&message).expect("the letter can be written");
        assert!(compact.len() < json.len() / 2);
        match decode(&compact, 0).expect("the letter can be decoded") {
            Message::Letter {
                box_id,
                body: decoded,
                expires_in,
            } => {
                assert_eq!(box_id, [3u8; 32]);
                assert_eq!(decoded, body);
                assert_eq!(expires_in, 120);
            }
            other => panic!("unexpected message: {other:?}"),
        }
        // A letter that announces more than its body holds is refused.
        let mut truncated = compact.clone();
        truncated.truncate(compact.len() - 4);
        assert!(decode(&truncated, 0).is_err());
    }

    #[test]
    fn the_answer_of_a_box_survives_the_compact_format() {
        // The relay hands the body of a letter on unchanged, so the answer of
        // the collection is raw bytes as well.
        let body: Vec<u8> = (0..2048u32).map(|index| (index % 251) as u8).collect();
        let message = Message::Response {
            request_id: 5,
            payload: ResponsePayload::Letter { body: body.clone() },
        };
        let compact = encode(&message).expect("the answer can be encoded");
        match decode(&compact, 5).expect("the answer can be decoded") {
            Message::Response {
                request_id,
                payload: ResponsePayload::Letter { body: decoded },
            } => {
                assert_eq!(request_id, 5);
                assert_eq!(decoded, body);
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
    fn a_blind_query_survives_the_round_trip() {
        // The blind query is the biggest request of the protocol: it
        // carries one scalar per slot (or per bucket) of the index.  It
        // travels as raw bytes, exactly like the answer of it, so that a
        // query of a large index still fits into a message of the
        // transport.
        let scalars: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
        let message = Message::Request {
            session_pub: [7u8; 32],
            reply_path: vec![NodeInfo {
                node_id: NodeId([3u8; 32]),
                public_key: [4u8; 32],
                addr: NodeAddr::new("127.0.0.1", 4242),
            }],
            request_id: 77,
            payload: RequestPayload::BlindQuery {
                kind: 8,
                scalars: scalars.clone(),
            },
            wire_version: WIRE_VERSION,
            reply_box: None,
        };
        let compact = encode(&message).expect("the message can be encoded");
        let json = serde_json::to_vec(&message).expect("the message can be encoded");
        assert!(
            compact.len() * 2 < json.len(),
            "the compact format has to be much smaller: {} against {}",
            compact.len(),
            json.len()
        );
        match decode_request(&compact).expect("the message can be decoded") {
            Message::Request {
                session_pub,
                reply_path,
                request_id,
                payload: RequestPayload::BlindQuery { kind, scalars: decoded },
                wire_version,
                reply_box: None,
            } => {
                assert_eq!(request_id, 77);
                assert_eq!(session_pub, [7u8; 32]);
                assert_eq!(wire_version, WIRE_VERSION);
                assert_eq!(kind, 8);
                assert_eq!(decoded, scalars);
                assert_eq!(reply_path.len(), 1);
                assert_eq!(reply_path[0].node_id, NodeId([3u8; 32]));
                assert_eq!(reply_path[0].public_key, [4u8; 32]);
                assert_eq!(reply_path[0].addr.port, 4242);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn a_blind_answer_survives_the_round_trip() {
        // The answer of a blind query is the block of one bucket of the
        // keyword directory, and it is carried as raw bytes as well.
        let answer: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
        let message = Message::Response {
            request_id: 5,
            payload: ResponsePayload::BlindAnswer {
                answer: answer.clone(),
            },
        };
        let compact = encode(&message).expect("the message can be encoded");
        match decode(&compact, 5).expect("the message can be decoded") {
            Message::Response {
                payload: ResponsePayload::BlindAnswer { answer: decoded },
                ..
            } => {
                assert_eq!(decoded, answer);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn a_truncated_blind_query_is_refused() {
        // Every byte of a request is chosen by the peer that sends it.
        // The decoder has to refuse a truncated one instead of slicing
        // out of the message.
        let message = Message::Request {
            session_pub: [7u8; 32],
            reply_path: vec![NodeInfo {
                node_id: NodeId([3u8; 32]),
                public_key: [4u8; 32],
                addr: NodeAddr::new("127.0.0.1", 4242),
            }],
            request_id: 77,
            payload: RequestPayload::BlindQuery {
                kind: 8,
                scalars: vec![1u8; 64],
            },
            wire_version: WIRE_VERSION,
            reply_box: None,
        };
        let compact = encode(&message).expect("the message can be encoded");
        for length in 0..compact.len() {
            assert!(
                decode_request(&compact[..length]).is_err(),
                "a truncated request of {length} bytes must not be accepted"
            );
        }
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
            // stop the receiver.  The same holds for the decoder of the
            // requests.
            let _ = decode(&raw, 1);
            let _ = decode_request(&raw);
        }
    }
}

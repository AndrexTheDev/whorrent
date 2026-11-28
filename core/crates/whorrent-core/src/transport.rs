//! Layer 2 - embedded private transport plane.
//!
//! The transport implements the *dual sided private routing* model of Veilid:
//!
//! * a **safety route** is allocated by the sender and hides the sender,
//! * a **private route** is published by the receiver and hides the receiver,
//! * both are combined into a **compiled route** that is used for the actual
//!   traffic.
//!
//! Every hop only ever learns its immediate successor.  The payload is
//! protected by per hop key agreement (X25519) and per hop AEAD
//! (ChaCha20-Poly1305), so a relay can neither read nor modify the traffic.
//!
//! On top of the compiled route runs a small multiplexer.  In *paranoid* mode
//! every frame is padded to exactly the same size and filled with random
//! bytes, which defeats traffic analysis based on packet sizes.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::{derive_key, fill_random, sha3_512, Aead, KeyPair};
use crate::error::{Error, Result};

/// Length of a node id in bytes.
pub const NODE_ID_LEN: usize = 32;
/// Magic bytes of the onion envelope.
pub const ONION_MAGIC: &[u8; 4] = b"WON1";
/// Magic bytes of a multiplexed frame.
pub const FRAME_MAGIC: &[u8; 2] = b"WF";
/// Header size of a multiplexed frame.
pub const FRAME_HEADER_LEN: usize = 8;
/// Header size of a fragment (total length + offset + message id).
pub const FRAGMENT_HEADER_LEN: usize = 16;
/// Largest message that may be reassembled (16 MiB).
pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
/// Largest number of partially reassembled messages that are kept.
pub const MAX_PENDING_MESSAGES: usize = 16;
/// Largest number of bytes that the reassembly buffers may occupy.
pub const MAX_REASSEMBLY_BYTES: usize = 8 * 1024 * 1024;
/// Largest number of layers an onion may have.
///
/// An onion carries one encrypted layer per hop and every layer copies the
/// whole inner onion, so the cost of the construction grows quadratically
/// with the number of hops.  A route of this network has a handful of hops
/// at most, so a deeper onion is not a route but an attempt to burn the
/// cpu of the node that has to build or to relay it.
pub const MAX_ONION_HOPS: usize = 16;
/// Default padded frame size (10 KiB, comfortably below the 32 KiB payload
/// limit of the underlying app-call channel).
pub const DEFAULT_FRAME_SIZE: usize = 10 * 1024;

/// The stable identifier of a node: `SHA3-512(public key)` truncated to 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
pub struct NodeId(pub [u8; NODE_ID_LEN]);

impl NodeId {
    /// Derive the node id from an X25519 public key.
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        let digest = sha3_512(public_key);
        let mut id = [0u8; NODE_ID_LEN];
        id.copy_from_slice(&digest[..NODE_ID_LEN]);
        NodeId(id)
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; NODE_ID_LEN] {
        &self.0
    }

    /// Hex representation.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let raw = hex::decode(text).map_err(serde::de::Error::custom)?;
        if raw.len() != NODE_ID_LEN {
            return Err(serde::de::Error::custom("node id must be 32 bytes"));
        }
        let mut id = [0u8; NODE_ID_LEN];
        id.copy_from_slice(&raw);
        Ok(NodeId(id))
    }
}

/// A network address of a node.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct NodeAddr {
    /// Host name or IP address.
    pub host: String,
    /// UDP port.
    pub port: u16,
}

impl NodeAddr {
    /// Create an address.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        NodeAddr {
            host: host.into(),
            port,
        }
    }
}

impl Default for NodeAddr {
    fn default() -> Self {
        NodeAddr {
            host: "127.0.0.1".to_string(),
            port: 0,
        }
    }
}

impl fmt::Display for NodeAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Public information about a node.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Node identifier.
    pub node_id: NodeId,
    /// X25519 public key.
    pub public_key: [u8; 32],
    /// Network address.
    pub addr: NodeAddr,
}

/// A single hop of a route.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct RouteHop {
    /// Node identifier of the hop.
    pub node_id: NodeId,
    /// Public key of the hop (used to seal the onion layer).
    pub public_key: [u8; 32],
    /// Address of the hop.
    pub addr: NodeAddr,
}

impl From<&NodeInfo> for RouteHop {
    fn from(info: &NodeInfo) -> Self {
        RouteHop {
            node_id: info.node_id,
            public_key: info.public_key,
            addr: info.addr.clone(),
        }
    }
}

/// The sender allocated half of a compiled route.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SafetyRoute {
    /// Hops chosen by the sender, the last one hands over to the private route.
    pub hops: Vec<RouteHop>,
}

/// The receiver published half of a compiled route.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PrivateRoute {
    /// Relays that forward the traffic to the receiver.
    pub hops: Vec<RouteHop>,
    /// The receiver itself - the exit of the private route.
    pub exit: RouteHop,
    /// Identifier under which the route is published in the directory.
    pub route_id: [u8; 32],
}

/// A safety route and a private route combined.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CompiledRoute {
    /// Sender side of the route.
    pub safety: SafetyRoute,
    /// Receiver side of the route.
    pub private: PrivateRoute,
}

impl CompiledRoute {
    /// Total number of hops (safety + private, the exit excluded).
    pub fn hop_count(&self) -> usize {
        self.safety.hops.len() + self.private.hops.len()
    }

    /// All hops in the order they are traversed, the exit included.
    pub fn hops(&self) -> Vec<RouteHop> {
        let mut hops = self.safety.hops.clone();
        hops.extend(self.private.hops.iter().cloned());
        if self.private.exit.node_id != NodeId([0u8; NODE_ID_LEN]) {
            hops.push(self.private.exit.clone());
        }
        hops
    }
}

/// Header of an onion layer (also used as associated data).
///
/// The header has a **constant size** so that every onion layer - and with it
/// every packet on the wire - has exactly the same length in the paranoid
/// mode.  This is what makes traffic analysis based on packet sizes useless.
#[derive(Clone, Debug)]
struct OnionHeader {
    next_addr: NodeAddr,
    next_node_id: NodeId,
    ephemeral_public: [u8; 32],
    salt: [u8; 16],
}

/// Maximum length of the host part of a next hop address.
pub const ONION_HOST_LEN: usize = 64;
/// Constant size of an onion header.
pub const ONION_HEADER_LEN: usize = 1 + ONION_HOST_LEN + 2 + NODE_ID_LEN + 32 + 16;

impl OnionHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ONION_HEADER_LEN);
        let host = self.next_addr.host.as_bytes();
        out.push(host.len() as u8);
        let mut padded = [0u8; ONION_HOST_LEN];
        let copy = host.len().min(ONION_HOST_LEN);
        padded[..copy].copy_from_slice(&host[..copy]);
        out.extend_from_slice(&padded);
        out.extend_from_slice(&self.next_addr.port.to_be_bytes());
        out.extend_from_slice(&self.next_node_id.0);
        out.extend_from_slice(&self.ephemeral_public);
        out.extend_from_slice(&self.salt);
        out
    }

    fn parse(raw: &[u8]) -> Result<(OnionHeader, &[u8])> {
        if raw.len() < ONION_HEADER_LEN {
            return Err(Error::Protocol("onion header too short".into()));
        }
        let host_len = raw[0] as usize;
        if host_len > ONION_HOST_LEN {
            return Err(Error::Protocol("onion host field is too long".into()));
        }
        let host = std::str::from_utf8(&raw[1..1 + host_len])
            .map_err(|_| Error::Protocol("onion address is not utf-8".into()))?
            .to_string();
        let port = u16::from_be_bytes([raw[1 + ONION_HOST_LEN], raw[2 + ONION_HOST_LEN]]);
        let mut next_node_id = [0u8; NODE_ID_LEN];
        let base = 3 + ONION_HOST_LEN;
        next_node_id.copy_from_slice(&raw[base..base + NODE_ID_LEN]);
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&raw[base + NODE_ID_LEN..base + NODE_ID_LEN + 32]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[base + NODE_ID_LEN + 32..base + NODE_ID_LEN + 48]);
        let rest = &raw[base + NODE_ID_LEN + 48..];
        Ok((
            OnionHeader {
                next_addr: NodeAddr::new(host, port),
                next_node_id: NodeId(next_node_id),
                ephemeral_public,
                salt,
            },
            rest,
        ))
    }
}

/// Parse a `host:port` address.
pub fn parse_addr(text: &str) -> Result<NodeAddr> {
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| Error::InvalidArgument(format!("malformed address '{text}'")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| Error::InvalidArgument(format!("malformed port in '{text}'")))?;
    Ok(NodeAddr::new(host, port))
}

/// Wrap a payload into an onion addressed to the given hops.
///
/// The hops are traversed in order; the last hop is the receiver itself.
pub fn wrap_onion(hops: &[RouteHop], payload: &[u8]) -> Result<Vec<u8>> {
    if hops.is_empty() {
        return Err(Error::InvalidArgument("an onion needs at least one hop".into()));
    }
    if hops.len() > MAX_ONION_HOPS {
        return Err(Error::InvalidArgument(format!(
            "an onion has {} layers, at most {} are allowed",
            hops.len(),
            MAX_ONION_HOPS
        )));
    }
    let mut current = payload.to_vec();
    for index in (0..hops.len()).rev() {
        let hop = &hops[index];
        let ephemeral = KeyPair::generate()?;
        let shared = ephemeral.diffie_hellman(&hop.public_key)?;
        let mut label = b"whorrent-onion-v1".to_vec();
        label.extend_from_slice(hop.node_id.as_bytes());
        let key = derive_key(&shared, &label);
        let aead = Aead::new(key);

        let (next_addr, next_node_id) = if index + 1 < hops.len() {
            (
                hops[index + 1].addr.clone(),
                hops[index + 1].node_id,
            )
        } else {
            (hop.addr.clone(), hop.node_id)
        };
        // The address of the next hop travels inside the header of the
        // onion, and the header has a constant size.  An address that does
        // not fit would be cut off silently and the onion would be sent to
        // the wrong host, so it is refused here.
        if next_addr.host.len() > ONION_HOST_LEN {
            return Err(Error::InvalidArgument(
                "the address of the next hop does not fit into the onion header".into(),
            ));
        }
        let mut salt = [0u8; 16];
        fill_random(&mut salt)?;
        let header = OnionHeader {
            next_addr,
            next_node_id,
            ephemeral_public: ephemeral.public(),
            salt,
        };
        let aad = header.to_bytes();
        let ciphertext = aead.seal(&current, &aad)?;
        let mut layer = Vec::with_capacity(aad.len() + ciphertext.len() + 4);
        layer.extend_from_slice(ONION_MAGIC);
        layer.extend_from_slice(&aad);
        layer.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        layer.extend_from_slice(&ciphertext);
        current = layer;
    }
    Ok(current)
}

/// Unwrap one onion layer with the local node key.
///
/// Returns the address of the next hop and the inner payload.
pub fn unwrap_onion(secret: &[u8; 32], node_id: NodeId, layer: &[u8]) -> Result<(NodeAddr, Vec<u8>)> {
    if layer.len() < 8 || &layer[0..4] != ONION_MAGIC {
        return Err(Error::Protocol("not an onion layer".into()));
    }
    let (header, rest) = OnionHeader::parse(&layer[4..])?;
    if rest.len() < 4 {
        return Err(Error::Protocol("onion layer truncated".into()));
    }
    let cipher_len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    // The length comes from the network, so it may claim more than the
    // layer holds.  The comparison is written without an addition: on a 32
    // bit target (the browser build) `4 + cipher_len` would wrap around
    // and the slice below would panic.
    let available = rest.len() - 4;
    if cipher_len > available {
        return Err(Error::Protocol("onion ciphertext truncated".into()));
    }
    let ciphertext = &rest[4..4 + cipher_len];
    let peer = KeyPair::from_secret(*secret);
    let shared = peer.diffie_hellman(&header.ephemeral_public)?;
    let mut label = b"whorrent-onion-v1".to_vec();
    label.extend_from_slice(node_id.as_bytes());
    let key = derive_key(&shared, &label);
    let aead = Aead::new(key);
    let plaintext = aead.open(ciphertext, &header.to_bytes())?;
    Ok((header.next_addr, plaintext))
}

/// Kind of a multiplexed frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    /// Control frame (hello, acknowledgements, ...).
    Control = 0,
    /// Payload frame carrying application data.
    Data = 1,
    /// One fragment of a message that does not fit into a single frame.
    Fragment = 2,
}

impl FrameKind {
    fn from_u8(value: u8) -> Result<FrameKind> {
        match value {
            0 => Ok(FrameKind::Control),
            1 => Ok(FrameKind::Data),
            2 => Ok(FrameKind::Fragment),
            other => Err(Error::Protocol(format!("unknown frame kind {other}"))),
        }
    }
}

/// One multiplexed frame.
#[derive(Clone, Debug)]
pub struct Frame {
    /// Logical channel the frame belongs to.
    pub channel: u16,
    /// Frame kind.
    pub kind: FrameKind,
    /// Payload.
    pub payload: Vec<u8>,
}

/// Encode a frame, optionally padding it to a fixed size.
///
/// Padding bytes are random, so a padded frame carries no length signal.
pub fn encode_frame(frame: &Frame, pad_to: Option<usize>) -> Result<Vec<u8>> {
    if frame.payload.len() > u16::MAX as usize {
        return Err(Error::InvalidArgument("frame payload too large".into()));
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + frame.payload.len());
    out.extend_from_slice(FRAME_MAGIC);
    out.extend_from_slice(&frame.channel.to_be_bytes());
    out.push(frame.kind as u8);
    out.push(0);
    out.extend_from_slice(&(frame.payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&frame.payload);
    if let Some(size) = pad_to {
        if size < FRAME_HEADER_LEN + frame.payload.len() {
            return Err(Error::InvalidArgument(
                "padded frame size is smaller than the payload".into(),
            ));
        }
        let mut padding = vec![0u8; size - FRAME_HEADER_LEN - frame.payload.len()];
        fill_random(&mut padding)?;
        out.extend_from_slice(&padding);
    }
    Ok(out)
}

/// Decode a frame and report how many bytes were consumed.
pub fn decode_frame(buffer: &[u8]) -> Result<(Frame, usize)> {
    if buffer.len() < FRAME_HEADER_LEN {
        return Err(Error::Protocol("frame header truncated".into()));
    }
    if &buffer[0..2] != FRAME_MAGIC {
        return Err(Error::Protocol("unknown frame magic".into()));
    }
    let channel = u16::from_be_bytes([buffer[2], buffer[3]]);
    let kind = FrameKind::from_u8(buffer[4])?;
    let payload_len = u16::from_be_bytes([buffer[6], buffer[7]]) as usize;
    if buffer.len() < FRAME_HEADER_LEN + payload_len {
        return Err(Error::Protocol("frame payload truncated".into()));
    }
    let payload = buffer[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload_len].to_vec();
    Ok((
        Frame {
            channel,
            kind,
            payload,
        },
        FRAME_HEADER_LEN + payload_len,
    ))
}

/// The reassembly buffer of a single fragmented message.
///
/// The network may reorder the fragments of a message (every hop adds its own
/// jitter), so the buffer keeps the covered byte ranges instead of assuming
/// that the fragments arrive in order.
#[derive(Clone, Debug)]
struct Reassembly {
    /// Total length of the message in bytes.
    total: usize,
    /// The bytes of the message (filled in as the fragments arrive).
    data: Vec<u8>,
    /// The covered byte ranges, sorted and merged.
    ranges: Vec<(usize, usize)>,
}

impl Reassembly {
    /// Start the reassembly of a message of `total` bytes.
    fn new(total: usize) -> Self {
        Reassembly {
            total,
            data: vec![0u8; total],
            ranges: Vec::new(),
        }
    }

    /// Copy a fragment into the buffer and merge its range.
    fn insert(&mut self, offset: usize, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let end = offset + bytes.len();
        self.data[offset..end].copy_from_slice(bytes);
        let mut merged = (offset, end);
        let mut kept = Vec::with_capacity(self.ranges.len() + 1);
        for range in self.ranges.drain(..) {
            // Overlapping or touching ranges are merged, everything else is
            // kept as it is.
            if range.1 < merged.0 || range.0 > merged.1 {
                kept.push(range);
            } else {
                merged.0 = merged.0.min(range.0);
                merged.1 = merged.1.max(range.1);
            }
        }
        kept.push(merged);
        kept.sort_unstable();
        self.ranges = kept;
    }

    /// Whether the whole message has been received.
    fn is_complete(&self) -> bool {
        self.ranges
            .first()
            .map(|range| range.0 == 0 && range.1 >= self.total)
            .unwrap_or(false)
    }

    /// Take the reassembled message out of the buffer.
    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.data)
    }
}

/// A very small multiplexer over a compiled route.
///
/// A message that does not fit into a single frame is split into *fragments*.
/// Every fragment is a frame of its own and is padded like every other frame,
/// so the fragmentation does not become observable on the wire.
#[derive(Debug, Default)]
pub struct Mux {
    channels: HashMap<u16, u64>,
    next_channel: u16,
    inbound: HashMap<(u16, u64), Reassembly>,
}

impl Mux {
    /// Create an empty multiplexer.
    pub fn new() -> Self {
        Mux {
            channels: HashMap::new(),
            next_channel: 1,
            inbound: HashMap::new(),
        }
    }

    /// Open a new logical channel.
    pub fn open_channel(&mut self) -> u16 {
        let id = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1).max(1);
        self.channels.insert(id, 0);
        id
    }

    /// Remember an inbound channel.
    pub fn accept_channel(&mut self, id: u16) {
        self.channels.entry(id).or_insert(0);
    }

    /// Number of known channels.
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Number of messages that are currently being reassembled.
    pub fn pending_messages(&self) -> usize {
        self.inbound.len()
    }

    /// Encode an outbound frame.
    pub fn encode(&self, channel: u16, kind: FrameKind, payload: &[u8], pad_to: Option<usize>) -> Result<Vec<u8>> {
        encode_frame(
            &Frame {
                channel,
                kind,
                payload: payload.to_vec(),
            },
            pad_to,
        )
    }

    /// Encode a message into one or more frames.
    ///
    /// Small messages become a single frame, larger ones are split into
    /// fragments that carry the total length, the offset of the fragment and
    /// the id of the message they belong to.
    pub fn encode_frames(
        &mut self,
        channel: u16,
        kind: FrameKind,
        payload: &[u8],
        pad_to: Option<usize>,
    ) -> Result<Vec<Vec<u8>>> {
        if payload.len() > MAX_MESSAGE_LEN {
            return Err(Error::InvalidArgument("the message is too large".into()));
        }
        let capacity = match pad_to {
            Some(size) => size.saturating_sub(FRAME_HEADER_LEN + FRAGMENT_HEADER_LEN),
            None => (u16::MAX as usize).saturating_sub(FRAGMENT_HEADER_LEN),
        };
        if capacity == 0 {
            return Err(Error::InvalidArgument(
                "the frame size is too small for the fragment header".into(),
            ));
        }
        if payload.len() <= capacity {
            return Ok(vec![self.encode(channel, kind, payload, pad_to)?]);
        }
        // Every message gets its own id, so that two messages that share a
        // channel (a retry that overlaps with the original attempt, for
        // example) never mix their fragments.  The id is random because the
        // same channel may carry the traffic of several peers.
        let mut id_bytes = [0u8; 8];
        fill_random(&mut id_bytes)?;
        let message_id = u64::from_be_bytes(id_bytes);
        let total = payload.len() as u32;
        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < payload.len() {
            let end = (offset + capacity).min(payload.len());
            let mut body = Vec::with_capacity(FRAGMENT_HEADER_LEN + (end - offset));
            body.extend_from_slice(&total.to_be_bytes());
            body.extend_from_slice(&(offset as u32).to_be_bytes());
            body.extend_from_slice(&message_id.to_be_bytes());
            body.extend_from_slice(&payload[offset..end]);
            frames.push(encode_frame(
                &Frame {
                    channel,
                    kind: FrameKind::Fragment,
                    payload: body,
                },
                pad_to,
            )?);
            offset = end;
        }
        Ok(frames)
    }

    /// Accept an inbound frame and return the complete message.
    ///
    /// `None` means that the message is not complete yet and that more
    /// fragments are expected.  The fragments of a message may arrive in any
    /// order, they are collected until the whole message is covered.
    pub fn accept(&mut self, frame: &Frame) -> Result<Option<Vec<u8>>> {
        if frame.kind != FrameKind::Fragment {
            return Ok(Some(frame.payload.clone()));
        }
        if frame.payload.len() < FRAGMENT_HEADER_LEN {
            return Err(Error::Protocol("the fragment header is truncated".into()));
        }
        let total = u32::from_be_bytes([
            frame.payload[0],
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]) as usize;
        let offset = u32::from_be_bytes([
            frame.payload[4],
            frame.payload[5],
            frame.payload[6],
            frame.payload[7],
        ]) as usize;
        let message_id = u64::from_be_bytes([
            frame.payload[8],
            frame.payload[9],
            frame.payload[10],
            frame.payload[11],
            frame.payload[12],
            frame.payload[13],
            frame.payload[14],
            frame.payload[15],
        ]);
        if total > MAX_MESSAGE_LEN {
            return Err(Error::Protocol("the message is too large".into()));
        }
        let body = &frame.payload[FRAGMENT_HEADER_LEN..];
        if offset > total || offset + body.len() > total {
            return Err(Error::Protocol(
                "the fragment does not fit into its message".into(),
            ));
        }
        let key = (frame.channel, message_id);
        if !self.inbound.contains_key(&key) {
            self.inbound.insert(key, Reassembly::new(total));
        }
        let complete = {
            let buffer = self
                .inbound
                .get_mut(&key)
                .expect("the reassembly buffer was just created");
            if buffer.total != total {
                // The same id was reused with a different length, start over.
                *buffer = Reassembly::new(total);
            }
            buffer.insert(offset, body);
            if buffer.is_complete() {
                Some(buffer.take())
            } else {
                None
            }
        };
        if complete.is_some() {
            self.inbound.remove(&key);
        }
        // Abandoned messages (a peer that vanished half way through a large
        // transfer) must not pile up, and a peer that announces a huge message
        // must not be able to exhaust the memory of the receiver.
        let buffered: usize = self.inbound.values().map(|buffer| buffer.total).sum();
        if self.inbound.len() > MAX_PENDING_MESSAGES || buffered > MAX_REASSEMBLY_BYTES {
            let stale: Vec<(u16, u64)> = self
                .inbound
                .keys()
                .copied()
                .filter(|entry| *entry != key)
                .collect();
            for entry in stale {
                self.inbound.remove(&entry);
            }
        }
        match complete {
            Some(complete) => Ok(Some(complete)),
            None => Ok(None),
        }
    }
}

/// Padding policy of the transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaddingPolicy {
    /// Frames are sent with their natural size.
    None,
    /// Every frame is padded to the configured size.
    Fixed(usize),
}

/// Latency shaping policy of the transport.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyPolicy {
    /// Send immediately.
    Immediate,
    /// Add exponentially distributed delays (Poisson style).
    MidLatency {
        /// Messages per second.
        rate: f64,
    },
}

/// Compute the delay for the next outbound packet according to the policy.
pub fn latency_delay(policy: &LatencyPolicy, rng: &mut crate::crypto::SeededRng) -> u64 {
    match policy {
        LatencyPolicy::Immediate => 0,
        LatencyPolicy::MidLatency { rate } => {
            let rate = if *rate <= 0.0 { 0.1 } else { *rate };
            // Exponential distribution with mean 1/rate seconds.
            let u: f64 = (rng.below(1_000_000) as f64 + 1.0) / 1_000_000.0;
            let seconds = -((1.0 - u).ln()) / rate;
            (seconds * 1000.0).min(250.0) as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(secret: [u8; 32]) -> (RouteHop, [u8; 32]) {
        let pair = KeyPair::from_secret(secret);
        let info = NodeInfo {
            node_id: NodeId::from_public_key(&pair.public()),
            public_key: pair.public(),
            addr: NodeAddr::new("127.0.0.1", 1234),
        };
        (RouteHop::from(&info), secret)
    }

    #[test]
    fn onion_is_unwrappable_hop_by_hop() {
        let (hop_a, secret_a) = hop([1u8; 32]);
        let (hop_b, secret_b) = hop([2u8; 32]);
        let payload = b"hello onion".to_vec();
        let wrapped = wrap_onion(&[hop_a.clone(), hop_b.clone()], &payload).unwrap();

        let (next_addr, layer) = unwrap_onion(&secret_a, hop_a.node_id, &wrapped).unwrap();
        assert_eq!(next_addr, hop_b.addr);
        let (_, inner) = unwrap_onion(&secret_b, hop_b.node_id, &layer).unwrap();
        assert_eq!(inner, payload);
    }

    #[test]
    fn onion_tampering_is_detected() {
        let (hop_a, secret_a) = hop([3u8; 32]);
        let mut wrapped = wrap_onion(&[hop_a.clone()], b"payload").unwrap();
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0xff;
        assert!(unwrap_onion(&secret_a, hop_a.node_id, &wrapped).is_err());
    }

    #[test]
    fn an_onion_with_too_many_layers_is_refused() {
        // Every layer copies the whole onion, so the cost of the onion
        // grows quadratically with the number of hops.  A route of this
        // network has a handful of hops, a deeper onion is an attempt to
        // burn the cpu of the node that has to build it.
        let hops: Vec<RouteHop> = (0..(MAX_ONION_HOPS + 1))
            .map(|index| {
                let mut public = [0u8; 32];
                public[0] = index as u8;
                let info = NodeInfo {
                    node_id: NodeId::from_public_key(&public),
                    public_key: public,
                    addr: NodeAddr::new("127.0.0.1", 1234),
                };
                RouteHop::from(&info)
            })
            .collect();
        let error = wrap_onion(&hops, b"payload")
            .expect_err("an onion with too many layers is refused");
        assert!(
            error.to_string().contains("at most"),
            "unexpected error: {error}"
        );
        // The bound itself is still allowed.
        wrap_onion(&hops[..MAX_ONION_HOPS], b"payload")
            .expect("an onion inside the bounds is built");
    }

    #[test]
    fn an_onion_with_a_truncated_ciphertext_is_refused() {
        // The length of the ciphertext comes from the network.  It may not
        // be added to the length of the layer: on a 32 bit target the sum
        // would wrap around and the slice below would panic.
        let (hop_a, secret_a) = hop([31u8; 32]);
        let mut wrapped = wrap_onion(&[hop_a.clone()], b"payload").unwrap();
        let header = 4 + ONION_HEADER_LEN;
        // The four bytes that carry the length of the ciphertext.
        wrapped[header..header + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unwrap_onion(&secret_a, hop_a.node_id, &wrapped).is_err());
        // The same with a length that is only slightly too large.
        let too_large = (wrapped.len() - header - 4 + 1) as u32;
        wrapped[header..header + 4].copy_from_slice(&too_large.to_le_bytes());
        assert!(unwrap_onion(&secret_a, hop_a.node_id, &wrapped).is_err());
    }

    #[test]
    fn an_onion_with_an_address_that_does_not_fit_is_refused() {
        // The address of the next hop travels in the header of the onion
        // and the header has a constant size.  An address that is too long
        // would be cut off silently and the onion would end up at the
        // wrong host.
        let (hop_a, _) = hop([32u8; 32]);
        let mut hop_b = hop_a.clone();
        hop_b.addr = NodeAddr::new("a".repeat(ONION_HOST_LEN + 1), 1234);
        let error = wrap_onion(&[hop_a, hop_b], b"payload")
            .expect_err("the address does not fit into the header");
        assert!(
            error.to_string().contains("onion header"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn large_messages_are_fragmented_and_reassembled() {
        let mut mux = Mux::new();
        let payload: Vec<u8> = (0..40_000u32).map(|index| (index % 251) as u8).collect();
        let frames = mux
            .encode_frames(7, FrameKind::Data, &payload, Some(DEFAULT_FRAME_SIZE))
            .unwrap();
        assert!(frames.len() > 1);
        // Every fragment is padded to the very same size.
        for frame in &frames {
            assert_eq!(frame.len(), DEFAULT_FRAME_SIZE);
        }
        let mut receiver = Mux::new();
        let mut complete = None;
        for encoded in &frames {
            let (frame, _) = decode_frame(encoded).unwrap();
            if let Some(message) = receiver.accept(&frame).unwrap() {
                complete = Some(message);
            }
        }
        assert_eq!(complete.expect("the message was not reassembled"), payload);
    }

    #[test]
    fn reordered_fragments_are_reassembled() {
        // Every hop of the overlay adds its own jitter, so the fragments of a
        // message do not necessarily arrive in the order they were sent.
        let mut mux = Mux::new();
        let payload: Vec<u8> = (0..40_000u32).map(|index| (index % 251) as u8).collect();
        let frames = mux
            .encode_frames(7, FrameKind::Data, &payload, Some(DEFAULT_FRAME_SIZE))
            .unwrap();
        assert!(frames.len() > 1);
        let mut receiver = Mux::new();
        let mut complete = None;
        for index in (0..frames.len()).rev() {
            let (frame, _) = decode_frame(&frames[index]).unwrap();
            if let Some(message) = receiver.accept(&frame).unwrap() {
                complete = Some(message);
            }
        }
        assert_eq!(
            complete.expect("the reordered message was not reassembled"),
            payload
        );
    }

    #[test]
    fn interleaved_messages_keep_their_fragments_apart() {
        // A retry overlaps with the attempt it replaces, so two messages share
        // a channel while their fragments are still in flight.
        let mut mux = Mux::new();
        let first: Vec<u8> = (0..40_000u32).map(|index| (index % 251) as u8).collect();
        let second: Vec<u8> = (0..40_000u32).map(|index| (index % 241) as u8).collect();
        let first_frames = mux
            .encode_frames(1, FrameKind::Control, &first, Some(DEFAULT_FRAME_SIZE))
            .unwrap();
        let second_frames = mux
            .encode_frames(1, FrameKind::Control, &second, Some(DEFAULT_FRAME_SIZE))
            .unwrap();
        let mut receiver = Mux::new();
        let mut messages = Vec::new();
        let rounds = first_frames.len().max(second_frames.len());
        for index in 0..rounds {
            for frames in [&first_frames, &second_frames] {
                if index < frames.len() {
                    let (frame, _) = decode_frame(&frames[index]).unwrap();
                    if let Some(message) = receiver.accept(&frame).unwrap() {
                        messages.push(message);
                    }
                }
            }
        }
        assert_eq!(messages.len(), 2);
        assert!(messages.contains(&first));
        assert!(messages.contains(&second));
    }

    #[test]
    fn the_reassembly_buffer_stays_bounded() {
        // A peer that announces a huge message and then vanishes must not be
        // able to fill the memory of the receiver.
        let mut receiver = Mux::new();
        for index in 0..40u32 {
            let mut body = Vec::with_capacity(FRAGMENT_HEADER_LEN + 16);
            body.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
            body.extend_from_slice(&(index * 16).to_be_bytes());
            body.extend_from_slice(&index.to_be_bytes());
            body.extend_from_slice(&[0u8; 16]);
            let frame = Frame {
                channel: 1,
                kind: FrameKind::Fragment,
                payload: body,
            };
            assert!(receiver.accept(&frame).unwrap().is_none());
        }
        assert!(receiver.pending_messages() <= MAX_PENDING_MESSAGES);
    }

    #[test]
    fn padded_frames_have_a_constant_size() {
        let frame = Frame {
            channel: 1,
            kind: FrameKind::Data,
            payload: vec![7u8; 100],
        };
        let a = encode_frame(&frame, Some(DEFAULT_FRAME_SIZE)).unwrap();
        let b = encode_frame(
            &Frame {
                channel: 1,
                kind: FrameKind::Data,
                payload: vec![9u8; 9000],
            },
            Some(DEFAULT_FRAME_SIZE),
        )
        .unwrap();
        assert_eq!(a.len(), DEFAULT_FRAME_SIZE);
        assert_eq!(b.len(), DEFAULT_FRAME_SIZE);
        let (decoded, consumed) = decode_frame(&a).unwrap();
        assert_eq!(decoded.payload.len(), 100);
        assert_eq!(consumed, FRAME_HEADER_LEN + 100);
    }

    #[test]
    fn node_id_is_derived_from_the_public_key() {
        let pair = KeyPair::from_secret([9u8; 32]);
        let id = NodeId::from_public_key(&pair.public());
        assert_eq!(id, NodeId::from_public_key(&pair.public()));
        assert_ne!(id, NodeId::from_public_key(&[0u8; 32]));
    }
}

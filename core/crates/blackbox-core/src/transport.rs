//! Layer 2 - embedded private transport plane.
//!
//! The transport implements the *dual sided private routing* model of Veilid:
//!
//! * a **safety route** is allocated by the sender and hides the sender
//!   from the receiver of the traffic,
//! * a **private route** is published by the receiver and hides it from the
//!   clients of the network; the directory that hands the route out and the
//!   sender that downloads from it learn the receiver of the route, and
//!   that is a limit of this implementation, not a property of the model,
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
use zeroize::Zeroize;

use crate::crypto::{derive_key, fill_random, sha3_512, wipe_key_material, Aead, KeyPair};
use crate::error::{Error, Result};

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_REASSEMBLY: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_ONION: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe a superseded onion layer.
///
/// Building an onion seals the payload once per hop: every round replaces
/// the layer of the round before with a more protected one.  The
/// superseded layer is a less protected copy of the payload - the first of
/// them is the plaintext itself - and it is wiped as soon as the next
/// layer exists.  This wipes owned transient buffers only; it cannot cover
/// copies that the allocator or the transport made.
fn wipe_layer_buffer(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_ONION.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// Wipe the buffer of a fragment.
///
/// The pieces of a message that is being reassembled hold the plaintext of
/// the message: a request of a peer, or an answer that carries a chunk.  A
/// message that is dropped — too many pieces, an id that was reused with
/// another length, a peer that vanished half way through — must not leave
/// its plaintext behind.  This wipes an owned transient buffer only; it
/// cannot cover copies that the allocator or the transport made.
fn wipe_fragment(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_REASSEMBLY.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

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
/// Largest message that may be reassembled (4 MiB).
///
/// The bound is smaller than [`MAX_REASSEMBLY_BYTES`], so a message of the
/// largest allowed size still fits into the memory that the reassembly
/// buffers may occupy, together with the bookkeeping of its parts.
pub const MAX_MESSAGE_LEN: usize = 4 * 1024 * 1024;
/// Largest number of partially reassembled messages that are kept.
pub const MAX_PENDING_MESSAGES: usize = 16;
/// Largest number of bytes that the reassembly buffers may occupy.
///
/// The bytes that are counted are the bytes that really arrived, not the
/// lengths that a peer announces: a tiny fragment that announces a huge
/// message must not be able to make the receiver reserve that amount of
/// memory.  A message of the largest allowed size fits into the budget on
/// its own, the other buffers are dropped when it does.
pub const MAX_REASSEMBLY_BYTES: usize = 8 * 1024 * 1024;
/// Largest number of pieces that are kept for a single message.
///
/// The pieces of a message are merged when they touch, so a message that
/// arrives in order is a single piece.  The bound is the backstop for a peer
/// that scatters its fragments over the whole message.
pub const MAX_PIECES_PER_MESSAGE: usize = 4096;
/// Memory that the bookkeeping of a stored piece of a message costs.
///
/// The pieces are counted as well, so a peer that sends a lot of tiny
/// fragments cannot fill the memory of the receiver with the bookkeeping
/// alone.
const PIECE_OVERHEAD: usize = 64;
/// Largest number of logical channels a multiplexer keeps.
///
/// The channel of a frame is chosen by the peer.  A peer that names a new
/// channel for every frame fills the table of the receiver with entries
/// that it never uses again, so the table is limited to a number of
/// channels that a real conversation needs.
pub const MAX_CHANNELS: usize = 4096;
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
        // The digest of the key is 64 bytes and the identifier keeps the
        // first [`NODE_ID_LEN`] of them, so the two lengths are not the
        // same and the copy is bounded by the identifier.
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
    /// The identifier of the private route that the sender compiled.
    ///
    /// A compiled route is the safety route of the sender plus the private
    /// route of the receiver, and the identifier of the private route is
    /// what the directory knows the receiver by.  It is kept here because
    /// the receiver may have cleared its own route since - a peer reaches
    /// the route it compiled, and the identity of the source is what tells
    /// two sources of one content apart.
    pub route_id: [u8; 32],
    /// Sender side of the route.
    pub safety: SafetyRoute,
    /// Receiver side of the route.
    pub private: PrivateRoute,
}

impl CompiledRoute {
    /// The identifier of the private route that was compiled.
    ///
    /// The route of a source is what the directory knows it by; the field
    /// keeps it even when the receiver has published another route since.
    pub fn route_id(&self) -> [u8; 32] {
        self.route_id
    }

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
        let (next_addr, next_node_id) = if index + 1 < hops.len() {
            (
                hops[index + 1].addr.clone(),
                hops[index + 1].node_id,
            )
        } else {
            (hop.addr.clone(), hop.node_id)
        };
        // Every round seals the layer of the round before.  The superseded
        // layer is a less protected copy of the payload - the first one is
        // the plaintext itself - so it is wiped as soon as the next layer
        // exists, and also when the sealing fails.
        let next = match wrap_layer(hop, &next_addr, next_node_id, &current) {
            Ok(next) => next,
            Err(error) => {
                wipe_layer_buffer(&mut current);
                return Err(error);
            }
        };
        wipe_layer_buffer(&mut current);
        current = next;
    }
    Ok(current)
}

/// Build one layer of an onion.
///
/// The layer is sealed for the hop and it names the next hop.  Everybody
/// may build a layer for a node whose public key is known, and the next
/// hop of the header is written by the sender: that is how a relay of the
/// overlay can be used to reach a host that is not a node of the network.
/// A relay therefore forwards to the nodes of its own routing table and
/// to nothing else, and this function is how the self test builds the
/// packet that a relay has to refuse.
pub fn wrap_layer(
    hop: &RouteHop,
    next_addr: &NodeAddr,
    next_node_id: NodeId,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let ephemeral = KeyPair::generate()?;
    let mut shared = ephemeral.diffie_hellman(&hop.public_key)?;
    let mut label = b"blackbox-onion-v1".to_vec();
    label.extend_from_slice(hop.node_id.as_bytes());
    let mut key = derive_key(&shared, &label);
    // The shared secret and the derived key have done their work once the
    // cipher exists: they are wiped, and the cipher wipes its own copy
    // when it is dropped.
    wipe_key_material(&mut shared);
    let aead = Aead::new(key);
    wipe_key_material(&mut key);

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
        next_addr: next_addr.clone(),
        next_node_id,
        ephemeral_public: ephemeral.public(),
        salt,
    };
    let aad = header.to_bytes();
    let ciphertext = aead.seal(payload, &aad)?;
    let mut layer = Vec::with_capacity(aad.len() + ciphertext.len() + 4);
    layer.extend_from_slice(ONION_MAGIC);
    layer.extend_from_slice(&aad);
    layer.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    layer.extend_from_slice(&ciphertext);
    Ok(layer)
}

/// Unwrap one onion layer with the local node key.
///
/// Returns the address of the next hop, its node id and the inner payload.
/// The node id is the one that a relay has to check: the address of the
/// header is written by the sender and may name any host.
pub fn unwrap_onion(
    secret: &[u8; 32],
    node_id: NodeId,
    layer: &[u8],
) -> Result<(NodeAddr, NodeId, Vec<u8>)> {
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
    let mut shared = peer.diffie_hellman(&header.ephemeral_public)?;
    let mut label = b"blackbox-onion-v1".to_vec();
    label.extend_from_slice(node_id.as_bytes());
    let mut key = derive_key(&shared, &label);
    // The shared secret and the derived key have done their work once the
    // cipher exists: they are wiped, and the cipher wipes its own copy
    // when it is dropped.
    wipe_key_material(&mut shared);
    let aead = Aead::new(key);
    wipe_key_material(&mut key);
    let plaintext = aead.open(ciphertext, &header.to_bytes())?;
    Ok((header.next_addr, header.next_node_id, plaintext))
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
    /// A frame that carries no message.
    ///
    /// The padding of a frame hides the length of one message, but a
    /// session that is counted by its frames still describes the transfer
    /// that runs in it: a content of a hundred chunks is a hundred answers.
    /// A cover frame carries a payload that is as random and as long as
    /// every other frame and that no handler reads; a session is filled up
    /// to a level with them, so that the number of the frames of a session
    /// says how much traffic a client *chose to look like* and not how many
    /// chunks a content has.
    Cover = 3,
}

impl FrameKind {
    fn from_u8(value: u8) -> Result<FrameKind> {
        match value {
            0 => Ok(FrameKind::Control),
            1 => Ok(FrameKind::Data),
            2 => Ok(FrameKind::Fragment),
            3 => Ok(FrameKind::Cover),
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
///
/// The buffer never reserves the announced length of the message.  A peer
/// that announces a huge message and then sends a few bytes must not be able
/// to make the receiver allocate that amount of memory: only the bytes that
/// really arrived are kept.
#[derive(Clone, Debug)]
struct Reassembly {
    /// Total length of the message in bytes.
    total: usize,
    /// The parts of the message that arrived, as (offset, bytes).
    ///
    /// The parts are sorted by their offset, they never overlap and they
    /// never touch each other: parts that touch are merged into a single
    /// one, so a message that arrives in order is a single part.
    pieces: Vec<(usize, Vec<u8>)>,
    /// The moment at which the reassembly was started.
    ///
    /// The number is used to drop the oldest message when the receiver runs
    /// out of memory.
    sequence: u64,
}

impl Reassembly {
    /// Start the reassembly of a message of `total` bytes.
    ///
    /// Nothing is reserved here: the length is a number of the peer and the
    /// buffer only grows with the bytes that really arrive.
    fn new(total: usize, sequence: u64) -> Self {
        Reassembly {
            total,
            pieces: Vec::new(),
            sequence,
        }
    }

    /// Wipe every buffered part of the message and forget the parts.
    fn wipe_pieces(&mut self) {
        for (_, bytes) in &mut self.pieces {
            wipe_fragment(bytes);
        }
        self.pieces.clear();
    }

    /// Copy a fragment into the buffer.
    ///
    /// Only the parts of the fragment that are not covered yet are kept: a
    /// peer that repeats a fragment does not make the buffer grow.
    ///
    /// The error is returned when the peer scatters so many fragments over
    /// the message that the bookkeeping of the parts costs more than the
    /// message itself.
    fn insert(&mut self, offset: usize, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset + bytes.len();
        for (start, stop) in self.uncovered(offset, end) {
            self.push(start, bytes[start - offset..stop - offset].to_vec());
        }
        if self.pieces.len() > MAX_PIECES_PER_MESSAGE {
            // The message is dropped: a peer that sends a lot of pieces
            // must not be able to fill the memory of the receiver with the
            // bookkeeping alone.  What arrived is wiped before it is
            // released: the pieces hold the plaintext of the message.
            self.wipe_pieces();
            return Err(Error::Protocol(
                "the message is spread over too many fragments".into(),
            ));
        }
        Ok(())
    }

    /// Add a part of the message and merge it with the parts that touch it.
    ///
    /// The parts of the message are sorted by their offset and they never
    /// overlap, so the part is inserted at the place where it belongs.
    fn push(&mut self, start: usize, data: Vec<u8>) {
        let end = start + data.len();
        let position = self.pieces.partition_point(|(offset, _)| *offset < start);
        // The part before the new one may touch it.
        let touches_before = position > 0
            && self.pieces[position - 1].0 + self.pieces[position - 1].1.len() == start;
        if touches_before {
            let (offset, bytes) = &mut self.pieces[position - 1];
            bytes.extend_from_slice(&data);
            let merged = *offset + bytes.len();
            // The part after the new one may touch the merged part as well.
            if position < self.pieces.len() && self.pieces[position].0 == merged {
                let (_, next) = self.pieces.remove(position);
                self.pieces[position - 1].1.extend_from_slice(&next);
            }
            return;
        }
        // The part after the new one may touch it.
        if position < self.pieces.len() && self.pieces[position].0 == end {
            let (_, next) = self.pieces.remove(position);
            let mut data = data;
            data.extend_from_slice(&next);
            self.pieces.insert(position, (start, data));
            return;
        }
        self.pieces.insert(position, (start, data));
    }

    /// The parts of `start..end` that are not covered yet.
    ///
    /// The parts are sorted and disjoint, so the gaps are found in a single
    /// pass.
    fn uncovered(&self, start: usize, end: usize) -> Vec<(usize, usize)> {
        let mut gaps = Vec::new();
        let mut cursor = start;
        for (offset, bytes) in &self.pieces {
            let from = *offset;
            let to = offset + bytes.len();
            if to <= cursor {
                continue;
            }
            if from >= end {
                break;
            }
            if from > cursor {
                gaps.push((cursor, from.min(end)));
            }
            cursor = to.min(end);
            if cursor >= end {
                break;
            }
        }
        if cursor < end {
            gaps.push((cursor, end));
        }
        gaps
    }

    /// Whether the whole message has been received.
    fn is_complete(&self) -> bool {
        if self.total == 0 {
            return true;
        }
        // The parts never touch each other, so a message that is covered
        // completely is a single part.
        self.pieces.len() == 1
            && self.pieces[0].0 == 0
            && self.pieces[0].1.len() == self.total
    }

    /// The memory that the buffer occupies.
    ///
    /// The bytes that really arrived are counted together with the
    /// bookkeeping of the parts, so a peer that sends a lot of tiny
    /// fragments cannot hide them from the limit.
    fn buffered(&self) -> usize {
        let data: usize = self.pieces.iter().map(|(_, bytes)| bytes.len()).sum();
        let bookkeeping = self.pieces.capacity() * std::mem::size_of::<(usize, Vec<u8>)>()
            + self.pieces.len() * PIECE_OVERHEAD;
        data + bookkeeping
    }

    /// Take the reassembled message out of the buffer.
    fn take(&mut self) -> Vec<u8> {
        if self.pieces.len() == 1 {
            // A complete message is a single part, it is handed over without
            // a copy.
            let mut pieces = std::mem::take(&mut self.pieces);
            return pieces.pop().expect("the buffer holds a single part").1;
        }
        let mut data = Vec::with_capacity(self.total);
        for (_, bytes) in &self.pieces {
            data.extend_from_slice(bytes);
        }
        // The pieces are copies of the message that is handed over: they
        // are wiped before they are released.
        self.wipe_pieces();
        data
    }
}

/// A dropped reassembly buffer wipes its fragments: a message that is
/// evicted, replaced or abandoned must not leave its plaintext behind.
impl Drop for Reassembly {
    fn drop(&mut self) {
        self.wipe_pieces();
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
    /// Counter for the age of the inbound messages.
    next_sequence: u64,
}

impl Mux {
    /// Create an empty multiplexer.
    pub fn new() -> Self {
        Mux {
            channels: HashMap::new(),
            next_channel: 1,
            inbound: HashMap::new(),
            next_sequence: 0,
        }
    }

    /// Open a new logical channel.
    pub fn open_channel(&mut self) -> u16 {
        let id = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1).max(1);
        if self.channels.len() >= MAX_CHANNELS {
            // The table is full: the channel is not remembered, the caller
            // still gets an id that it can use.
            return id;
        }
        self.channels.insert(id, 0);
        id
    }

    /// Remember an inbound channel.
    ///
    /// The channel of a frame is chosen by the peer, so a peer that names
    /// a new channel for every frame would fill the table of the receiver
    /// with entries that it never uses again.  The table is therefore
    /// limited: a channel that does not fit any more is not remembered.
    pub fn accept_channel(&mut self, id: u16) {
        if self.channels.len() >= MAX_CHANNELS && !self.channels.contains_key(&id) {
            return;
        }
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

    /// The memory that the inbound buffers occupy.
    ///
    /// The bytes that really arrived are counted together with the
    /// bookkeeping of the parts, not the lengths that the peers announce.
    pub fn buffered_bytes(&self) -> usize {
        self.inbound.values().map(|buffer| buffer.buffered()).sum()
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
        // A cover frame carries no message: it is dropped here, before any
        // buffer is allocated for it, and it never completes one.
        if frame.kind == FrameKind::Cover {
            return Ok(None);
        }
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
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let outcome: Result<Option<Vec<u8>>> = {
            let buffer = self
                .inbound
                .entry(key)
                .or_insert_with(|| Reassembly::new(total, sequence));
            if buffer.total != total {
                // The same id was reused with a different length, start over.
                *buffer = Reassembly::new(total, sequence);
            }
            match buffer.insert(offset, body) {
                Ok(()) => Ok(if buffer.is_complete() {
                    Some(buffer.take())
                } else {
                    None
                }),
                Err(error) => Err(error),
            }
        };
        let complete = match outcome {
            Ok(complete) => complete,
            Err(error) => {
                // The message is dropped: it is spread over too many
                // fragments and its bookkeeping is not worth it.
                self.inbound.remove(&key);
                return Err(error);
            }
        };
        if complete.is_some() {
            self.inbound.remove(&key);
        }
        // Abandoned messages (a peer that vanished half way through a large
        // transfer) must not pile up, and a peer that announces a huge message
        // must not be able to exhaust the memory of the receiver.
        self.enforce_limits(key);
        match complete {
            Some(complete) => Ok(Some(complete)),
            None => Ok(None),
        }
    }

    /// Drop the inbound messages that do not fit into the memory anymore.
    ///
    /// The message that was just received is kept, it is the one that the
    /// peer is waiting for.  The other messages are dropped, the oldest ones
    /// first, so that a peer that vanishes half way through a transfer does
    /// not block the others.
    fn enforce_limits(&mut self, keep: (u16, u64)) {
        while self.inbound.len() > MAX_PENDING_MESSAGES {
            match self.oldest_except(keep) {
                Some(entry) => {
                    self.inbound.remove(&entry);
                }
                None => break,
            }
        }
        while self.buffered_bytes() > MAX_REASSEMBLY_BYTES {
            match self.largest_except(keep) {
                Some(entry) => {
                    self.inbound.remove(&entry);
                }
                None => break,
            }
        }
    }

    /// The oldest inbound message that is not the message `keep`.
    fn oldest_except(&self, keep: (u16, u64)) -> Option<(u16, u64)> {
        self.inbound
            .iter()
            .filter(|(entry, _)| **entry != keep)
            .min_by_key(|(_, buffer)| buffer.sequence)
            .map(|(entry, _)| *entry)
    }

    /// The inbound message that occupies the most memory, except `keep`.
    fn largest_except(&self, keep: (u16, u64)) -> Option<(u16, u64)> {
        self.inbound
            .iter()
            .filter(|(entry, _)| **entry != keep)
            .max_by_key(|(_, buffer)| buffer.buffered())
            .map(|(entry, _)| *entry)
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

        let (next_addr, next_id, layer) = unwrap_onion(&secret_a, hop_a.node_id, &wrapped).unwrap();
        assert_eq!(next_addr, hop_b.addr);
        assert_eq!(next_id, hop_b.node_id);
        let (_, _, inner) = unwrap_onion(&secret_b, hop_b.node_id, &layer).unwrap();
        assert_eq!(inner, payload);
    }

    #[test]
    fn a_layer_names_the_next_hop_of_the_choice_of_the_sender() {
        // Everybody may build a layer for a node whose public key is
        // known, and the header of the layer names the next hop.  This is
        // the weapon of an attacker against a relay: a relay that
        // forwarded to the address of the header could be used to reach a
        // host that is not a node of the network.  A relay therefore
        // forwards to the nodes of its own routing table and to nothing
        // else, and the self test builds this packet to prove it.
        let (hop_a, secret_a) = hop([7u8; 32]);
        let stranger = NodeAddr::new("127.0.0.1", 9);
        let stranger_id = NodeId::from_public_key(&[0xA5u8; 32]);
        let layer = wrap_layer(&hop_a, &stranger, stranger_id, b"payload").unwrap();
        let (next_addr, next_id, inner) =
            unwrap_onion(&secret_a, hop_a.node_id, &layer).unwrap();
        assert_eq!(next_addr, stranger);
        assert_eq!(next_id, stranger_id);
        assert_eq!(inner, b"payload");
    }

    #[test]
    fn onion_tampering_is_detected() {
        let (hop_a, secret_a) = hop([3u8; 32]);
        let mut wrapped = wrap_onion(std::slice::from_ref(&hop_a), b"payload").unwrap();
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
        let mut wrapped = wrap_onion(std::slice::from_ref(&hop_a), b"payload").unwrap();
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
    fn a_cover_frame_never_completes_a_message() {
        // A cover frame carries no message: the receiver drops it before it
        // allocates a buffer, and it cannot be mistaken for the end of a
        // fragmented message of the same channel.
        let mut mux = Mux::new();
        let cover = Frame {
            channel: 7,
            kind: FrameKind::Cover,
            payload: vec![0xAB; DEFAULT_FRAME_SIZE - FRAME_HEADER_LEN],
        };
        assert!(mux.accept(&cover).unwrap().is_none());
        // The frame kind survives the encoding round trip, so a cover frame
        // of the wire is recognised as one.
        let encoded = encode_frame(&cover, Some(DEFAULT_FRAME_SIZE)).expect("the frame is encoded");
        assert_eq!(encoded.len(), DEFAULT_FRAME_SIZE);
        let (decoded, _) = decode_frame(&encoded).expect("the frame is decoded");
        assert_eq!(decoded.kind as u8, FrameKind::Cover as u8);
        assert!(mux.accept(&decoded).unwrap().is_none());
        // A message of the same channel still arrives.
        let frames = mux
            .encode_frames(7, FrameKind::Data, b"a message", Some(DEFAULT_FRAME_SIZE))
            .unwrap();
        let (frame, _) = decode_frame(&frames[0]).unwrap();
        assert_eq!(mux.accept(&frame).unwrap().as_deref(), Some(&b"a message"[..]));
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

    /// A fragment of a message, as it arrives at the receiver.
    fn fragment(total: u32, offset: u32, message_id: u64, body: &[u8]) -> Frame {
        let mut payload = Vec::with_capacity(FRAGMENT_HEADER_LEN + body.len());
        payload.extend_from_slice(&total.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&message_id.to_be_bytes());
        payload.extend_from_slice(body);
        Frame {
            channel: 1,
            kind: FrameKind::Fragment,
            payload,
        }
    }

    #[test]
    fn the_table_of_channels_is_bounded() {
        // The channel of a frame is chosen by the peer.  A peer that names a
        // new channel for every frame would fill the table of the receiver
        // with entries that it never uses again.
        let mut receiver = Mux::new();
        for index in 0..(MAX_CHANNELS + 100) {
            receiver.accept_channel((index % 65535) as u16);
        }
        assert!(
            receiver.channel_count() <= MAX_CHANNELS,
            "the table holds {} channels",
            receiver.channel_count()
        );
    }

    #[test]
    fn the_announced_length_is_not_reserved() {
        // A peer announces a huge message and sends a few bytes: the
        // receiver must not reserve the announced length, it may only keep
        // the bytes that really arrived.
        let mut receiver = Mux::new();
        let frame = fragment(4 * 1024 * 1024, 0, 1, &[7u8; 32]);
        assert!(receiver.accept(&frame).unwrap().is_none());
        assert!(
            receiver.buffered_bytes() < 1024,
            "the buffer reserved {} bytes",
            receiver.buffered_bytes()
        );
    }

    #[test]
    fn a_repeated_fragment_does_not_grow_the_buffer() {
        // A peer that sends the same fragment again must not make the
        // buffer grow, and the message must still be reassembled.
        let mut receiver = Mux::new();
        let body = [3u8; 64];
        let frame = fragment(128, 0, 7, &body);
        assert!(receiver.accept(&frame).unwrap().is_none());
        let once = receiver.buffered_bytes();
        assert!(receiver.accept(&frame).unwrap().is_none());
        assert_eq!(once, receiver.buffered_bytes());
        let last = fragment(128, 64, 7, &body);
        let message = receiver.accept(&last).unwrap().expect("the message is complete");
        assert_eq!(message, [body.to_vec(), body.to_vec()].concat());
    }

    #[test]
    fn overlapping_fragments_are_merged() {
        // The fragments of a message may overlap, the bytes that are
        // covered already are not kept a second time.
        let mut receiver = Mux::new();
        assert!(receiver.accept(&fragment(200, 0, 9, &[1u8; 60])).unwrap().is_none());
        let before = receiver.buffered_bytes();
        assert!(receiver.accept(&fragment(200, 50, 9, &[2u8; 50])).unwrap().is_none());
        let after = receiver.buffered_bytes();
        assert!(
            after < before + 50,
            "the overlap was kept twice: {before} -> {after}"
        );
        let message = receiver
            .accept(&fragment(200, 100, 9, &[3u8; 100]))
            .unwrap()
            .expect("the message is complete");
        let mut expected = vec![1u8; 60];
        expected.extend_from_slice(&[2u8; 40]);
        expected.extend_from_slice(&[3u8; 100]);
        assert_eq!(message, expected);
    }

    #[test]
    fn a_message_that_is_spread_over_too_many_fragments_is_refused() {
        // The bookkeeping of a lot of tiny fragments must not cost more
        // than the message itself.
        let mut receiver = Mux::new();
        let mut refused = false;
        for index in 0..(MAX_PIECES_PER_MESSAGE as u32 + 10) {
            // The fragments are scattered over the message, so every one of
            // them becomes a part of its own.
            let frame = fragment(1024 * 1024, index * 4, 11, &[5u8; 2]);
            match receiver.accept(&frame) {
                Ok(_) => {}
                Err(error) => {
                    assert!(
                        error.to_string().contains("too many fragments"),
                        "unexpected error: {error}"
                    );
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "the message was not refused");
        assert_eq!(receiver.pending_messages(), 0);
    }

    #[test]
    fn wrap_onion_wipes_the_layers_it_supersedes() {
        // Every hop of the onion seals the layer of the hop before: the
        // superseded layers are less protected copies of the payload, and
        // the first of them is the plaintext itself.  The observer sees
        // the allocations after the wipe and before the free.
        WIPED_ONION.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let hops: Vec<RouteHop> = (0..3u8).map(|seed| hop([seed + 40; 32]).0).collect();
        let payload = [0x5Au8; 64];
        let onion = wrap_onion(&hops, &payload).expect("the onion is built");
        assert!(!onion.is_empty());
        let wiped = WIPED_ONION.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(
            wiped.len(),
            3,
            "one superseded layer per hop: the plaintext copy and two sealed layers"
        );
        assert_eq!(wiped[0].len(), payload.len(), "the first superseded layer is the plaintext");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn onion_layers_leave_no_key_material_behind() {
        // Every hop of an onion derives a shared secret and a layer key,
        // and the cipher of the layer holds a copy of the key.  The
        // derived values are wiped as soon as the cipher exists, the
        // cipher and the ephemeral pair when the layer is built.
        let hops: Vec<(RouteHop, [u8; 32])> = (0..3u8).map(|seed| hop([seed + 60; 32])).collect();
        let route: Vec<RouteHop> = hops.iter().map(|(hop, _)| hop.clone()).collect();
        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let onion = wrap_onion(&route, b"payload").expect("the onion is built");
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        // Per hop: the seed of the ephemeral pair, the shared secret, the
        // layer key, the copy inside the cipher and the secret of the
        // pair.
        assert_eq!(wiped.len(), 3 * 5);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));

        // Unwrapping the outer layer wipes its own key material: the
        // shared secret, the layer key, the copy inside the cipher and
        // the pair that was built from the local secret.
        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let (next_addr, next_id, _inner) =
            unwrap_onion(&hops[0].1, hops[0].0.node_id, &onion).expect("the layer opens");
        assert_eq!(next_addr, route[1].addr);
        assert_eq!(next_id, route[1].node_id);
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), 4);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn a_dropped_reassembly_wipes_its_fragments() {
        // The pieces of a message hold its plaintext: a buffer that is
        // dropped must not leave them behind.
        WIPED_REASSEMBLY.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        {
            let mut buffer = Reassembly::new(64, 0);
            buffer.insert(0, &[0xAA; 3]).unwrap();
            buffer.insert(8, &[0xBB; 2]).unwrap();
            assert_eq!(buffer.pieces.len(), 2);
        }
        let wiped = WIPED_REASSEMBLY.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![3, 2]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn a_reused_message_id_wipes_the_previous_fragments() {
        // A message id that is reused with another length starts over: the
        // fragments of the first message are wiped, and the fragments of
        // the second one are wiped when the receiver is dropped.
        WIPED_REASSEMBLY.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        {
            let mut receiver = Mux::new();
            assert!(receiver.accept(&fragment(100, 0, 7, &[1u8; 8])).unwrap().is_none());
            assert!(receiver.accept(&fragment(200, 0, 7, &[2u8; 8])).unwrap().is_none());
            assert_eq!(receiver.pending_messages(), 1);
        }
        let wiped = WIPED_REASSEMBLY.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![8, 8]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn an_evicted_message_wipes_its_fragments() {
        // A peer that vanishes half way through a transfer must not leave
        // the plaintext of its message behind: the evicted message is
        // wiped, and so are the ones that are still pending when the
        // receiver is dropped.
        WIPED_REASSEMBLY.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        {
            let mut receiver = Mux::new();
            for message in 0..=(MAX_PENDING_MESSAGES as u64) {
                assert!(receiver.accept(&fragment(64, 0, message, &[0xAB])).unwrap().is_none());
            }
            assert_eq!(receiver.pending_messages(), MAX_PENDING_MESSAGES);
        }
        let wiped = WIPED_REASSEMBLY.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), MAX_PENDING_MESSAGES + 1);
        assert!(wiped.iter().all(|buffer| buffer.len() == 1));
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn a_message_spread_over_too_many_fragments_wipes_what_arrived() {
        // The refusal of a scattered message wipes the pieces that arrived
        // before the buffer is released.
        WIPED_REASSEMBLY.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let mut receiver = Mux::new();
        let mut refused = false;
        for index in 0..(MAX_PIECES_PER_MESSAGE as u32 + 10) {
            let frame = fragment(1024 * 1024, index * 4, 11, &[5u8; 2]);
            if receiver.accept(&frame).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "the message was not refused");
        assert_eq!(receiver.pending_messages(), 0);
        let wiped = WIPED_REASSEMBLY.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), MAX_PIECES_PER_MESSAGE + 1);
        assert!(wiped.iter().all(|buffer| buffer.len() == 2));
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn the_reassembly_buffers_stay_within_their_limit() {
        // The buffers of all the messages that are in flight must fit into
        // the memory that the receiver allows them to occupy.
        let mut receiver = Mux::new();
        let chunk = vec![9u8; 1024 * 1024];
        for index in 0..32u32 {
            let frame = fragment(4 * 1024 * 1024, 0, index as u64 + 1, &chunk);
            assert!(receiver.accept(&frame).unwrap().is_none());
        }
        assert!(
            receiver.buffered_bytes() <= MAX_REASSEMBLY_BYTES,
            "the buffers occupy {} bytes",
            receiver.buffered_bytes()
        );
        assert!(receiver.pending_messages() <= MAX_PENDING_MESSAGES);
        // The message that was received last is kept.
        assert!(receiver.pending_messages() >= 1);
    }

    #[test]
    fn an_incomplete_message_is_kept() {
        // The fragments of a message may be spread over time, the buffer
        // keeps them until the message is complete.
        let mut receiver = Mux::new();
        assert!(receiver.accept(&fragment(40, 0, 13, &[1u8; 20])).unwrap().is_none());
        assert_eq!(receiver.pending_messages(), 1);
        assert!(receiver.accept(&fragment(40, 20, 13, &[2u8; 20])).unwrap().is_some());
        assert_eq!(receiver.pending_messages(), 0);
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

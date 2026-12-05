//! Layer 1 - zero knowledge discovery plane.
//!
//! The discovery plane answers one question: *which content id corresponds to
//! this keyword?*  The answer must not leak the keyword (or the interest of
//! the user) to the index operator.
//!
//! # Construction
//!
//! The index is replicated over at least two **independent** shards.  A client
//! query is a uniformly random vector `u` of `GF(2^8)` scalars, one per slot.
//! A shard answers with
//!
//! ```text
//! z = XOR over all slots j of (slot_j * u_j)
//! ```
//!
//! where `*` is byte wise multiplication in `GF(2^8)`.  The client sends
//! `u_A` to shard A and `u_B = u_A XOR e_i` to shard B, where `e_i` has the
//! value `1` in the position of the wanted slot.  Combining both answers
//! yields
//!
//! ```text
//! z_A XOR z_B = XOR_j (slot_j * (u_A[j] XOR u_B[j])) = slot_i
//! ```
//!
//! Because `u_A` and `u_B` are individually uniform, each shard observes a
//! distribution that is completely independent of the requested slot: the
//! privacy is **information theoretic** and holds against every single shard
//! operator, not only against a curious one.
//!
//! # The keyword itself
//!
//! The construction above hides the *slot* of a keyword, but the client has
//! to know the slot before it can ask for it.  A client that downloads the
//! whole keyword directory learns every keyword of the overlay, and every
//! operator of a shard learns that the client did so.  The directory of a
//! private overlay is therefore **never handed out**: the protocol has no
//! operation that returns it, and the keyword of a client is found with a
//! second blind query.
//!
//! The keyword directory of a shard is cut into **buckets**.  The bucket of
//! a keyword is a public function of its hash,
//!
//! ```text
//! bucket(h) = h mod N
//! ```
//!
//! so that the client can compute the position of its own keyword without
//! knowing the directory.  The client sends a blind query over the buckets
//! in exactly the same way as over the slots, with one scalar per bucket,
//! and the answer is the fixed size block of the bucket that holds the
//! keyword.  The block holds the hashes of the keywords of the bucket and
//! the positions of their slots; the client picks the entry whose hash is
//! the one it looked for, and asks for the slot with the blind query of the
//! slots.
//!
//! A bucket holds at most [`BUCKET_CAPACITY`] keywords, and the number of
//! buckets is chosen so that no bucket overflows; a directory that needs
//! more announces a bigger capacity, so that no keyword is ever lost.  A
//! keyword that is not found in the block of its bucket is not in the
//! index.
//!
//! # What the operator of a shard does learn
//!
//! The keyword stays hidden, and the rest does not.  The blind query
//! travels **inside** the overlay, the way the chunks travel: the client
//! sends it over a compiled private route, so the immediate source is a
//! relay. The answering shard can nevertheless read the sender's node
//! identity and advertised address from the reply path. It also sees the
//! size and time of the query; the advertised address need not be the
//! public source IP.
//!
//! A shard reached over direct TCP - see [`TcpShard`] - sees the connection's
//! source IP and hostnames may be resolved locally. `TcpShard::new` denies
//! requests; its explicitly named opt-in enables the direct path. The CLI
//! `blackbox-node search` separately requires explicit consent; the app's
//! client takes the path of the [`OverlayShard`], whose reply path still
//! discloses the sender.
//!
//! A single server PIR cannot achieve information theoretic privacy without
//! server side preprocessing (see the literature on FrodoPIR / InsPIRe), so
//! the scheme is deliberately split over two operators.  The [`PirBackend`]
//! trait keeps the transport replaceable: a lattice based single server scheme
//! can be dropped in without touching the rest of the core.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use zeroize::Zeroize;

use crate::crypto::{sha3_512, SeededRng};
use crate::error::{Error, Result};
use crate::node::{Message, Node, RequestHandler, RequestPayload, ResponsePayload};
use crate::transport::{NodeInfo, PrivateRoute};

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_PIR: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe a buffer of a blind query.
///
/// The two scalar vectors of a query name the bucket or the slot when they
/// are combined, the two answers combine into the block or the slot, and
/// the block or the slot is the plaintext the query asked for.  None of
/// these buffers may linger after the query has been answered or refused.
/// This wipes owned transient buffers only; it cannot cover copies that
/// the allocator, the serialization or the caller made.
fn wipe_pir_buffer(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_PIR.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// Size of one index slot in bytes.
pub const SLOT_LEN: usize = 160;

/// Size of the commitment of the slot vector in bytes.
///
/// The commitment is a digest of the slots, so that two shards can be
/// compared without handing out a slot.
pub const SLOT_DIGEST_LEN: usize = 32;

/// Size of a keyword directory entry (16 byte keyword hash + 4 byte slot).
pub const KEYWORD_ENTRY_LEN: usize = 20;
/// Number of bytes of the keyword hash kept in the directory.
pub const KEYWORD_HASH_LEN: usize = 16;
/// Number of keywords that fit into one bucket of the keyword directory.
///
/// The bucket is the unit of the blind keyword query: the answer of a
/// shard is the fixed size block of one bucket, so the size of the block
/// may not depend on the keyword that is looked for.  The capacity of a
/// directory is at least this number, and it is announced together with
/// the number of buckets: a directory whose buckets do not fit into this
/// number grows its capacity instead of losing a keyword.
pub const BUCKET_CAPACITY: usize = 8;
/// Largest capacity a keyword directory may have.
///
/// The capacity is the size of the block of a bucket, so a capacity that
/// is announced as huge must not make the client allocate that amount of
/// memory.
pub const MAX_BUCKET_CAPACITY: usize = 4096;
/// Largest number of buckets a keyword directory may have.
///
/// The blind keyword query carries one scalar per bucket, so the number of
/// buckets is the size of the query.  A shard that announces a huge number
/// of buckets must not make the client allocate that amount of memory.
pub const MAX_BUCKETS: usize = 1 << 21;
/// Largest number of keywords a keyword directory may hold.
pub const MAX_KEYWORDS: usize = 1 << 20;
/// Largest number of slots a shard may hold.
///
/// A slot is appended when a publisher announces a content, so the shard
/// grows with the announcements that the directory hands to it.  The bound
/// is the one of the query: a blind query carries one scalar per slot, and
/// a shard that announced more slots than a query can address would answer
/// a query that no client can send.  It is also the bound on the memory a
/// shard keeps, and it survives the growth of the index: a directory that
/// fills it refuses the announcement instead of losing the index.
pub const MAX_SLOTS: usize = MAX_BLIND_SCALARS;
/// Magic bytes of the shard wire protocol.
///
/// The magic names the version of the protocol.  The second version is the
/// one without the operations that handed out the keyword directory: a
/// client of the first version and a shard of the second one do not talk
/// to each other, and neither of them believes that it does.
pub const SHARD_MAGIC: &[u8; 4] = b"WPR2";
/// Largest index the client accepts.
///
/// The size of the index decides the size of the blind query: there is one
/// scalar per slot.  A shard that announces a huge index would make the
/// client allocate that amount of memory, so the announced size is bounded
/// before anything is allocated.
pub const MAX_INDEX_SLOTS: usize = 1 << 20;
/// Size of the piece that a framed body is read in.
pub const FRAME_PIECE: usize = 64 * 1024;

/// The number of slots of the index.
///
/// The operation answers with the number of slots of the shard, and it
/// takes no payload.
pub const OP_SLOT_COUNT: u8 = 0x01;
/// The blind query over the slots of the index.
///
/// The operation answers with the slot vector of the shard, masked with
/// the scalars of the query.  It takes one scalar per slot.
pub const OP_BLIND_SLOT_QUERY: u8 = 0x02;
/// The commitment of the slot vector.
///
/// The operation answers with the digest of the slots, and it takes no
/// payload.
pub const OP_SLOT_COMMITMENT: u8 = 0x05;
/// The public parameters of the keyword directory.
///
/// The operation answers with the number of buckets, the capacity of a
/// bucket and the number of keywords, and it takes no payload.
pub const OP_INDEX_PARAMETERS: u8 = 0x06;
/// The commitment of the keyword directory.
///
/// The operation answers with the digest of the directory, and it takes no
/// payload.
pub const OP_DIRECTORY_COMMITMENT: u8 = 0x07;
/// The blind query over the buckets of the keyword directory.
///
/// The operation answers with the block of one bucket of the shard,
/// masked with the scalars of the query.  It takes one scalar per bucket.
pub const OP_BLIND_KEYWORD_QUERY: u8 = 0x08;
/// The lookup of a content id.
///
/// The operation answers with the slot of the content, and it takes the
/// content id as its payload.  It is **not** blind: a content id is
/// carried by the link that a client pasted, so the shard learns nothing
/// that the client did not bring.  It exists so that a link the overlay
/// never searched for can still be resolved.
pub const OP_CONTENT_LOOKUP: u8 = 0x09;
/// The announcement of a slot to a shard.
///
/// The operation takes the slot and the keywords of the announcement that
/// the content carries, and it appends them to the index of the shard.  It
/// is the write side of [`OP_CONTENT_LOOKUP`], and its payload is the same
/// that the directory checks before it hands an announcement out: a
/// directory that took an announcement from a publisher hands exactly this
/// to the shards, so the index of every shard follows the announcements of
/// the directory.
///
/// The operation does not take a secret: a slot is public, and a content
/// id is carried by the link of the content.  What it does take is the
/// order of the announcement: the position of a slot is the PIR index of
/// it, so two shards that took the same announcements in the same order
/// hold the same index and commit to the same digest.
pub const OP_ANNOUNCE_SLOT: u8 = 0x0a;
/// The payload of [`OP_ANNOUNCE_SLOT`]: the slot and its keywords.
///
/// The layout is the slot, then the number of the keywords, then the
/// length and the bytes of every keyword.  It is length prefixed, so a
/// keyword that contains a separator cannot shift the fields after it.
pub const ANNOUNCE_SLOT_HEADER_LEN: usize = SLOT_LEN + 2;

/// The withdrawal of a content from the index of a shard.
///
/// A slot is appended and never moved or removed: its position is the PIR
/// index of it, and moving one would invalidate the query of every client
/// that is in flight.  A withdrawal therefore appends a slot of the same
/// content id with [`SLOT_FLAG_RETRACTED`] set, and every reader of the
/// index skips a position whose last word is a withdrawal.  Nothing is
/// erased: the slot vector and the keyword directory of every shard stay
/// the same length, so two shards that took the same order of announcements
/// and withdrawals still commit to the same digest.
pub const OP_RETRACT_SLOT: u8 = 0x0b;

/// The payload of [`OP_RETRACT_SLOT`]: the content id that is withdrawn.
///
/// The payload is the id alone.  The directory only hands a withdrawal to
/// the shards after it checked that the request comes from the publisher
/// that announced the content, so the shard does not repeat the check: it
/// does not know the publishers, and a second key would be a second way to
/// get it wrong.
pub const RETRACT_SLOT_LEN: usize = crate::torrent::CONTENT_ID_LEN;

/// The prefix of the answer of a content that was withdrawn.
///
/// The answer of a content lookup is a slot, which is [`SLOT_LEN`] bytes, or
/// empty when the index does not know the content.  A withdrawn content is
/// neither: the index knows it and has nothing to point at, and a client
/// that kept the magnet link has to be told the difference between "nobody
/// announced this" and "the publisher took it back".  The answer is this
/// marker followed by the position of the withdrawal.  The marker is not
/// what tells the two apart - a content id could begin with those sixteen
/// bytes - the length is: an answer of a slot is [`SLOT_LEN`] bytes and the
/// answer of a withdrawal is twenty, so the reader never has to guess.
pub const WITHDRAWN_ANSWER: &[u8; 17] = b"blackbox-retract-";

/// Build the answer of a content that was withdrawn.
pub fn withdrawn_answer(position: u32) -> Vec<u8> {
    let mut answer = Vec::with_capacity(WITHDRAWN_ANSWER.len() + 4);
    answer.extend_from_slice(WITHDRAWN_ANSWER);
    answer.extend_from_slice(&position.to_le_bytes());
    answer
}

/// Read the answer of a content lookup.
///
/// The answer is either empty, the slot of the content, or the marker of a
/// withdrawal.  Anything else is malformed and is refused: a client that
/// guessed would act on an answer that a shard did not write.
pub fn decode_content_answer(answer: &[u8]) -> Result<Option<ContentAnswer>> {
    if answer.is_empty() {
        return Ok(None);
    }
    if answer.len() == WITHDRAWN_ANSWER.len() + 4 && answer.starts_with(WITHDRAWN_ANSWER) {
        let position = u32::from_le_bytes([
            answer[WITHDRAWN_ANSWER.len()],
            answer[WITHDRAWN_ANSWER.len() + 1],
            answer[WITHDRAWN_ANSWER.len() + 2],
            answer[WITHDRAWN_ANSWER.len() + 3],
        ]);
        return Ok(Some(ContentAnswer::Withdrawn(position)));
    }
    if answer.len() != SLOT_LEN {
        return Err(Error::Protocol(format!(
            "the answer of a content lookup carries {} bytes, a slot has {SLOT_LEN}",
            answer.len()
        )));
    }
    let mut raw = [0u8; SLOT_LEN];
    raw.copy_from_slice(answer);
    Ok(Some(ContentAnswer::Slot(IndexSlot::from_bytes(&raw))))
}

/// The reason of a content that the index withdrew.
///
/// The prefix is public and stable: a client tells a withdrawal from an
/// unknown content by it, and a test can match it without parsing prose.
pub const WITHDRAWN_REASON: &str = "the content was withdrawn by its publisher";

/// The error of a withdrawn content.
///
/// The position is named when the index handed one out: it is the slot that
/// records the withdrawal, and a client that keeps the error in a log can
/// find the publication by it.  It is left out when the client only learned
/// that the lookup answered with nothing.
pub fn withdrawn_error(position: Option<u32>) -> Error {
    match position {
        Some(position) => Error::NotFound(format!("{WITHDRAWN_REASON} (at position {position})")),
        None => Error::NotFound(WITHDRAWN_REASON.to_string()),
    }
}

/// Whether an error says that the content was withdrawn.
pub fn is_withdrawn(error: &Error) -> bool {
    error.to_string().contains(WITHDRAWN_REASON)
}

/// What the index answered about a content id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentAnswer {
    /// The slot of the content: the index knows it and names a provider.
    Slot(IndexSlot),
    /// The content was withdrawn, at this position of the index.
    Withdrawn(u32),
}
/// Largest number of keywords that one announcement may carry.
///
/// The keywords come from the title and the file name of a content; the
/// bound keeps a single announcement from filling the directory of a shard
/// with words, and it is a bound on what a shard has to parse.
pub const MAX_ANNOUNCED_KEYWORDS: usize = 256;

/// Largest number of scalars that one blind query may carry.
///
/// The number of scalars of a blind query is the number of slots (or the
/// number of buckets) of the index.  It decides the size of the query and
/// with it the memory that the receiver has to keep, so it is bounded
/// before anything is allocated.
pub const MAX_BLIND_SCALARS: usize = MAX_BUCKETS;

/// Largest number of bytes that the answer of a blind query may carry.
///
/// The answer of a blind query over the buckets is the block of one
/// bucket, and the block is as big as the capacity of a bucket allows.
/// The answer over the slots is the slot vector, which is much smaller.
pub const MAX_BLIND_ANSWER: usize = MAX_BUCKET_CAPACITY * KEYWORD_ENTRY_LEN;

/// Read a framed body of a known length without trusting the length.
///
/// The length of a body is announced by the peer, so it must never be
/// turned into a reservation: a peer that announces sixteen megabytes
/// and sends nine bytes would otherwise make the reader hold sixteen
/// megabytes of memory for a body that never arrives.  The body is read
/// in pieces of at most [`FRAME_PIECE`] bytes instead, so the memory it
/// uses grows with the bytes that really arrive.
///
/// The caller bounds the length before it calls this function.
pub fn read_framed_body<R: Read>(reader: &mut R, len: usize) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(len.min(FRAME_PIECE));
    let mut piece = vec![0u8; FRAME_PIECE.min(len.max(1))];
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(piece.len());
        reader.read_exact(&mut piece[..take])?;
        body.extend_from_slice(&piece[..take]);
        remaining -= take;
    }
    Ok(body)
}

/// One entry of the replicated index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexSlot {
    /// Content id (the magnet hash of the torrent).
    pub magnet: [u8; crate::torrent::CONTENT_ID_LEN],
    /// Opaque identifier of the encrypted descriptor.
    pub descriptor_id: [u8; 16],
    /// Node id of the peer that serves the content.
    pub provider_node: crate::transport::NodeId,
    /// Route id under which the provider published its private route.
    pub provider_route: [u8; 32],
    /// Total size of the content in bytes.
    pub size: u64,
    /// Bit flags (reserved for future use).
    pub flags: u32,
}

/// The flag of a slot that came from an announcement of a publisher.
///
/// The catalogue of the demonstration and the announcements of publishers
/// share the index, and a client that finds both should be able to tell
/// which is which: a content of the catalogue is served by the seeder of
/// the demonstration, an announced one by the publisher that announced it.
/// The flag is a hint and not a promise; the plan of the content is what
/// the client acts on.
pub const SLOT_FLAG_ANNOUNCED: u32 = 1 << 0;

/// The flag of a slot that withdraws the content it names.
///
/// A withdrawn content is not erased from the index: the position of a slot
/// is the PIR index of it and the index is what every shard commits to, so
/// a withdrawal is another slot of the same content id, appended in the
/// order that the directory took it.  A client that resolves the content
/// finds the withdrawal and reports the content as withdrawn; a blind
/// search does not offer it any more.
pub const SLOT_FLAG_RETRACTED: u32 = 1 << 1;

impl IndexSlot {
    /// Build a slot.
    pub fn new(
        magnet: [u8; crate::torrent::CONTENT_ID_LEN],
        descriptor_id: [u8; 16],
        provider_node: crate::transport::NodeId,
        provider_route: [u8; 32],
        size: u64,
        flags: u32,
    ) -> Self {
        IndexSlot {
            magnet,
            descriptor_id,
            provider_node,
            provider_route,
            size,
            flags,
        }
    }

    /// Serialise into the fixed size wire representation.
    pub fn to_bytes(self) -> [u8; SLOT_LEN] {
        let mut raw = [0u8; SLOT_LEN];
        raw[0..64].copy_from_slice(&self.magnet);
        raw[64..80].copy_from_slice(&self.descriptor_id);
        raw[80..112].copy_from_slice(self.provider_node.as_bytes());
        raw[112..144].copy_from_slice(&self.provider_route);
        raw[144..152].copy_from_slice(&self.size.to_le_bytes());
        raw[152..156].copy_from_slice(&self.flags.to_le_bytes());
        raw
    }

    /// Parse the fixed size wire representation.
    pub fn from_bytes(raw: &[u8; SLOT_LEN]) -> Self {
        let mut magnet = [0u8; crate::torrent::CONTENT_ID_LEN];
        magnet.copy_from_slice(&raw[0..64]);
        let mut descriptor_id = [0u8; 16];
        descriptor_id.copy_from_slice(&raw[64..80]);
        let mut provider_node = [0u8; 32];
        provider_node.copy_from_slice(&raw[80..112]);
        let mut provider_route = [0u8; 32];
        provider_route.copy_from_slice(&raw[112..144]);
        let mut size_bytes = [0u8; 8];
        size_bytes.copy_from_slice(&raw[144..152]);
        let mut flag_bytes = [0u8; 4];
        flag_bytes.copy_from_slice(&raw[152..156]);
        IndexSlot {
            magnet,
            descriptor_id,
            provider_node: crate::transport::NodeId(provider_node),
            provider_route,
            size: u64::from_le_bytes(size_bytes),
            flags: u32::from_le_bytes(flag_bytes),
        }
    }
}

/// Multiply two bytes in `GF(2^8)` (AES field, `x^8 + x^4 + x^3 + x + 1`).
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// Byte wise multiplication of a slot with a `GF(2^8)` scalar.
pub fn gf256_mul_slice(scalar: u8, data: &[u8]) -> Vec<u8> {
    data.iter().map(|byte| gf256_mul(scalar, *byte)).collect()
}

/// Normalise a keyword for hashing (lower case, trimmed, collapsed spaces).
pub fn normalise_keyword(keyword: &str) -> String {
    keyword
        .trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Hash of a normalised keyword, used as the directory key.
pub fn keyword_hash(keyword: &str) -> [u8; KEYWORD_HASH_LEN] {
    let digest = sha3_512(normalise_keyword(keyword).as_bytes());
    let mut out = [0u8; KEYWORD_HASH_LEN];
    out.copy_from_slice(&digest[..KEYWORD_HASH_LEN]);
    out
}

/// The replicated index database of one shard.
///
/// A shard is not a fixed catalogue: a publisher announces the descriptor of
/// a content to the directory, the directory hands the slot of it to the
/// shards, and a shard that took the slot answers the lookup of the content
/// id afterwards.  The database therefore has two parts.
///
/// The *entries* are the slots and the keyword directory, the thing that a
/// shard grows and that [`ShardDb::publish_slot`] adds to.  They are kept
/// apart from the layout - the buckets, the positions - because the layout
/// is derived from them: it is rebuilt when a slot arrives, and every
/// derived value is a function of the entries alone.  Two shards that took
/// the same slots in the same order therefore hold the same commitments,
/// and the client checks that before it asks for anything.
#[derive(Clone, Debug, Default)]
pub struct ShardDb {
    /// The slots and the keyword directory, in the stable order that the
    /// PIR index uses.
    entries: ShardEntries,
    /// The keyword directory cut into buckets, and the position of every
    /// content id.  Every field of it is derived from `entries`.
    view: ShardView,
}

/// The raw content of a shard: the slots and the keyword directory.
///
/// The slot vector is the PIR index, so the position of a slot is the
/// position inside this vector and it never changes: a slot is appended,
/// never removed and never moved.  The keyword directory is sorted by the
/// hash of the keyword, which is what the commitment of the directory is
/// taken over.
#[derive(Clone, Debug, Default)]
pub struct ShardEntries {
    /// Slots in a stable order (the position inside this vector is the PIR index).
    pub slots: Vec<IndexSlot>,
    /// Keyword directory, sorted by keyword hash.
    pub keywords: Vec<([u8; KEYWORD_HASH_LEN], u32)>,
}

/// The layout of a shard, derived from its entries.
#[derive(Clone, Debug)]
pub struct ShardView {
    /// The keyword directory cut into buckets.
    ///
    /// The buckets are the units of the blind keyword query.  The bucket of
    /// a keyword is a public function of its hash, so a client finds the
    /// bucket of its own keyword without knowing the directory.
    buckets: Vec<Vec<([u8; KEYWORD_HASH_LEN], u32)>>,
    /// The number of buckets of the keyword directory.
    bucket_count: usize,
    /// The number of keywords that fit into one bucket.
    ///
    /// The capacity is the size of the block that the blind keyword query
    /// answers with, and it is the same for every shard of the index: it
    /// is a property of the directory, and the directory is the same for
    /// every shard.
    bucket_capacity: usize,
    /// Position of every content id in the slot vector.
    ///
    /// A content id is not a secret: it is carried by the link that a user
    /// pastes, and the client that asks for it already knows it.  The
    /// lookup therefore does not have to be blind: the shard is asked for
    /// the slot of a content id and answers with the slot itself.  The
    /// lookup reveals nothing that the client did not bring.
    content_index: HashMap<[u8; crate::torrent::CONTENT_ID_LEN], u32>,
}

impl Default for ShardView {
    fn default() -> Self {
        ShardView {
            buckets: vec![Vec::new()],
            bucket_count: 1,
            bucket_capacity: BUCKET_CAPACITY,
            content_index: HashMap::new(),
        }
    }
}

impl ShardEntries {
    /// Sort and de-duplicate the keyword directory.
    ///
    /// Two words that normalise to the same keyword have the same hash, and
    /// only one of them can be in the directory.  The order is the order of
    /// the hashes, so that every shard that holds the same keywords holds
    /// them in the same order.
    fn tidy(&mut self) {
        let limit = self.slots.len();
        // A keyword that points outside of the slot vector is broken and is
        // dropped here, so that the database stays consistent.
        self.keywords.retain(|(_, slot)| (*slot as usize) < limit);
        self.keywords.sort_by_key(|(hash, _)| *hash);
        self.keywords.dedup_by_key(|(hash, _)| *hash);
    }
}

impl ShardView {
    /// Derive the layout of a shard from its entries.
    ///
    /// This is the only place that builds a layout, so a rebuilt shard and a
    /// constructed one cannot disagree: the buckets, the capacity and the
    /// positions are a function of the slots and the keyword directory.
    fn derive(entries: &ShardEntries) -> ShardView {
        let layout = layout(&entries.keywords);
        // The position of a content id is the first slot that names it and
        // that is not withdrawn.  A content that is announced twice is still
        // one content: the first announcement wins, so that a lookup cannot
        // be answered with the second provider of a content that is already
        // known.  A withdrawal takes the position away - and a later
        // announcement of the same content takes it back, at a new position:
        // the withdrawal of one publication is not a ban of the content.
        let mut content_index: HashMap<[u8; crate::torrent::CONTENT_ID_LEN], u32> =
            HashMap::with_capacity(entries.slots.len());
        for (position, slot) in entries.slots.iter().enumerate() {
            if slot.flags & SLOT_FLAG_RETRACTED != 0 {
                content_index.remove(&slot.magnet);
            } else {
                content_index.entry(slot.magnet).or_insert(position as u32);
            }
        }
        ShardView {
            buckets: layout.buckets,
            bucket_count: layout.bucket_count,
            bucket_capacity: layout.bucket_capacity,
            content_index,
        }
    }
}

impl ShardDb {
    /// Build a database from slots and a keyword -> slot mapping.
    pub fn build(slots: Vec<IndexSlot>, keyword_map: &HashMap<String, u32>) -> Self {
        let mut entries = ShardEntries {
            keywords: keyword_map
                .iter()
                .map(|(word, slot)| (keyword_hash(word), *slot))
                .collect(),
            slots,
        };
        entries.tidy();
        let view = ShardView::derive(&entries);
        ShardDb { entries, view }
    }

    /// Build a database from entries that a caller assembled itself.
    ///
    /// The layout is derived from the entries, exactly as [`ShardDb::build`]
    /// does: there is one place that lays an index out, so a database that
    /// is assembled by hand cannot hold a layout that disagrees with its
    /// slot vector.
    pub fn from_entries(entries: ShardEntries) -> Self {
        let view = ShardView::derive(&entries);
        ShardDb { entries, view }
    }

    /// The slots of the shard.
    pub fn slots(&self) -> &[IndexSlot] {
        &self.entries.slots
    }

    /// The keyword directory of the shard.
    pub fn keywords(&self) -> &[([u8; KEYWORD_HASH_LEN], u32)] {
        &self.entries.keywords
    }

    /// Take the slot of an announced content into the index.
    ///
    /// The slot is appended: the position of a slot is the PIR index of it,
    /// and moving one would invalidate the query of every client that is in
    /// flight.  The keywords of the announcement point at the new position,
    /// and the layout is derived again, so the two commitments of the shard
    /// follow the announcement the same way on every shard.
    ///
    /// A content id that the shard already holds is **not** appended a
    /// second time.  A content is one content: two providers of it are two
    /// ways to reach the same plan, and the index names one of them.  The
    /// first announcement wins, exactly as it does in the directory.
    ///
    /// Returns the position of the slot, or `None` when the shard already
    /// held the content and nothing changed.
    pub fn publish_slot(
        &mut self,
        slot: IndexSlot,
        keywords: &[String],
    ) -> Result<Option<u32>> {
        // A content that the index resolves is held: the first announcement
        // won and a second one moves nothing.  The question is asked of the
        // view and not of the slot vector, because a withdrawal appends a
        // slot and leaves the live slot where it was - a content that was
        // withdrawn is not held any more, so announcing it again is a new
        // announcement, not a repeat of the old one.
        if self.view.content_index.contains_key(&slot.magnet) {
            return Ok(None);
        }
        if self.entries.slots.len() + 1 > MAX_SLOTS {
            return Err(Error::Protocol(format!(
                "the shard holds too many slots: the index is limited to {MAX_SLOTS}"
            )));
        }
        let position = self.entries.slots.len() as u32;
        self.entries.slots.push(slot);
        for keyword in keywords {
            let normalised = normalise_keyword(keyword);
            // A keyword that normalises to nothing is not a keyword.
            if normalised.is_empty() {
                continue;
            }
            self.entries.keywords.push((keyword_hash(&normalised), position));
        }
        self.entries.tidy();
        self.view = ShardView::derive(&self.entries);
        Ok(Some(position))
    }

    /// Append the withdrawal of a content to the index.
    ///
    /// Nothing is removed and nothing moves: the withdrawal is another slot
    /// of the same content id, with [`SLOT_FLAG_RETRACTED`] set, and the
    /// position of every live slot stays the position it had.  The
    /// withdrawal carries no keyword: a blind search that finds a withdrawn
    /// position checks the slot vector at that position and skips it, so the
    /// keyword directory of a shard keeps the length that every other shard
    /// commits to.
    ///
    /// A content that the shard does not hold, or that is withdrawn
    /// already, is left alone: the answer is `None` and nothing changed, so
    /// a repeated withdrawal does not grow the index either.
    pub fn retract_slot(
        &mut self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Option<u32>> {
        let live = self
            .view
            .content_index
            .get(content)
            .and_then(|position| self.entries.slots.get(*position as usize))
            .copied();
        let withdrawn = match live {
            Some(slot) => slot,
            None => return Ok(None),
        };
        if self.entries.slots.len() + 1 > MAX_SLOTS {
            return Err(Error::Protocol(format!(
                "the shard holds too many slots: the index is limited to {MAX_SLOTS}"
            )));
        }
        let position = self.entries.slots.len() as u32;
        self.entries.slots.push(IndexSlot {
            magnet: withdrawn.magnet,
            descriptor_id: [0u8; 16],
            provider_node: withdrawn.provider_node,
            provider_route: [0u8; 32],
            size: 0,
            flags: SLOT_FLAG_RETRACTED,
        });
        // The keywords of the withdrawn content leave the directory: a
        // title that a publisher took back must not be offered by a search
        // any more.  Every shard removes the same entries in the same pass -
        // the entries point at the position of the live slot, and that
        // position is the same on every shard - so the two shards of a pair
        // still commit to the same directory.  A content that is announced
        // again puts its keywords back.
        let live_position = self
            .entries
            .slots
            .iter()
            .position(|slot| slot.magnet == *content && slot.flags & SLOT_FLAG_RETRACTED == 0)
            .map(|position| position as u32);
        if let Some(live_position) = live_position {
            self.entries
                .keywords
                .retain(|(_, slot)| *slot != live_position);
        }
        self.view = ShardView::derive(&self.entries);
        Ok(Some(position))
    }

    /// The slot of a content id, if the index knows the content.
    ///
    /// The lookup is not blind on purpose: the content id comes from the
    /// link that the client pasted, so the shard learns nothing that the
    /// client did not already carry.  What the lookup does not do is
    /// reveal *which* content a client is interested in beyond the ids it
    /// asks for one by one - and a client that asks for a keyword still
    /// does so blindly.
    pub fn slot_of_content(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<&IndexSlot> {
        self.view
            .content_index
            .get(content)
            .and_then(|position| self.entries.slots.get(*position as usize))
    }

    /// The answer of a content lookup.
    ///
    /// The slot of the content, the marker of its withdrawal, or nothing.
    /// Every reader of the index answers with this, so the local path, the
    /// path over a route and the path over a socket cannot disagree.
    pub fn lookup_answer(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Vec<u8> {
        match self.slot_of_content(content) {
            Some(slot) => slot.to_bytes().to_vec(),
            None => match self.withdrawal_of(content) {
                Some(position) => withdrawn_answer(position),
                None => Vec::new(),
            },
        }
    }

    /// The position of the withdrawal of a content, if the index has one.
    ///
    /// The withdrawal is the last slot that names the content and carries
    /// the flag.  A content that is announced again after a withdrawal is
    /// live again: the live announcement is what the lookup answers with.
    pub fn withdrawal_of(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<u32> {
        if self.view.content_index.contains_key(content) {
            return None;
        }
        self.entries
            .slots
            .iter()
            .rposition(|slot| slot.magnet == *content && slot.flags & SLOT_FLAG_RETRACTED != 0)
            .map(|position| position as u32)
    }

    /// Number of contents that the index can resolve by their id.
    pub fn content_count(&self) -> usize {
        self.view.content_index.len()
    }

    /// Number of slots.
    pub fn slot_count(&self) -> usize {
        self.entries.slots.len()
    }

    /// Number of keywords in the directory.
    pub fn keyword_count(&self) -> usize {
        self.entries.keywords.len()
    }

    /// The number of buckets of the keyword directory.
    ///
    /// The number is public: it is the length of the blind keyword query
    /// and it says nothing about the keywords themselves.
    pub fn bucket_count(&self) -> usize {
        self.view.bucket_count
    }

    /// The number of keywords that fit into one bucket.
    ///
    /// The number is public: it is the size of the block that the blind
    /// keyword query answers with, and it says nothing about the keywords
    /// themselves.
    pub fn bucket_capacity(&self) -> usize {
        self.view.bucket_capacity
    }

    /// The block of one bucket of the keyword directory.
    ///
    /// A client that reads a shard directly needs the block to check that
    /// the answer of a blind query is a mixture of the buckets and not the
    /// block itself.
    pub fn bucket_block_at(&self, bucket: usize) -> Option<Vec<u8>> {
        self.view
            .buckets
            .get(bucket)
            .map(|entries| bucket_block(entries, self.view.bucket_capacity))
    }

    /// The bucket of a keyword hash.
    pub fn bucket_of(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> usize {
        bucket_of(hash, self.view.bucket_count)
    }

    /// Answer a PIR query (see the module documentation for the construction).
    pub fn answer(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        if scalars.len() != self.entries.slots.len() {
            return Err(Error::InvalidArgument(format!(
                "pir query length {} does not match index size {}",
                scalars.len(),
                self.entries.slots.len()
            )));
        }
        let mut accumulator = vec![0u8; SLOT_LEN];
        for (slot, scalar) in self.entries.slots.iter().zip(scalars.iter()) {
            if *scalar == 0 {
                continue;
            }
            let scaled = gf256_mul_slice(*scalar, &slot.to_bytes());
            for (acc, byte) in accumulator.iter_mut().zip(scaled.iter()) {
                *acc ^= *byte;
            }
        }
        Ok(accumulator)
    }

    /// Answer a blind keyword query (see the module documentation).
    ///
    /// The answer is the fixed size block of one bucket: the hashes of the
    /// keywords of the bucket and the positions of their slots.
    pub fn answer_buckets(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        if scalars.len() != self.view.buckets.len() {
            return Err(Error::InvalidArgument(format!(
                "keyword query length {} does not match the number of buckets {}",
                scalars.len(),
                self.view.buckets.len()
            )));
        }
        let mut accumulator = vec![0u8; self.view.bucket_capacity * KEYWORD_ENTRY_LEN];
        for (bucket, scalar) in self.view.buckets.iter().zip(scalars.iter()) {
            if *scalar == 0 {
                continue;
            }
            let scaled = gf256_mul_slice(*scalar, &bucket_block(bucket, self.view.bucket_capacity));
            for (acc, byte) in accumulator.iter_mut().zip(scaled.iter()) {
                *acc ^= *byte;
            }
        }
        Ok(accumulator)
    }

    /// The commitment of the slot vector.
    ///
    /// The digest is taken over the slots in the order of the vector, and
    /// the order is part of the query: the blind query carries one scalar
    /// per position, so two shards that hold the same slots in another
    /// order answer for other contents.
    ///
    /// The commitment reveals nothing about the slots: it is a digest of
    /// them, and a client that wants the content of a slot asks for it
    /// with a blind query.  It lets the client see that the shards hold
    /// the same index before it asks for anything.
    pub fn slot_digest(&self) -> [u8; SLOT_DIGEST_LEN] {
        let mut buffer = Vec::with_capacity(self.entries.slots.len() * SLOT_LEN);
        for slot in &self.entries.slots {
            buffer.extend_from_slice(&slot.to_bytes());
        }
        let digest = sha3_512(&buffer);
        let mut out = [0u8; SLOT_DIGEST_LEN];
        out.copy_from_slice(&digest[..SLOT_DIGEST_LEN]);
        out
    }

    /// The commitment of the keyword directory.
    ///
    /// The digest is taken over the directory in the order of the hashes.
    /// It reveals nothing about the keywords: it is a digest of them, and
    /// the directory itself is never handed out.  It lets the client see
    /// that the shards hold the same directory before it asks for
    /// anything.
    pub fn directory_digest(&self) -> [u8; SLOT_DIGEST_LEN] {
        let mut buffer = Vec::with_capacity(self.entries.keywords.len() * KEYWORD_ENTRY_LEN);
        for (hash, slot) in &self.entries.keywords {
            buffer.extend_from_slice(hash);
            buffer.extend_from_slice(&slot.to_le_bytes());
        }
        let digest = sha3_512(&buffer);
        let mut out = [0u8; SLOT_DIGEST_LEN];
        out.copy_from_slice(&digest[..SLOT_DIGEST_LEN]);
        out
    }
}

/// The bucket of a keyword hash.
///
/// The bucket is a public function of the hash: the client computes it
/// without knowing the directory, and every shard of the index computes
/// the same one.  The hash of a keyword is a truncated digest, so it is
/// spread over the buckets evenly.
pub fn bucket_of(hash: &[u8; KEYWORD_HASH_LEN], bucket_count: usize) -> usize {
    if bucket_count <= 1 {
        return 0;
    }
    let mut wide = [0u8; 16];
    wide.copy_from_slice(&hash[..]);
    let value = u128::from_le_bytes(wide);
    (value % bucket_count as u128) as usize
}

/// The layout of a keyword directory.
///
/// The layout is the number of buckets, the capacity of a bucket and the
/// buckets themselves.  It depends on the directory alone, so every shard
/// of the same index lays it out in the same way.
struct DirectoryLayout {
    bucket_count: usize,
    bucket_capacity: usize,
    buckets: Vec<Vec<([u8; KEYWORD_HASH_LEN], u32)>>,
}

/// Lay a keyword directory out in buckets.
///
/// The directory is spread over twice as many buckets as it has keywords,
/// so that a bucket holds a few keywords at most.  A bucket that holds
/// more than [`BUCKET_CAPACITY`] keywords does not fit into the block of
/// the blind query, so the number of buckets is doubled until every bucket
/// fits.  When even the largest number of buckets is not enough, the
/// capacity grows instead: a keyword is never lost, and the capacity is
/// announced to the client, which knows the size of the block from it.
fn layout(keywords: &[([u8; KEYWORD_HASH_LEN], u32)]) -> DirectoryLayout {
    if keywords.is_empty() {
        return DirectoryLayout {
            bucket_count: 1,
            bucket_capacity: BUCKET_CAPACITY,
            buckets: vec![Vec::new()],
        };
    }
    let mut bucket_count = keywords.len().saturating_mul(2).clamp(1, MAX_BUCKETS);
    loop {
        let buckets = build_buckets(keywords, bucket_count);
        let largest = buckets.iter().map(|bucket| bucket.len()).max().unwrap_or(0);
        if largest <= BUCKET_CAPACITY || bucket_count >= MAX_BUCKETS {
            return DirectoryLayout {
                bucket_count,
                bucket_capacity: largest.max(BUCKET_CAPACITY),
                buckets,
            };
        }
        bucket_count = bucket_count.saturating_mul(2).min(MAX_BUCKETS);
    }
}

/// Cut the keyword directory into buckets.
///
/// The entries of a bucket keep the order of the directory, so that every
/// shard of the same index cuts the directory in the same way.
fn build_buckets(
    keywords: &[([u8; KEYWORD_HASH_LEN], u32)],
    bucket_count: usize,
) -> Vec<Vec<([u8; KEYWORD_HASH_LEN], u32)>> {
    let mut buckets: Vec<Vec<([u8; KEYWORD_HASH_LEN], u32)>> = vec![Vec::new(); bucket_count];
    for entry in keywords {
        buckets[bucket_of(&entry.0, bucket_count)].push(*entry);
    }
    buckets
}

/// The fixed size block of a bucket.
///
/// The block holds the hashes of the keywords of the bucket and the
/// positions of their slots, and it is padded with zeros when the bucket
/// is not full.  The size of the block does not depend on the keyword that
/// is looked for: that is what makes the blind query of the directory
/// possible.
fn bucket_block(bucket: &[([u8; KEYWORD_HASH_LEN], u32)], capacity: usize) -> Vec<u8> {
    let mut block = Vec::with_capacity(capacity * KEYWORD_ENTRY_LEN);
    for (hash, slot) in bucket {
        block.extend_from_slice(hash);
        block.extend_from_slice(&slot.to_le_bytes());
    }
    block.resize(capacity * KEYWORD_ENTRY_LEN, 0);
    block
}

/// The public parameters of the keyword directory of a shard.
///
/// The three numbers say nothing about the keywords themselves: the first
/// one is the length of the blind keyword query, the second one is the
/// size of the block that the query answers with, and the third one is the
/// size of the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexParameters {
    /// The number of buckets of the keyword directory.
    pub bucket_count: usize,
    /// The number of keywords that fit into one bucket.
    pub bucket_capacity: usize,
    /// The number of keywords in the keyword directory.
    pub keyword_count: usize,
}

/// Transport used to talk to an index shard.
pub trait PirBackend: Send + Sync {
    /// Number of slots in the shard.
    fn slot_count(&self) -> Result<usize>;
    /// Perform a blinded query and return the raw answer.
    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>>;
    /// The commitment of the slot vector of the shard.
    ///
    /// Two shards that hold the same index have the same commitment.  The
    /// client compares the commitments when it starts, so that a shard
    /// that drifted is named before it is asked for anything.
    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]>;
    /// The public parameters of the keyword directory of the shard.
    ///
    /// The client compares them when it starts, so that a shard that holds
    /// another layout of the directory is named before it asks for
    /// anything.
    fn index_parameters(&self) -> Result<IndexParameters>;
    /// The commitment of the keyword directory of the shard.
    ///
    /// Two shards that hold the same index have the same commitment.  The
    /// client compares the commitments when it starts, so that a shard
    /// that drifted is named before it is asked for anything.  The
    /// commitment replaces the comparison of the directories themselves:
    /// the directory is never handed out.
    fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]>;
    /// Perform a blinded keyword query and return the raw answer.
    ///
    /// The answer is the fixed size block of one bucket of the keyword
    /// directory of the shard.
    fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>>;
    /// Look a content id up and return its slot.
    ///
    /// The lookup is not blind, and it does not have to be: a content id
    /// is carried by the link that a client pasted, so the shard learns
    /// nothing that the client did not bring.  An empty answer means that
    /// the index does not know the content; the answer of a content that was
    /// withdrawn is the marker of the withdrawal (see [`WITHDRAWN_ANSWER`]),
    /// so the two are told apart.
    fn content_lookup(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN])
        -> Result<Vec<u8>>;

    /// Announce a slot to the shard; see [`OP_ANNOUNCE_SLOT`].
    ///
    /// `body` is the payload built by [`announce_slot_payload`] and
    /// `keywords` travels in it.  The answer is the position of the slot,
    /// or `None` when the shard already held the content.  A content whose
    /// publication was withdrawn is not held: a later announcement of the
    /// same content takes it back into the index at a new position.
    ///
    /// The default refuses: a backend that cannot write has to say so, and
    /// a publisher learns it before a client looks for a content that was
    /// never indexed.
    fn announce_slot(&self, _body: &[u8]) -> Result<Option<u32>> {
        Err(Error::Unsupported(
            "this index shard cannot take an announcement".into(),
        ))
    }

    /// Withdraw a content from the index of the shard.
    ///
    /// The payload is the one of [`OP_RETRACT_SLOT`].  The default refuses,
    /// like the announcement: a backend that cannot write has to say so, so
    /// that a publisher learns that its publication is still indexed
    /// instead of believing in a withdrawal that never happened.
    fn retract_slot(&self, _body: &[u8]) -> Result<Option<u32>> {
        Err(Error::Unsupported(
            "this index shard cannot take a withdrawal".into(),
        ))
    }

    /// Whether the shard answers the lookup of a content id.
    ///
    /// A backend of the first protocol version does not know the
    /// operation, and a client that asks it anyway would turn a missing
    /// feature into a protocol error.  The default is `false`: a backend
    /// has to say that it can answer.
    fn supports_content_lookup(&self) -> bool {
        false
    }
    /// The identity of the operator the backend reaches, when the backend
    /// can prove it.
    ///
    /// The split PIR protects a query only if its two halves go to two
    /// independent operators.  A backend that knows which operator it
    /// reaches names it here, so that the client can refuse a
    /// configuration whose two halves provably reach the same operator.
    ///
    /// The identity is only ever compared for equality; it is not parsed,
    /// and it is never sent anywhere.  It is **canonical**: two backends
    /// that reach the same operator have to return the same value, and
    /// nothing else is deduced.  An implementation that cannot produce a
    /// canonical identity must return `None` rather than a value that
    /// merely looks distinct, because two different values are treated as
    /// two operators.  The helpers [`operator_address`],
    /// [`operator_host`] and [`operator_host_candidates`] exist so that
    /// the implementations agree on the same spelling.
    fn operator_identity(&self) -> Option<String> {
        None
    }

    /// The literal endpoints that the backend is known to stand for.
    ///
    /// This is the fallback for a backend whose identity is unknown: a
    /// direct shard that connects to a name does not know the canonical
    /// identity of the name, but it may know which literal endpoints the
    /// name is known to be.  The default is empty: nothing is known, and
    /// nothing is deduced.
    fn operator_candidates(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The canonical identity of a direct endpoint.
///
/// A direct shard knows the address it connects to.  The spelling of an
/// address is not canonical on its own: a name and the address it
/// resolves to, an IPv4 address and its IPv4-mapped IPv6 form, and a port
/// that is written with different case all describe one endpoint.  The
/// identity is therefore taken from the parsed address and its port.
///
/// `None` means that the identity is not known: a port is missing, or the
/// host is a name that only the system resolver can turn into an address.
/// A caller that gets `None` has to use [`operator_host_candidates`].
pub fn operator_address(address: &str) -> Option<String> {
    let socket = address.parse::<std::net::SocketAddr>().ok();
    let (ip, port) = match socket {
        Some(socket) => (socket.ip(), socket.port()),
        None => {
            let (host, port) = split_host_port(address)?;
            if host.is_empty() {
                return None;
            }
            (host.parse::<std::net::IpAddr>().ok()?, port)
        }
    };
    Some(operator_address_of(&ip, port))
}


/// A literal spelling that two backends are both known to stand for.
///
/// This is the fallback for a backend whose operator identity is not
/// known, because its address is a name: the candidates of both sides are
/// compared, and an overlap is an endpoint that both of them provably
/// reach.  An overlap is only ever produced by a literal address, so a
/// wrong verdict needs two names that stand for the same endpoint.
fn shared_operator_candidate(
    one: &dyn PirBackend,
    another: &dyn PirBackend,
) -> Option<String> {
    let mut left = one.operator_candidates();
    left.sort();
    let mut right = another.operator_candidates();
    right.sort();
    left.into_iter().find(|candidate| right.contains(candidate))
}

/// Split `host:port` without resolving anything.
///
/// A bracketed IPv6 address keeps its brackets off, and a port that is
/// missing or malformed means that the endpoint is not known.
fn split_host_port(address: &str) -> Option<(String, u16)> {
    let address = address.trim();
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        // [::1]:80
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?;
        (host.to_string(), port)
    } else {
        let colon = address.rfind(':')?;
        (address[..colon].to_string(), &address[colon + 1..])
    };
    let port = port.parse::<u16>().ok()?;
    Some((host, port))
}

/// The canonical identity of a parsed address and port.
///
/// An IPv4-mapped IPv6 address (`::ffff:127.0.0.1`) names the same
/// endpoint as the IPv4 address itself, and IPv6 has more than one
/// spelling of the same address: both are folded into one text.
fn operator_address_of(ip: &std::net::IpAddr, port: u16) -> String {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(*v6),
        },
        other => *other,
    };
    // The parsed form is the canonical text of an address: the parser
    // rejects the alternative spellings of an IPv6 address, and the
    // display form of the value that comes back is unique.  An IPv6
    // address is written in brackets, so that an address that ends in a
    // word that looks like a port cannot be confused with one.
    let socket = std::net::SocketAddr::new(ip, port);
    format!("direct://{socket}")
}

/// The identity of a direct endpoint whose host is a name.
///
/// A name is not an identity: `localhost:80` and `127.0.0.1:80` reach the
/// same operator.  The candidates are the literal spellings that the name
/// is known to stand for, without asking a resolver - the loopback names,
/// the wildcard and the mapped forms of an address.  Two backends share a
/// candidate exactly when they can be proved to reach the same endpoint.
/// A name that stands for nothing provable yields an empty list, and then
/// nothing is deduced.
pub fn operator_host_candidates(address: &str) -> Vec<String> {
    let (host, port) = match split_host_port(address) {
        Some(parts) => parts,
        None => return Vec::new(),
    };
    let folded = host.trim().to_ascii_lowercase();
    let folded = folded.trim_end_matches('.').to_string();
    let mut spells: Vec<String> = Vec::new();
    let loopback = [
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    ]
    .contains(&folded.as_str());
    if loopback {
        spells.push("127.0.0.1".to_string());
        spells.push("::1".to_string());
    }
    if folded.is_empty() {
        // An empty host is the wildcard of either family: it does not
        // name one endpoint, so nothing is deduced from it.
        return Vec::new();
    }
    if let Ok(ip) = folded.parse::<std::net::IpAddr>() {
        spells.push(ip.to_string());
    }
    let mut identities: Vec<String> = spells
        .into_iter()
        .filter_map(|spell| spell.parse::<std::net::IpAddr>().ok())
        .map(|ip| operator_address_of(&ip, port))
        .collect();
    identities.sort();
    identities.dedup();
    identities
}

/// An in-process shard, used by the loopback overlay and by the tests.
pub struct InProcessShard {
    db: Arc<ShardDb>,
}

impl InProcessShard {
    /// Wrap a database.
    pub fn new(db: Arc<ShardDb>) -> Self {
        InProcessShard { db }
    }
}

impl PirBackend for InProcessShard {
    fn operator_identity(&self) -> Option<String> {
        // Two handles of the same database are the same operator.  The
        // address of the allocation identifies it inside this process; the
        // identity is never sent anywhere.
        Some(format!("in-process:{:p}", Arc::as_ptr(&self.db)))
    }

    fn slot_count(&self) -> Result<usize> {
        Ok(self.db.slot_count())
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.db.answer(scalars)
    }

    fn content_lookup(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Vec<u8>> {
        Ok(self.db.lookup_answer(content))
    }

    fn supports_content_lookup(&self) -> bool {
        true
    }

    fn retract_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        let _ = body;
        Err(Error::Unsupported(
            "the in-process shard is a read-only view of an index; a node that takes \
             withdrawals serves them through its handler"
                .into(),
        ))
    }

    fn announce_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        // A shard reads an index; only the handler of a live shard grows
        // one.  An in-process handle is the read-only view of a database
        // that a test built, and an announcement that it silently dropped
        // would leave a publisher believing in an index that never took the
        // content.  It is refused by name instead.
        let _ = body;
        Err(Error::Unsupported(
            "the in-process shard is a read-only view of an index; a node that takes \
             announcements serves them through its handler"
                .into(),
        ))
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        Ok(self.db.slot_digest())
    }

    fn index_parameters(&self) -> Result<IndexParameters> {
        Ok(IndexParameters {
            bucket_count: self.db.bucket_count(),
            bucket_capacity: self.db.bucket_capacity(),
            keyword_count: self.db.keyword_count(),
        })
    }

    fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        Ok(self.db.directory_digest())
    }

    fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.db.answer_buckets(scalars)
    }
}

/// A shard reached over direct TCP, not an anonymous transport.
///
/// The shard sees the connection's source IP and hostnames may be resolved
/// locally. Split PIR protects the keyword only under its assumptions,
/// including independent, non-colluding operators. The default constructor
/// denies all operations; opting in explicitly permits this disclosure.
pub struct TcpShard {
    address: String,
    timeout: Duration,
    allow_direct_ip_exposure: bool,
}

impl TcpShard {
    /// Create a TCP shard client that refuses requests by default.
    ///
    /// Neither construction nor a refused request resolves the hostname or
    /// opens a socket. Use [`Self::new_allowing_direct_ip_exposure`] only if
    /// direct connections and their privacy consequences are acceptable.
    pub fn new(address: impl Into<String>) -> Self {
        TcpShard {
            address: address.into(),
            timeout: Duration::from_secs(10),
            allow_direct_ip_exposure: false,
        }
    }

    /// Allow direct TCP connections that expose the connection's source IP.
    ///
    /// Hostnames may be resolved locally. This is not an anonymous mode or
    /// a VPN/proxy guarantee. Other network paths are unaffected.
    pub fn new_allowing_direct_ip_exposure(address: impl Into<String>) -> Self {
        TcpShard {
            address: address.into(),
            timeout: Duration::from_secs(10),
            allow_direct_ip_exposure: true,
        }
    }

    fn request(&self, opcode: u8, payload: &[u8]) -> Result<Vec<u8>> {
        // Check before TcpStream::connect, which can resolve a hostname as
        // well as open a connection. All PirBackend methods pass here.
        if !self.allow_direct_ip_exposure {
            return Err(Error::Unsupported(
                "direct TCP search exposes the connection's source IP and may resolve hostnames locally; use TcpShard::new_allowing_direct_ip_exposure only if you accept this risk".into(),
            ));
        }
        let mut stream = TcpStream::connect(&self.address)
            .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("shard {}: {e}", self.address))))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let mut header = Vec::with_capacity(9);
        header.extend_from_slice(SHARD_MAGIC);
        header.push(opcode);
        header.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        stream.write_all(&header)?;
        stream.write_all(payload)?;
        stream.flush()?;

        let mut response_header = [0u8; 9];
        stream.read_exact(&mut response_header)?;
        if &response_header[0..4] != SHARD_MAGIC {
            return Err(Error::Protocol("shard answered with a foreign magic".into()));
        }
        // The answer names the operation it belongs to.  A shard that
        // answers a blind query with the slot count would be read as an
        // answer of the query, so the opcode is checked.
        if response_header[4] != opcode {
            return Err(Error::Protocol(format!(
                "shard answered the operation 0x{:02x} with the operation 0x{:02x}",
                opcode, response_header[4]
            )));
        }
        let len = u32::from_le_bytes([
            response_header[5],
            response_header[6],
            response_header[7],
            response_header[8],
        ]) as usize;
        if len > 16 * 1024 * 1024 {
            return Err(Error::Protocol("shard response too large".into()));
        }
        // The body is read in pieces: the length comes from the shard, a
        // shard that announces a huge body and sends nothing must not
        // make the client hold that memory.
        let body = read_framed_body(&mut stream, len)?;
        Ok(body)
    }
}

impl PirBackend for TcpShard {
    fn operator_identity(&self) -> Option<String> {
        // The address is what the shard connects to.  Only a parsed
        // address is a canonical identity: `127.0.0.1:80` and
        // `[::ffff:127.0.0.1]:80` reach the same endpoint, and so does a
        // loopback name.  A name that is not a literal yields no identity
        // here; the collision check falls back to the candidates of the
        // name.
        operator_address(&self.address)
    }

    fn operator_candidates(&self) -> Vec<String> {
        // The same spelling rules as the identity: for a literal address
        // this is the identity itself, for a name it is the literal
        // endpoints the name is known to stand for.
        operator_host_candidates(&self.address)
    }

    fn slot_count(&self) -> Result<usize> {
        let raw = self.request(OP_SLOT_COUNT, &[])?;
        if raw.len() != 4 {
            return Err(Error::Protocol("shard returned a malformed slot count".into()));
        }
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize)
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.request(OP_BLIND_SLOT_QUERY, scalars)
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        let raw = self.request(OP_SLOT_COMMITMENT, &[])?;
        if raw.len() != SLOT_DIGEST_LEN {
            return Err(Error::Protocol(
                "the shard returned a malformed slot commitment".into(),
            ));
        }
        let mut digest = [0u8; SLOT_DIGEST_LEN];
        digest.copy_from_slice(&raw);
        Ok(digest)
    }

    fn index_parameters(&self) -> Result<IndexParameters> {
        let raw = self.request(OP_INDEX_PARAMETERS, &[])?;
        if raw.len() != 12 {
            return Err(Error::Protocol(
                "the shard returned malformed index parameters".into(),
            ));
        }
        Ok(IndexParameters {
            bucket_count: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize,
            bucket_capacity: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize,
            keyword_count: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize,
        })
    }

    fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        let raw = self.request(OP_DIRECTORY_COMMITMENT, &[])?;
        if raw.len() != SLOT_DIGEST_LEN {
            return Err(Error::Protocol(
                "the shard returned a malformed directory commitment".into(),
            ));
        }
        let mut digest = [0u8; SLOT_DIGEST_LEN];
        digest.copy_from_slice(&raw);
        Ok(digest)
    }

    fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.request(OP_BLIND_KEYWORD_QUERY, scalars)
    }

    fn content_lookup(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Vec<u8>> {
        self.request(OP_CONTENT_LOOKUP, content)
    }

    fn supports_content_lookup(&self) -> bool {
        true
    }
}

/// The handler of a shard that is reached through the overlay.
///
/// The handler holds the database of the shard and answers the operations
/// of the protocol.  The catalogue is never handed out: the handler only
/// ever answers with the block of one bucket, with a commitment of the
/// index or with one of the public parameters of it.  An operation that
/// the protocol does not know is refused with a reason.
pub struct ShardHandler {
    /// The index of the operator.  A read takes the read side of the lock,
    /// an announcement takes the write side: a query is answered against
    /// one index, never against an index that is being extended.
    pub db: RwLock<ShardDb>,
}

impl ShardHandler {
    /// Wrap a database that the caller shares with other shards.
    ///
    /// The database is cloned out of the handle: a shard owns the copy that
    /// it serves, and it appends to it when a publisher announces a
    /// content.  A shard that shared one catalogue with the next shard of
    /// the same process would grow both of them, and the two operators of
    /// the split PIR have to hold two indexes of their own.  The
    /// announcement of the directory is what makes them agree again, not a
    /// shared allocation.
    pub fn new(db: Arc<ShardDb>) -> Self {
        ShardHandler::from_db((*db).clone())
    }

    /// Wrap a database that the caller hands over by value.
    pub fn from_db(db: ShardDb) -> Self {
        ShardHandler {
            db: RwLock::new(db),
        }
    }


    /// The database of this shard, for a caller that reads it directly.
    pub fn db(&self) -> std::sync::RwLockReadGuard<'_, ShardDb> {
        crate::guard::read(&self.db)
    }

    /// The commitment of the index of this shard.
    pub fn slot_digest(&self) -> [u8; SLOT_DIGEST_LEN] {
        crate::guard::read(&self.db).slot_digest()
    }

    /// The number of slots of this shard.
    pub fn slot_count(&self) -> usize {
        crate::guard::read(&self.db).slot_count()
    }

    /// The number of buckets of the keyword directory of this shard.
    pub fn bucket_count(&self) -> usize {
        crate::guard::read(&self.db).bucket_count()
    }

    /// The number of keywords that fit into one bucket.
    pub fn bucket_capacity(&self) -> usize {
        crate::guard::read(&self.db).bucket_capacity()
    }

    /// The number of keywords of the directory of this shard.
    pub fn keyword_count(&self) -> usize {
        crate::guard::read(&self.db).keyword_count()
    }

    /// The commitment of the keyword directory of this shard.
    pub fn directory_digest(&self) -> [u8; SLOT_DIGEST_LEN] {
        crate::guard::read(&self.db).directory_digest()
    }

    /// Take the slot and the keywords of an announcement into the index.
    pub fn announce(
        &self,
        slot: IndexSlot,
        keywords: &[String],
    ) -> Result<Option<u32>> {
        crate::guard::write(&self.db).publish_slot(slot, keywords)
    }

    /// Take the withdrawal of a content into the index.
    ///
    /// The answer is the position of the withdrawal slot, or `None` when the
    /// content was not live: a shard that is asked twice does not grow, and a
    /// directory that repeats a withdrawal gets the same index.
    pub fn retract(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Result<Option<u32>> {
        crate::guard::write(&self.db).retract_slot(content)
    }

    /// Decode and take the payload of [`OP_ANNOUNCE_SLOT`].
    fn announce_payload(&self, payload: &[u8]) -> Result<Option<u32>> {
        let (slot, keywords) = decode_announce_slot(payload)?;
        self.announce(slot, &keywords)
    }

    /// Answer one operation of the protocol.
    fn answer(&self, kind: u8, scalars: &[u8]) -> Result<Vec<u8>> {
        match kind {
            OP_SLOT_COUNT => {
                if !scalars.is_empty() {
                    return Err(Error::Protocol(
                        "the number of slots does not take a payload".into(),
                    ));
                }
                Ok((crate::guard::read(&self.db).slot_count() as u32).to_le_bytes().to_vec())
            }
            OP_BLIND_SLOT_QUERY => crate::guard::read(&self.db).answer(scalars),
            OP_SLOT_COMMITMENT => {
                if !scalars.is_empty() {
                    return Err(Error::Protocol(
                        "the commitment of the slots does not take a payload".into(),
                    ));
                }
                let digest = crate::guard::read(&self.db).slot_digest();
                Ok(digest.to_vec())
            }
            OP_INDEX_PARAMETERS => {
                if !scalars.is_empty() {
                    return Err(Error::Protocol(
                        "the parameters of the index do not take a payload".into(),
                    ));
                }
                let db = crate::guard::read(&self.db);
                let mut body = Vec::with_capacity(12);
                body.extend_from_slice(&(db.bucket_count() as u32).to_le_bytes());
                body.extend_from_slice(&(db.bucket_capacity() as u32).to_le_bytes());
                body.extend_from_slice(&(db.keyword_count() as u32).to_le_bytes());
                Ok(body)
            }
            OP_DIRECTORY_COMMITMENT => {
                if !scalars.is_empty() {
                    return Err(Error::Protocol(
                        "the commitment of the directory does not take a payload".into(),
                    ));
                }
                let digest = crate::guard::read(&self.db).directory_digest();
                Ok(digest.to_vec())
            }
            OP_BLIND_KEYWORD_QUERY => crate::guard::read(&self.db).answer_buckets(scalars),
            OP_CONTENT_LOOKUP => {
                if scalars.len() != crate::torrent::CONTENT_ID_LEN {
                    return Err(Error::Protocol(format!(
                        "a content lookup carries {} bytes, it has to carry {}",
                        scalars.len(),
                        crate::torrent::CONTENT_ID_LEN
                    )));
                }
                let mut content = [0u8; crate::torrent::CONTENT_ID_LEN];
                content.copy_from_slice(scalars);
                // A content that the index does not know is not an error of
                // the protocol: the answer says that there is nothing to
                // resolve.  A content that was withdrawn is another answer.
                Ok(crate::guard::read(&self.db).lookup_answer(&content))
            }
            OP_ANNOUNCE_SLOT => {
                // An announcement is the write side of a lookup: it is the
                // order that a publisher announced in, and the answer says
                // where the slot landed.
                match self.announce_payload(scalars)? {
                    Some(position) => Ok(position.to_le_bytes().to_vec()),
                    // The shard already holds the content: the first
                    // announcement won and nothing moved.
                    None => Ok(Vec::new()),
                }
            }
            OP_RETRACT_SLOT => {
                // A withdrawal appends a slot of the same content id: the
                // answer says where it landed, and nothing moved.
                let content = decode_retract_slot(scalars)?;
                match crate::guard::write(&self.db).retract_slot(&content)? {
                    Some(position) => Ok(position.to_le_bytes().to_vec()),
                    // The shard holds no live slot of the content: there is
                    // nothing to withdraw.
                    None => Ok(Vec::new()),
                }
            }
            other => Err(Error::Unsupported(format!(
                "the shard does not know the operation 0x{other:02x}"
            ))),
        }
    }
}

impl PirBackend for ShardHandler {
    fn retract_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        // The directory hands a withdrawal over this call, the same payload
        // that travels as `OP_RETRACT_SLOT`: the local path and the path
        // over the wire cannot disagree.
        let content = decode_retract_slot(body)?;
        crate::guard::write(&self.db).retract_slot(&content)
    }

    fn announce_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        // The directory is a local writer of the shards that it runs or
        // that it reaches over their routes, and it hands the slot over
        // this call.  The payload is the one of `OP_ANNOUNCE_SLOT`, so the
        // local path and the path over the wire cannot disagree.
        self.announce_payload(body)
    }

    fn slot_count(&self) -> Result<usize> {
        Ok(ShardHandler::slot_count(self))
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        crate::guard::read(&self.db).answer(scalars)
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        Ok(ShardHandler::slot_digest(self))
    }

    fn index_parameters(&self) -> Result<IndexParameters> {
        let db = crate::guard::read(&self.db);
        Ok(IndexParameters {
            bucket_count: db.bucket_count(),
            bucket_capacity: db.bucket_capacity(),
            keyword_count: db.keyword_count(),
        })
    }

    fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        Ok(crate::guard::read(&self.db).directory_digest())
    }

    fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        crate::guard::read(&self.db).answer_buckets(scalars)
    }

    fn content_lookup(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Vec<u8>> {
        // The lookup that travels over a route answers like the local one:
        // a withdrawn content is told apart from an unknown one.
        Ok(crate::guard::read(&self.db).lookup_answer(content))
    }

    fn supports_content_lookup(&self) -> bool {
        true
    }

    fn operator_identity(&self) -> Option<String> {
        // The handler is the shard inside this process: its address is the
        // identity of the operator, the way an in-process shard names it.
        Some(format!("in-process:{:p}", self as *const ShardHandler))
    }
}

impl RequestHandler for ShardHandler {
    fn handle(
        &self,
        _node: &Node,
        _session_key: &[u8; 32],
        payload: &RequestPayload,
        _budget: usize,
    ) -> Result<ResponsePayload> {
        match payload {
            RequestPayload::BlindQuery { kind, scalars } => {
                let answer = self.answer(*kind, scalars)?;
                Ok(ResponsePayload::BlindAnswer { answer })
            }
            other => Err(Error::Unsupported(format!(
                "the shard does not handle {other:?}"
            ))),
        }
    }
}

/// A shard that is reached through the private overlay.
///
/// The blind query travels inside the tunnel of the overlay, the way the
/// chunks of a content travel: the immediate source is a relay, but the
/// **collection of a reply box** - the exchange that asks a relay for the
/// letter of the answer - is a request of its own, and it reveals the
/// identity and the advertised address of the client to the relays of the
/// box that the client picked.  What the answering shard reads is the box:
/// a rendezvous and not the sender (item 1.10).
///
/// The shard is reached over a **private route** that the operator
/// published in the directory.  A route is needed: a query that went
/// straight to the operator would tell it the address of the client.
pub struct OverlayShard {
    /// The node of the client.
    node: Arc<Node>,
    /// The node of the operator of the shard.
    target: NodeInfo,
    /// The private route of the operator.
    route: std::sync::Mutex<Option<PrivateRoute>>,
}

impl OverlayShard {
    /// Create a shard that is reached through the overlay.
    ///
    /// The private route of the operator is installed with
    /// [`OverlayShard::set_route`]: without a route the shard cannot be
    /// reached without handing the address of the client to the operator.
    pub fn new(node: Arc<Node>, target: NodeInfo) -> Self {
        OverlayShard {
            node,
            target,
            route: std::sync::Mutex::new(None),
        }
    }

    /// Install the private route of the operator.
    pub fn set_route(&self, route: PrivateRoute) {
        *crate::guard::lock(&self.route) = Some(route);
    }

    /// The private route of the operator.
    pub fn route(&self) -> Result<PrivateRoute> {
        let route = crate::guard::lock(&self.route).clone();
        route.ok_or_else(|| Error::InvalidArgument("the shard has no private route".into()))
    }

    /// Fetch the private route of the operator again.
    ///
    /// A route that is not usable any more - a relay that is gone, a
    /// route that the directory does not hand out any more - is replaced
    /// by a fresh one.
    pub fn refresh_route(&self) -> Result<PrivateRoute> {
        let current = self.route()?;
        let route = self.node.fetch_private_route(current.route_id)?;
        self.check_route(&route)?;
        *crate::guard::lock(&self.route) = Some(route.clone());
        Ok(route)
    }

    /// Check that a route really ends in the operator of the shard.
    fn check_route(&self, route: &PrivateRoute) -> Result<()> {
        if route.exit.node_id != self.target.node_id {
            return Err(Error::Protocol(
                "the private route does not end in the operator of the shard".into(),
            ));
        }
        Ok(())
    }

    /// Ask the shard one question and return its raw answer.
    pub fn query(&self, kind: u8, scalars: &[u8]) -> Result<Vec<u8>> {
        if scalars.len() > MAX_BLIND_SCALARS {
            return Err(Error::InvalidArgument(format!(
                "the blind query carries {} scalars, at most {MAX_BLIND_SCALARS} are allowed",
                scalars.len()
            )));
        }
        let route = self.route()?;
        self.check_route(&route)?;
        // The immediate network source is a relay. The answering shard
        // still reads the sender's identity and address from the reply path.
        let compiled = self.node.build_compiled_route(&route);
        // The shard must never be the first hop of the route.  A route
        // without a relay in front of the shard would carry the query
        // straight to the operator, and the operator would learn the
        // address of the client.  The two halves of the route can each be
        // empty - the publisher may have picked the client as the relay of
        // the private route, and the overlay may be too small for a safety
        // route - so the check is made on the whole route and not on one
        // of its halves.
        if compiled.safety.hops.is_empty() && compiled.private.hops.is_empty() {
            return Err(Error::Protocol(
                "the route of the shard has no relay in front of it: the operator would see the \
                 address of the client"
                    .into(),
            ));
        }
        let hops = compiled.hops();
        let payload = RequestPayload::BlindQuery {
            kind,
            scalars: scalars.to_vec(),
        };
        let response = self
            .node
            .request(&hops, payload, self.node.config.request_timeout)?;
        match response {
            Message::Response {
                payload: ResponsePayload::BlindAnswer { answer },
                ..
            } => {
                if answer.len() > MAX_BLIND_ANSWER {
                    return Err(Error::Protocol(format!(
                        "the shard answered with {} bytes, at most {MAX_BLIND_ANSWER} are allowed",
                        answer.len()
                    )));
                }
                Ok(answer)
            }
            Message::Error { message, .. } => Err(Error::Protocol(message)),
            unexpected => {
                crate::node::discard_response(unexpected);
                Err(Error::Protocol("unexpected answer of the shard".into()))
            }
        }
    }
}

/// Build the payload of [`OP_ANNOUNCE_SLOT`].
///
/// The slot, then the number of the keywords, then a length and the bytes
/// of every keyword.  The caller hands the keywords of the announcement
/// over; the encoder refuses a payload that a shard would refuse, so that a
/// publisher learns about it here and not from a shard.
pub fn announce_slot_payload(slot: &IndexSlot, keywords: &[String]) -> Result<Vec<u8>> {
    if keywords.len() > MAX_ANNOUNCED_KEYWORDS {
        return Err(Error::InvalidArgument(format!(
            "an announcement carries {} keywords, at most {MAX_ANNOUNCED_KEYWORDS} are allowed",
            keywords.len()
        )));
    }
    let slot_bytes = slot.to_bytes();
    let mut body = Vec::with_capacity(ANNOUNCE_SLOT_HEADER_LEN + keywords.len() * 8);
    body.extend_from_slice(&slot_bytes);
    body.extend_from_slice(&(keywords.len() as u16).to_le_bytes());
    for keyword in keywords {
        if keyword.len() > u16::MAX as usize {
            return Err(Error::InvalidArgument(
                "a keyword of an announcement is too long".into(),
            ));
        }
        body.extend_from_slice(&(keyword.len() as u16).to_le_bytes());
        body.extend_from_slice(keyword.as_bytes());
    }
    Ok(body)
}

/// Build the payload of [`OP_RETRACT_SLOT`].
///
/// The payload is the content id alone: the shard does not know the
/// publishers, and the directory is the one place that can tell whether the
/// request comes from the publisher that announced the content.
pub fn retract_slot_payload(
    content: &[u8; crate::torrent::CONTENT_ID_LEN],
) -> Vec<u8> {
    content.to_vec()
}

/// Read the payload of [`OP_RETRACT_SLOT`] back into the content id.
///
/// The decoder refuses a payload of another length: a withdrawal of a
/// content id of the wrong size is not a withdrawal of anything, and a
/// shard that took it would commit to an index of a layout of its own.
pub fn decode_retract_slot(
    body: &[u8],
) -> Result<[u8; crate::torrent::CONTENT_ID_LEN]> {
    if body.len() != RETRACT_SLOT_LEN {
        return Err(Error::Protocol(format!(
            "a withdrawal carries {} bytes, it has to carry {}",
            body.len(),
            RETRACT_SLOT_LEN
        )));
    }
    let mut content = [0u8; crate::torrent::CONTENT_ID_LEN];
    content.copy_from_slice(body);
    Ok(content)
}

/// Read the payload of [`OP_ANNOUNCE_SLOT`] back into a slot and its
/// keywords.
///
/// A handler uses it to take an announcement; a client uses the encoder
/// next to it.  The two are the two ends of one format, and the decoder
/// refuses a payload that the encoder would not have written.
pub fn decode_announce_slot(body: &[u8]) -> Result<(IndexSlot, Vec<String>)> {
    if body.len() < ANNOUNCE_SLOT_HEADER_LEN {
        return Err(Error::Protocol(format!(
            "an announcement carries {} bytes, it has to carry at least {}",
            body.len(),
            ANNOUNCE_SLOT_HEADER_LEN
        )));
    }
    let mut raw = [0u8; SLOT_LEN];
    raw.copy_from_slice(&body[..SLOT_LEN]);
    let slot = IndexSlot::from_bytes(&raw);
    let count = u16::from_le_bytes([body[SLOT_LEN], body[SLOT_LEN + 1]]) as usize;
    if count > MAX_ANNOUNCED_KEYWORDS {
        return Err(Error::Protocol(format!(
            "an announcement carries {count} keywords, the limit is {MAX_ANNOUNCED_KEYWORDS}"
        )));
    }
    let mut keywords = Vec::with_capacity(count);
    let mut at = ANNOUNCE_SLOT_HEADER_LEN;
    for _ in 0..count {
        if body.len() < at + 2 {
            return Err(Error::Protocol(
                "an announcement ends inside the length of a keyword".into(),
            ));
        }
        let len = u16::from_le_bytes([body[at], body[at + 1]]) as usize;
        at += 2;
        if body.len() < at + len {
            return Err(Error::Protocol(
                "an announcement ends inside a keyword".into(),
            ));
        }
        let text = std::str::from_utf8(&body[at..at + len])
            .map_err(|_| Error::Protocol("a keyword of an announcement is not text".into()))?;
        keywords.push(text.to_string());
        at += len;
    }
    if at != body.len() {
        return Err(Error::Protocol(format!(
            "an announcement carries {} bytes more than its keywords",
            body.len() - at
        )));
    }
    Ok((slot, keywords))
}

impl OverlayShard {
    /// Announce a slot to the shard; `body` is built by
    /// [`announce_slot_payload`].
    ///
    /// The answer is the position of the slot, or `None` when the shard
    /// already held the content.  The query travels the way a blind query
    /// travels: over the private route of the operator, so the operator
    /// does not learn the address of the publisher from the immediate
    /// source.  The reply path still discloses the sender (limitation 21).
    pub fn announce(&self, body: &[u8]) -> Result<Option<u32>> {
        let raw = self.query(OP_ANNOUNCE_SLOT, body)?;
        if raw.is_empty() {
            return Ok(None);
        }
        if raw.len() != 4 {
            return Err(Error::Protocol(
                "the shard returned a malformed announcement position".into(),
            ));
        }
        Ok(Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])))
    }
}

impl OverlayShard {
    /// Withdraw a content from the shard; `body` is built by
    /// [`retract_slot_payload`].
    ///
    /// The answer is the position of the withdrawal, or `None` when the
    /// shard held no live slot of the content.  The query travels the way
    /// an announcement travels.
    pub fn retract(&self, body: &[u8]) -> Result<Option<u32>> {
        let raw = self.query(OP_RETRACT_SLOT, body)?;
        if raw.is_empty() {
            return Ok(None);
        }
        if raw.len() != 4 {
            return Err(Error::Protocol(
                "the shard returned a malformed withdrawal position".into(),
            ));
        }
        Ok(Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])))
    }
}

impl PirBackend for OverlayShard {
    fn retract_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        self.retract(body)
    }

    fn announce_slot(&self, body: &[u8]) -> Result<Option<u32>> {
        self.announce(body)
    }

    fn operator_identity(&self) -> Option<String> {
        // The node of the operator is the one the route ends at: two
        // shards with the same target are the same operator.  The node id
        // is a digest, so its text is canonical.
        Some(format!("overlay:{}", self.target.node_id))
    }

    fn slot_count(&self) -> Result<usize> {
        let raw = self.query(OP_SLOT_COUNT, &[])?;
        if raw.len() != 4 {
            return Err(Error::Protocol(
                "the shard returned a malformed slot count".into(),
            ));
        }
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize)
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.query(OP_BLIND_SLOT_QUERY, scalars)
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        let raw = self.query(OP_SLOT_COMMITMENT, &[])?;
        if raw.len() != SLOT_DIGEST_LEN {
            return Err(Error::Protocol(
                "the shard returned a malformed slot commitment".into(),
            ));
        }
        let mut digest = [0u8; SLOT_DIGEST_LEN];
        digest.copy_from_slice(&raw);
        Ok(digest)
    }

    fn index_parameters(&self) -> Result<IndexParameters> {
        let raw = self.query(OP_INDEX_PARAMETERS, &[])?;
        if raw.len() != 12 {
            return Err(Error::Protocol(
                "the shard returned malformed index parameters".into(),
            ));
        }
        Ok(IndexParameters {
            bucket_count: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize,
            bucket_capacity: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize,
            keyword_count: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize,
        })
    }

    fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        let raw = self.query(OP_DIRECTORY_COMMITMENT, &[])?;
        if raw.len() != SLOT_DIGEST_LEN {
            return Err(Error::Protocol(
                "the shard returned a malformed directory commitment".into(),
            ));
        }
        let mut digest = [0u8; SLOT_DIGEST_LEN];
        digest.copy_from_slice(&raw);
        Ok(digest)
    }

    fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.query(OP_BLIND_KEYWORD_QUERY, scalars)
    }

    fn content_lookup(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Vec<u8>> {
        self.query(OP_CONTENT_LOOKUP, content)
    }

    fn supports_content_lookup(&self) -> bool {
        true
    }
}

/// How the client talks to the index.
///
/// There is one mode: the split PIR over two independent shards.  A
/// single operator would learn the hash of the keyword, and the hash of a
/// file name is found again by trying the words of a dictionary.  The mode
/// is therefore not a setting of the client: it is a property of the
/// protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMode {
    /// Two (or more) independent shards, information theoretically blind queries.
    SplitPir,
}

impl DiscoveryMode {
    /// The name of the mode as the interface shows it.
    pub fn label(&self) -> &'static str {
        match self {
            DiscoveryMode::SplitPir => "split_pir",
        }
    }
}

/// Client side of the discovery plane.
pub struct DiscoveryClient {
    mode: DiscoveryMode,
    shards: Vec<Arc<dyn PirBackend>>,
    /// The shape of the index: the number of buckets, the capacity of a
    /// bucket, the number of slots and the number of keywords.
    ///
    /// The numbers are read when the client is built, and again whenever
    /// the index moves - a publication appends a slot to every shard.  They
    /// are atomic and not plain fields because the client is shared: a
    /// search reads the shape while an announcement may rewrite it, and a
    /// query that read half of one shape and half of another would carry the
    /// wrong number of scalars.
    shape: IndexShapeAtomics,
    rng: std::sync::Mutex<SeededRng>,
}

/// The shape of the index, held as the atomics that a shared client reads.
///
/// The four numbers are the numbers that a query is built from.  They are
/// written together from one reading of the shards, and each one is read on
/// its own by the query that uses it, which is enough: the numbers only
/// change when a slot is appended, and a query carries the length that it
/// read.
#[derive(Debug)]
struct IndexShapeAtomics {
    bucket_count: std::sync::atomic::AtomicUsize,
    bucket_capacity: std::sync::atomic::AtomicUsize,
    slot_count: std::sync::atomic::AtomicUsize,
    keyword_count: std::sync::atomic::AtomicUsize,
}

impl IndexShapeAtomics {
    fn new(shape: IndexShape) -> Self {
        use std::sync::atomic::AtomicUsize;
        IndexShapeAtomics {
            bucket_count: AtomicUsize::new(shape.bucket_count),
            bucket_capacity: AtomicUsize::new(shape.bucket_capacity),
            slot_count: AtomicUsize::new(shape.slot_count),
            keyword_count: AtomicUsize::new(shape.keyword_count),
        }
    }

    fn apply(&self, shape: IndexShape) {
        use std::sync::atomic::Ordering::Relaxed;
        self.bucket_count.store(shape.bucket_count, Relaxed);
        self.bucket_capacity.store(shape.bucket_capacity, Relaxed);
        self.slot_count.store(shape.slot_count, Relaxed);
        self.keyword_count.store(shape.keyword_count, Relaxed);
    }

    fn read(&self) -> IndexShape {
        use std::sync::atomic::Ordering::Relaxed;
        IndexShape {
            bucket_count: self.bucket_count.load(Relaxed),
            bucket_capacity: self.bucket_capacity.load(Relaxed),
            slot_count: self.slot_count.load(Relaxed),
            keyword_count: self.keyword_count.load(Relaxed),
        }
    }

    fn bucket_count(&self) -> usize {
        self.bucket_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn bucket_capacity(&self) -> usize {
        self.bucket_capacity
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn slot_count(&self) -> usize {
        self.slot_count.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Read the shape of a replicated index and check that every shard holds it.
///
/// The shards of an index are the same index: the two halves of a blind
/// query have to describe the same bucket and the same slot vector, and a
/// shard that drifted would answer for another keyword or another content.
/// The check compares the public parameters and the commitments, never the
/// index itself.
///
/// It is a function and not a part of the constructor because the index
/// grows: a directory that takes an announcement appends a slot to every
/// shard, and a client that read the shape once at its start would query an
/// index that no shard holds any more.  The engine calls it again after a
/// publication.
pub fn read_index_shape(shards: &[Arc<dyn PirBackend>]) -> Result<IndexShape> {
    if shards.is_empty() {
        return Err(Error::InvalidArgument("no index shard configured".into()));
    }
    let parameters = shards[0].index_parameters()?;
    if parameters.bucket_count == 0 || parameters.bucket_count > MAX_BUCKETS {
        return Err(Error::Protocol(format!(
            "the index announces {} buckets, at most {MAX_BUCKETS} are allowed",
            parameters.bucket_count
        )));
    }
    if parameters.keyword_count > MAX_KEYWORDS {
        return Err(Error::Protocol(format!(
            "the index announces {} keywords, at most {MAX_KEYWORDS} are allowed",
            parameters.keyword_count
        )));
    }
    if parameters.bucket_capacity == 0 || parameters.bucket_capacity > MAX_BUCKET_CAPACITY {
        return Err(Error::Protocol(format!(
            "the index announces a capacity of {} keywords per bucket, at most \
             {MAX_BUCKET_CAPACITY} are allowed",
            parameters.bucket_capacity
        )));
    }
    for (number, shard) in shards.iter().enumerate().skip(1) {
        let other = shard.index_parameters()?;
        if other != parameters {
            return Err(Error::Protocol(format!(
                "the index shard {number} announces another layout of the keyword \
                 directory than the first one: the shards have to hold the same index"
            )));
        }
    }
    let slot_count = shards[0].slot_count()?;
    if slot_count > MAX_INDEX_SLOTS {
        return Err(Error::Protocol(format!(
            "the index announces {slot_count} slots, at most {MAX_INDEX_SLOTS} are allowed"
        )));
    }
    for (number, shard) in shards.iter().enumerate().skip(1) {
        let count = shard.slot_count()?;
        if count != slot_count {
            return Err(Error::Protocol(format!(
                "the index shard {number} holds {count} slots and the first one holds \
                 {slot_count}: the shards have to hold the same index"
            )));
        }
    }
    let commitment = shards[0].slot_digest()?;
    for (number, shard) in shards.iter().enumerate().skip(1) {
        let other = shard.slot_digest()?;
        if other != commitment {
            return Err(Error::Protocol(format!(
                "the index shard {number} holds another copy of the slots than the first \
                 one: the shards have to hold the same index"
            )));
        }
    }
    let directory = shards[0].directory_digest()?;
    for (number, shard) in shards.iter().enumerate().skip(1) {
        let other = shard.directory_digest()?;
        if other != directory {
            return Err(Error::Protocol(format!(
                "the index shard {number} holds another copy of the keyword directory \
                 than the first one: the shards have to hold the same index"
            )));
        }
    }
    Ok(IndexShape {
        bucket_count: parameters.bucket_count,
        bucket_capacity: parameters.bucket_capacity,
        keyword_count: parameters.keyword_count,
        slot_count,
    })
}

/// The shape of the index that a client queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexShape {
    /// The number of buckets of the keyword directory.
    pub bucket_count: usize,
    /// The number of keywords that fit into one bucket.
    pub bucket_capacity: usize,
    /// The number of keywords of the directory.
    pub keyword_count: usize,
    /// The number of slots of the slot vector.
    pub slot_count: usize,
}

impl DiscoveryClient {
    /// Create a client over the given shards.
    pub fn new(mode: DiscoveryMode, shards: Vec<Arc<dyn PirBackend>>, seed: [u8; 32]) -> Result<Self> {
        if shards.is_empty() {
            return Err(Error::InvalidArgument("no index shard configured".into()));
        }
        // The split PIR needs two independent operators.  With a single
        // operator the blind query is answered by the very party that it
        // is supposed to hide from.
        if shards.len() < 2 {
            return Err(Error::InvalidArgument(
                "split PIR needs at least two independent index shards".into(),
            ));
        }
        // The two halves of a query must not reach the same operator: one
        // party that sees both halves can XOR them and read the query.
        // What can be proved locally is refused here, before anything is
        // contacted: the same backend configured twice, and two backends
        // that name the same operator.  Two distinct operators that
        // secretly collude cannot be detected this way - that remains a
        // property of the deployment, not of this check.
        for (first, shard) in shards.iter().enumerate() {
            for (second, other) in shards.iter().enumerate().skip(first + 1) {
                if Arc::ptr_eq(shard, other) {
                    return Err(Error::InvalidArgument(format!(
                        "index shard {first} and index shard {second} are the same backend \
                         configured twice: the split PIR needs two independent operators"
                    )));
                }
                // The two halves must not reach the same operator.  An
                // identity is canonical, so two equal identities are the
                // same operator; a backend whose identity is unknown names
                // the literal spellings it is known to stand for, and a
                // shared candidate is a shared endpoint.  Nothing is
                // deduced from a value that is merely different.
                let one = shard.operator_identity();
                let another = other.operator_identity();
                let shared = match (&one, &another) {
                    (Some(one), Some(another)) => (one == another).then(|| one.clone()),
                    _ => shared_operator_candidate(shard.as_ref(), other.as_ref()),
                };
                if let Some(identity) = shared {
                    return Err(Error::InvalidArgument(format!(
                        "index shard {first} and index shard {second} reach the same \
                         operator ({identity}): the split PIR needs two independent operators"
                    )));
                }
            }
        }
        // The public parameters of the keyword directory.  The number of
        // buckets is the length of the blind keyword query, and the number
        // of keywords is the size of the index.  Neither of them says
        // anything about the keywords themselves.
        let parameters = shards[0].index_parameters()?;
        if parameters.bucket_count == 0 || parameters.bucket_count > MAX_BUCKETS {
            return Err(Error::Protocol(format!(
                "the index announces {} buckets, at most {MAX_BUCKETS} are allowed",
                parameters.bucket_count
            )));
        }
        if parameters.keyword_count > MAX_KEYWORDS {
            return Err(Error::Protocol(format!(
                "the index announces {} keywords, at most {MAX_KEYWORDS} are allowed",
                parameters.keyword_count
            )));
        }
        if parameters.bucket_capacity == 0 || parameters.bucket_capacity > MAX_BUCKET_CAPACITY {
            return Err(Error::Protocol(format!(
                "the index announces a capacity of {} keywords per bucket, at most \
                 {MAX_BUCKET_CAPACITY} are allowed",
                parameters.bucket_capacity
            )));
        }
        let shape = read_index_shape(&shards)?;
        Ok(DiscoveryClient {
            mode,
            shards,
            shape: IndexShapeAtomics::new(shape),
            rng: std::sync::Mutex::new(SeededRng::from_seed(seed)),
        })
    }

    /// The shards that this client queries.
    pub fn shards(&self) -> &[Arc<dyn PirBackend>] {
        &self.shards
    }

    /// The shape of the index that this client queries.
    pub fn shape(&self) -> IndexShape {
        self.shape.read()
    }

    /// Take a shape that was read from the shards.
    ///
    /// The fields that describe the index are the numbers that the queries
    /// of this client are built with: the number of buckets is the length
    /// of a blind keyword query, the number of slots the length of a blind
    /// slot query.  The shape comes from the shards and never from a local
    /// counter, so a shape that is read while an announcement lands is
    /// either the one before it or the one after it.
    pub fn apply_shape(&self, shape: IndexShape) -> Result<()> {
        // The write happens lock-free and atomic: a query may read the
        // shape while an announcement rewrites it, and each of the four
        // numbers is read on its own by the query that uses it.
        self.shape.apply(shape);
        Ok(())
    }

    /// The configured mode.
    pub fn mode(&self) -> DiscoveryMode {
        self.mode
    }

    /// Number of configured shards.
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Number of indexed keywords.
    pub fn keyword_count(&self) -> usize {
        self.shape.read().keyword_count
    }

    /// Resolve a keyword into an index slot without revealing the keyword.
    ///
    /// The keyword is found with a blind query over the buckets of the
    /// keyword directory, and its slot is asked for with a blind query over
    /// the slots.  Neither of the two shards that are asked sees which
    /// keyword or which slot was wanted.
    pub fn resolve_keyword(&self, keyword: &str) -> Result<IndexSlot> {
        let hash = keyword_hash(keyword);
        let slot_index = self
            .resolve_keyword_slots(&hash)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                Error::NotFound(format!("keyword '{keyword}' is not present in the index"))
            })?;
        self.resolve_slot(slot_index)
    }

    /// Resolve every content that a keyword names.
    ///
    /// A word of a title names the contents that carry it: "documentary" is
    /// the word of every documentary of the index.  The blinding is the one
    /// of [`DiscoveryClient::resolve_keyword`] - one bucket is asked for and
    /// the answers of two operators are combined - and the slots of the
    /// answer are resolved one by one.  A content is returned once, so two
    /// words of one title cannot make a hit appear twice.
    /// Find every content that carries a keyword, withdrawn ones left out.
    ///
    /// A withdrawal takes the keywords of the content out of the directory
    /// (the shard drops every entry that points at a withdrawn position), so
    /// a title that a publisher took back is not offered any more - and a
    /// content that is announced again after a withdrawal puts its keywords
    /// back by announcing them again.
    pub fn resolve_keyword_all(&self, keyword: &str) -> Result<Vec<IndexSlot>> {
        let hash = keyword_hash(keyword);
        let mut slots: Vec<IndexSlot> = Vec::new();
        for position in self.resolve_keyword_slots(&hash)? {
            let slot = self.resolve_slot(position)?;
            // A withdrawal is in the index like every other slot; a client
            // that reached one skips it instead of offering a content that
            // nobody serves.
            if slot.flags & SLOT_FLAG_RETRACTED != 0 {
                continue;
            }
            if !slots.iter().any(|held| held.magnet == slot.magnet) {
                slots.push(slot);
            }
        }
        Ok(slots)
    }

    /// Find the position of a keyword in the index, without revealing it.
    ///
    /// The bucket of the keyword is a public function of its hash, so the
    /// client knows which bucket to ask for without knowing the
    /// directory.  The blind query over the buckets returns the block of
    /// that bucket, and the block holds the position of the keyword.
    fn resolve_keyword_slots(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u32>> {
        let bucket = bucket_of(hash, self.shape.bucket_count());
        let count = self.shape.bucket_count();
        // Pick two distinct shards at random for every query so that the
        // operator cannot correlate queries by shard selection.
        //
        // A poisoned lock is recovered here: the generator is a stream of
        // bytes, a panic in the middle of a draw leaves it in a state that
        // is still a valid state.  Refusing the query instead would give a
        // caller a reason to retry a query that cannot fail.
        //
        // The lock is only held while the numbers are drawn.  The two
        // queries of the shards are round trips over the network, and a
        // lock that is held across them would serialise every query of
        // the client behind the slowest one.
        let (first, second, mut scalars_a) = {
            let mut rng = crate::guard::lock(&self.rng);
            let first = rng.below(self.shards.len());
            let mut second = rng.below(self.shards.len());
            if second == first {
                second = (first + 1) % self.shards.len();
            }
            let mut scalars_a = vec![0u8; count];
            rng.fill_bytes(&mut scalars_a);
            (first, second, scalars_a)
        };
        let mut scalars_b = scalars_a.clone();
        scalars_b[bucket] ^= 0x01;
        // The two scalar vectors name the bucket when they are combined:
        // they are wiped whatever the shards answer.
        let result = self.combine_keyword_answers(first, second, &scalars_a, &scalars_b, hash);
        wipe_pir_buffer(&mut scalars_a);
        wipe_pir_buffer(&mut scalars_b);
        result
    }

    /// Combine the two halves of a blind keyword query and wipe every
    /// buffer of it: the answers combine into the block, and the block is
    /// the plaintext of the bucket that was asked for.
    fn combine_keyword_answers(
        &self,
        first: usize,
        second: usize,
        scalars_a: &[u8],
        scalars_b: &[u8],
        hash: &[u8; KEYWORD_HASH_LEN],
    ) -> Result<Vec<u32>> {
        let mut answer_a = self.shards[first].blind_keyword_query(scalars_a)?;
        let mut answer_b = match self.shards[second].blind_keyword_query(scalars_b) {
            Ok(answer) => answer,
            Err(error) => {
                wipe_pir_buffer(&mut answer_a);
                return Err(error);
            }
        };
        let expected = self.shape.bucket_capacity() * KEYWORD_ENTRY_LEN;
        if answer_a.len() != expected || answer_b.len() != expected {
            wipe_pir_buffer(&mut answer_a);
            wipe_pir_buffer(&mut answer_b);
            return Err(Error::Protocol("unexpected PIR answer length".into()));
        }
        let mut block = vec![0u8; expected];
        for (index, byte) in block.iter_mut().enumerate() {
            *byte = answer_a[index] ^ answer_b[index];
        }
        wipe_pir_buffer(&mut answer_a);
        wipe_pir_buffer(&mut answer_b);
        // Every entry of the block whose hash is the one that was asked
        // for.  A word names more than one content - "documentary" is the
        // word of two of them - and a search that answered with the first
        // one would hide the rest of the index behind it.  The entries of a
        // bucket are in the order of the directory, so the answers come in a
        // stable order as well.
        let mut found = Vec::new();
        for entry in 0..self.shape.bucket_capacity() {
            let start = entry * KEYWORD_ENTRY_LEN;
            let mut candidate = [0u8; KEYWORD_HASH_LEN];
            candidate.copy_from_slice(&block[start..start + KEYWORD_HASH_LEN]);
            if candidate != *hash {
                continue;
            }
            let position = start + KEYWORD_HASH_LEN;
            let slot = u32::from_le_bytes([
                block[position],
                block[position + 1],
                block[position + 2],
                block[position + 3],
            ]);
            if !found.contains(&slot) {
                found.push(slot);
            }
        }
        wipe_pir_buffer(&mut block);
        Ok(found)
    }

    /// Look a content id up without a prior search.
    ///
    /// A magnet link of the public network is mapped onto a content id of
    /// the overlay, and the user of the link has never searched for it.
    /// The lookup asks one of the shards for the slot of the content id,
    /// and the content id is not a secret: it is carried by the link that
    /// the user pasted, so the shard learns nothing that the client did
    /// not bring.  A shard that does not answer the lookup is not asked:
    /// the mode is a property of the deployment, and a missing feature is
    /// not a protocol error.
    ///
    /// `Ok(None)` means that the index does not know the content.
    /// The keywords that a publisher announces together with a slot.
    ///
    /// The title and the words of the title are what a blind search looks
    /// for; the file name is the word a user who knows the file types.  The
    /// list is the one that a shard indexes, so a publisher and the shard
    /// agree on what the content is found by.
    pub fn announce_keywords(title: &str, file_name: Option<&str>) -> Vec<String> {
        let mut keywords: Vec<String> = Vec::new();
        let mut push = |word: &str| {
            let normalised = normalise_keyword(word);
            if !normalised.is_empty() && !keywords.contains(&normalised) {
                keywords.push(normalised);
            }
        };
        push(title);
        for token in title.split_whitespace() {
            push(token);
        }
        if let Some(name) = file_name {
            push(name);
        }
        keywords
    }

    /// Announce the slot of a content to every shard of the index.
    ///
    /// This is the write side of [`DiscoveryClient::resolve_content`]: the
    /// publisher hands the slot and the keywords of its content to the
    /// shards, and a client that holds the magnet link finds the content
    /// afterwards, by its content id and by a blind search.
    ///
    /// Every shard is asked.  The index is replicated: a slot that only one
    /// shard of a pair holds would be invisible to a client that picks the
    /// other one, and the two halves of a blind query would come from two
    /// different indexes.  A shard that refuses ends the announcement
    /// instead of being skipped silently: a half-announced content is a
    /// content that some clients find and others do not.
    ///
    /// Shards that already held the content are left alone, so a repeated
    /// announcement does not move a slot.
    pub fn announce_slot(&self, slot: &IndexSlot, keywords: &[String]) -> Result<()> {
        if keywords.len() > MAX_ANNOUNCED_KEYWORDS {
            return Err(Error::InvalidArgument(format!(
                "an announcement carries {} keywords, at most {MAX_ANNOUNCED_KEYWORDS} are allowed",
                keywords.len()
            )));
        }
        for shard in &self.shards {
            if !shard.supports_content_lookup() {
                return Err(Error::Unsupported(
                    "a shard of the index cannot take an announcement: the index of this \
                     deployment can only be searched by keyword"
                        .into(),
                ));
            }
        }
        // The shards of an index are the same index: the announcements are
        // sent in the same order to every one of them, so that the position
        // of the slot and the layout of the directory stay the same.
        let body = announce_slot_payload(slot, keywords)?;
        for (number, shard) in self.shards.iter().enumerate() {
            let raw = shard.announce_slot(&body)?;
            if let Some(position) = raw {
                let expected = self.shape.slot_count() as u32;
                if position != expected {
                    return Err(Error::Protocol(format!(
                        "the index shard {number} put the announcement at {position} and the \
                         index has {expected} slots: the shards hold different indexes"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Withdraw a content from the index of every shard.
    ///
    /// The withdrawal is a slot of its own, appended in the same order to
    /// every shard: the position of a slot is the PIR index of it, and the
    /// two shards of a pair have to hold the same index.  A shard that
    /// refuses ends the withdrawal instead of being skipped silently, so a
    /// publisher is not told that its content is gone while one index still
    /// serves it.
    ///
    /// A content that the shards do not hold is not an error: the answer is
    /// `Ok(false)` and nothing changed.
    pub fn retract(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Result<bool> {
        for shard in &self.shards {
            if !shard.supports_content_lookup() {
                return Err(Error::Unsupported(
                    "a shard of the index cannot take a withdrawal: the index of this \
                     deployment can only be searched by keyword"
                        .into(),
                ));
            }
        }
        let body = retract_slot_payload(content);
        let mut withdrew = false;
        for (number, shard) in self.shards.iter().enumerate() {
            let position = shard.retract_slot(&body).map_err(|error| {
                Error::Protocol(format!(
                    "the index shard {number} refused the withdrawal: {error}"
                ))
            })?;
            if position.is_some() {
                withdrew = true;
            }
        }
        Ok(withdrew)
    }

    /// Resolve a content id into an index slot, without blinding.
    ///
    /// The client already holds the content id - it travels in the magnet
    /// link that the user pasted - so the lookup of the content reveals
    /// nothing that the client did not bring with it.  It asks one shard,
    /// picked at random so that no single operator sees every lookup of a
    /// client, and the answer is the slot of the content or `None` when the
    /// index does not hold it.
    ///
    /// A content that was withdrawn is not `None`: the error names the
    /// withdrawal (`is_withdrawn`), because a client that kept the link is
    /// otherwise told to wait for a provider that is gone.
    pub fn resolve_content(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Result<Option<IndexSlot>> {
        // One shard is enough: the answer is not blinded, so there is no
        // pair of halves to combine.  The shard is picked at random so
        // that the load is spread and no operator is the only one that
        // sees the lookups of a client.
        let usable: Vec<&Arc<dyn PirBackend>> = self
            .shards
            .iter()
            .filter(|shard| shard.supports_content_lookup())
            .collect();
        let chosen = match usable.len() {
            0 => {
                return Err(Error::Unsupported(
                    "no index shard answers the lookup of a content id: the index of this \
                     deployment can only be searched by keyword"
                        .into(),
                ))
            }
            1 => usable[0],
            count => {
                let number = crate::guard::lock(&self.rng).below(count);
                usable[number]
            }
        };
        let raw = chosen.content_lookup(content)?;
        match decode_content_answer(&raw)? {
            None => Ok(None),
            // A withdrawn content is not an unknown one: the index knows it
            // and its publisher took it back.  The lookup of a content is not
            // blind, so the shard learns which content a client asked about
            // either way - and it already knew that the content existed.
            Some(ContentAnswer::Withdrawn(position)) => Err(withdrawn_error(Some(position))),
            Some(ContentAnswer::Slot(slot)) => {
                // The shard has to answer with the content that was asked
                // for: a shard that answers with another slot would send the
                // client to another content.
                if slot.magnet != *content {
                    return Err(Error::Protocol(
                        "the content lookup answered with another content".into(),
                    ));
                }
                Ok(Some(slot))
            }
        }
    }

    /// Whether the index withdrew a content, without asking for its slot.
    ///
    /// A client that holds the magnet link and asks for a content that is
    /// not there can learn that the publisher took it back instead of
    /// concluding that nobody ever announced it - the two are different
    /// answers, and only one of them tells the user to wait for a provider.
    ///
    /// A deployment that cannot answer the lookup has not withdrawn
    /// anything: the answer is `Ok(false)`, not a failure.  The alternative
    /// would turn a shard of the first protocol version into a client that
    /// reports every missing content as withdrawn.
    pub fn content_withdrawn(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Result<bool> {
        match self.resolve_content(content) {
            Ok(_) => Ok(false),
            Err(error) if is_withdrawn(&error) => Ok(true),
            Err(Error::Unsupported(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Resolve a slot position without revealing it.
    pub fn resolve_slot(&self, slot_index: u32) -> Result<IndexSlot> {
        // The number of slots was read and checked when the client was
        // built: every shard of the index holds the same number of slots
        // and the number is within the bound.
        let count = self.shape.slot_count();
        if slot_index as usize >= count {
            return Err(Error::NotFound("slot index out of range".into()));
        }
        self.resolve_slot_split(slot_index, count)
    }

    fn resolve_slot_split(&self, slot_index: u32, count: usize) -> Result<IndexSlot> {
        // Pick two distinct shards at random for every query so that the
        // operator cannot correlate queries by shard selection.
        //
        // A poisoned lock is recovered here: the generator is a stream of
        // bytes, a panic in the middle of a draw leaves it in a state that
        // is still a valid state.  Refusing the query instead would give a
        // caller a reason to retry a query that cannot fail.
        //
        // The lock is only held while the numbers are drawn.  The two
        // queries of the shards are round trips over the network, and a
        // lock that is held across them would serialise every query of the
        // client behind the slowest one.
        let (first, second, mut scalars_a) = {
            let mut rng = crate::guard::lock(&self.rng);
            let first = rng.below(self.shards.len());
            let mut second = rng.below(self.shards.len());
            if second == first {
                second = (first + 1) % self.shards.len();
            }
            let mut scalars_a = vec![0u8; count];
            rng.fill_bytes(&mut scalars_a);
            (first, second, scalars_a)
        };
        let mut scalars_b = scalars_a.clone();
        scalars_b[slot_index as usize] ^= 0x01;
        // The two scalar vectors name the slot when they are combined: they
        // are wiped whatever the shards answer.
        let result = self.combine_slot_answers(first, second, &scalars_a, &scalars_b);
        wipe_pir_buffer(&mut scalars_a);
        wipe_pir_buffer(&mut scalars_b);
        result
    }

    /// Combine the two halves of a blind slot query and wipe every buffer
    /// of it: the answers combine into the slot, and the slot is the
    /// plaintext the query asked for.  The slot value is handed to the
    /// caller; the buffer it was assembled in is wiped.
    fn combine_slot_answers(
        &self,
        first: usize,
        second: usize,
        scalars_a: &[u8],
        scalars_b: &[u8],
    ) -> Result<IndexSlot> {
        let mut answer_a = self.shards[first].blind_query(scalars_a)?;
        let mut answer_b = match self.shards[second].blind_query(scalars_b) {
            Ok(answer) => answer,
            Err(error) => {
                wipe_pir_buffer(&mut answer_a);
                return Err(error);
            }
        };
        if answer_a.len() != SLOT_LEN || answer_b.len() != SLOT_LEN {
            wipe_pir_buffer(&mut answer_a);
            wipe_pir_buffer(&mut answer_b);
            return Err(Error::Protocol("unexpected PIR answer length".into()));
        }
        let mut raw = [0u8; SLOT_LEN];
        for i in 0..SLOT_LEN {
            raw[i] = answer_a[i] ^ answer_b[i];
        }
        wipe_pir_buffer(&mut answer_a);
        wipe_pir_buffer(&mut answer_b);
        let slot = IndexSlot::from_bytes(&raw);
        wipe_pir_buffer(&mut raw);
        Ok(slot)
    }
}

/// Result of a keyword search.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchHit {
    /// Content id of the hit.
    pub magnet: String,
    /// Full magnet link including the provider routing information.
    pub magnet_uri: String,
    /// Opaque descriptor id.
    pub descriptor_id: String,
    /// Size in bytes (0 when unknown).
    pub size: u64,
    /// How the hit was found.
    pub source: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn demo_db() -> Arc<ShardDb> {
        let mut slots = Vec::new();
        let mut keyword_map = HashMap::new();
        for i in 0..16u32 {
            let magnet = [i as u8; crate::torrent::CONTENT_ID_LEN];
            slots.push(IndexSlot::new(
                magnet,
                [i as u8; 16],
                crate::transport::NodeId::from_public_key(&[i as u8; 32]),
                [i as u8; 32],
                1024 * i as u64,
                0,
            ));
            keyword_map.insert(format!("file{i}"), i);
        }
        Arc::new(ShardDb::build(slots, &keyword_map))
    }

    #[test]
    fn gf256_multiplication_is_a_field() {
        assert_eq!(gf256_mul(1, 42), 42);
        assert_eq!(gf256_mul(0, 42), 0);
        assert_eq!(gf256_mul(2, 3), gf256_mul(3, 2));
        // 0x57 * 0x83 == 0xc1 in GF(2^8)
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
    }

    #[test]
    fn split_pir_recovers_the_requested_slot() {
        // Two operators that hold the same copy of the index.
        let shard_a = Arc::new(InProcessShard::new(demo_db()));
        let shard_b = Arc::new(InProcessShard::new(demo_db()));
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![shard_a, shard_b],
            [1u8; 32],
        )
        .unwrap();
        let slot = client.resolve_keyword("file7").unwrap();
        assert_eq!(slot.magnet, [7u8; crate::torrent::CONTENT_ID_LEN]);
        assert_eq!(slot.size, 1024 * 7);
    }

    #[test]
    fn pir_answer_does_not_depend_on_the_queried_slot() {
        // The shard answer only depends on the random vector, never on which
        // slot the client ultimately wants.
        let db = demo_db();
        let scalars: Vec<u8> = (0..db.slot_count() as u8).collect();
        let answer = db.answer(&scalars).unwrap();
        let mut other = scalars.clone();
        other[3] ^= 0x01;
        let answer_other = db.answer(&other).unwrap();
        assert_ne!(answer, answer_other);
    }

    #[test]
    fn the_blind_keyword_query_finds_the_keyword() {
        // The client does not know the directory: it asks for the bucket of
        // its keyword with a blind query, and the block of that bucket
        // holds the position of the keyword.
        // Two operators that hold the same copy of the index.
        let shard_a = Arc::new(InProcessShard::new(demo_db()));
        let shard_b = Arc::new(InProcessShard::new(demo_db()));
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![shard_a, shard_b],
            [9u8; 32],
        )
        .unwrap();
        assert_eq!(
            client.resolve_keyword_slots(&keyword_hash("file3")).unwrap(),
            vec![3]
        );
        // The keyword is normalised before it is hashed.
        assert_eq!(
            client.resolve_keyword_slots(&keyword_hash("FILE3")).unwrap(),
            vec![3]
        );
        // A keyword that is not in the index is not found.
        assert!(client
            .resolve_keyword_slots(&keyword_hash("unknown"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_answer_of_a_bucket_is_the_block_of_that_bucket() {
        // A query that carries the scalar one in a single bucket returns
        // the block of that bucket and nothing else.
        let db = demo_db();
        let bucket = db.bucket_of(&keyword_hash("file5"));
        let mut scalars = vec![0u8; db.bucket_count()];
        scalars[bucket] = 1;
        let answer = db.answer_buckets(&scalars).unwrap();
        assert_eq!(answer.len(), db.bucket_capacity() * KEYWORD_ENTRY_LEN);
        let mut found = false;
        for entry in 0..db.bucket_capacity() {
            let start = entry * KEYWORD_ENTRY_LEN;
            let mut hash = [0u8; KEYWORD_HASH_LEN];
            hash.copy_from_slice(&answer[start..start + KEYWORD_HASH_LEN]);
            if hash == keyword_hash("file5") {
                found = true;
            }
        }
        assert!(found, "the block holds the keyword that was asked for");
    }

    #[test]
    fn the_bucket_of_a_keyword_is_a_public_function_of_its_hash() {
        // The client computes the bucket of its keyword without knowing
        // the directory, and the shard computes the same one.
        let db = demo_db();
        let hash = keyword_hash("file11");
        assert_eq!(bucket_of(&hash, db.bucket_count()), db.bucket_of(&hash));
        // The bucket of a keyword is inside the directory.
        assert!(db.bucket_of(&hash) < db.bucket_count());
    }

    #[test]
    fn every_bucket_of_the_directory_fits_into_its_block() {
        // The blind query answers with a fixed size block, so a bucket
        // that holds more keywords than the block has room for would make
        // a keyword unfindable.
        let db = demo_db();
        assert!(db.bucket_count() > 0);
        for bucket in 0..db.bucket_count() {
            let mut scalars = vec![0u8; db.bucket_count()];
            scalars[bucket] = 1;
            assert_eq!(
                db.answer_buckets(&scalars).unwrap().len(),
                db.bucket_capacity() * KEYWORD_ENTRY_LEN
            );
        }
    }

    #[test]
    fn the_two_answers_of_the_buckets_add_up_to_the_block_that_was_asked_for() {
        // The construction of the split PIR: the client sends the same
        // random vector to the two shards and flips the scalar of the
        // bucket it wants in one of them.  The combination of the two
        // answers is the block of that bucket and nothing else.
        let db = demo_db();
        let bucket = db.bucket_of(&keyword_hash("file5"));
        let mut scalars_a = vec![0u8; db.bucket_count()];
        for (index, scalar) in scalars_a.iter_mut().enumerate() {
            *scalar = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        let mut scalars_b = scalars_a.clone();
        scalars_b[bucket] ^= 0x01;
        let answer_a = db.answer_buckets(&scalars_a).unwrap();
        let answer_b = db.answer_buckets(&scalars_b).unwrap();
        let mut combined = vec![0u8; answer_a.len()];
        for (index, byte) in combined.iter_mut().enumerate() {
            *byte = answer_a[index] ^ answer_b[index];
        }
        let mut found = false;
        for entry in 0..db.bucket_capacity() {
            let start = entry * KEYWORD_ENTRY_LEN;
            let mut hash = [0u8; KEYWORD_HASH_LEN];
            hash.copy_from_slice(&combined[start..start + KEYWORD_HASH_LEN]);
            if hash == keyword_hash("file5") {
                found = true;
            }
        }
        assert!(
            found,
            "the combination of the two answers is the block of the bucket"
        );
    }

    #[test]
    fn the_answer_of_one_shard_is_not_the_block_of_the_bucket() {
        // The privacy of the split PIR: every shard sees a mixture of all
        // the buckets, and the block of the bucket that was asked for is
        // there only once the two answers are combined.
        let db = demo_db();
        let bucket = db.bucket_of(&keyword_hash("file5"));
        let mut scalars = vec![0u8; db.bucket_count()];
        for (index, scalar) in scalars.iter_mut().enumerate() {
            *scalar = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        let answer = db.answer_buckets(&scalars).unwrap();
        assert_ne!(
            answer,
            db.bucket_block_at(bucket)
                .expect("the bucket is inside the index")
        );
    }

    /// A shard whose database is intact but whose keyword query fails.
    struct FailingKeywordShard {
        db: Arc<ShardDb>,
    }

    impl PirBackend for FailingKeywordShard {
        fn slot_count(&self) -> Result<usize> {
            Ok(self.db.slot_count())
        }
        fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
            self.db.answer(scalars)
        }
        fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
            Ok(self.db.slot_digest())
        }
        fn index_parameters(&self) -> Result<IndexParameters> {
            Ok(IndexParameters {
                bucket_count: self.db.bucket_count(),
                bucket_capacity: self.db.bucket_capacity(),
                keyword_count: self.db.keyword_count(),
            })
        }
        fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
            Ok(self.db.directory_digest())
        }
        fn blind_keyword_query(&self, _scalars: &[u8]) -> Result<Vec<u8>> {
            Err(Error::Protocol("the shard is unreachable".into()))
        }
        fn content_lookup(
            &self,
            content: &[u8; crate::torrent::CONTENT_ID_LEN],
        ) -> Result<Vec<u8>> {
            Ok(self.db.lookup_answer(content))
        }
        fn supports_content_lookup(&self) -> bool {
            true
        }
    }

    #[test]
    fn the_blind_queries_wipe_their_vectors_answers_and_plaintext() {
        // The buffers of a blind query are wiped before they are released:
        // the scalar vectors name the bucket or the slot when they are
        // combined, the answers combine into the plaintext, and the block
        // and the raw slot are the plaintext itself.  The observer sees the
        // allocations after the wipe and before the free.
        WIPED_PIR.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let shard_a = Arc::new(InProcessShard::new(demo_db()));
        let shard_b = Arc::new(InProcessShard::new(demo_db()));
        let client = DiscoveryClient::new(DiscoveryMode::SplitPir, vec![shard_a, shard_b], [15u8; 32])
            .expect("the client is built");
        let slot = client.resolve_keyword("file7").expect("the keyword resolves");
        assert_eq!(slot.magnet, [7u8; crate::torrent::CONTENT_ID_LEN]);
        let wiped = WIPED_PIR.with(|watch| watch.borrow_mut().take().unwrap());
        let block_len = client.shape().bucket_capacity * KEYWORD_ENTRY_LEN;
        let lengths: Vec<usize> = wiped.iter().map(Vec::len).collect();
        // Keyword query: the two answers and the block, then the two
        // scalar vectors.  Slot query: the two answers and the raw slot,
        // then the two scalar vectors.
        assert_eq!(
            lengths,
            vec![
                block_len, block_len, block_len,
                client.shape().bucket_count, client.shape().bucket_count,
                SLOT_LEN, SLOT_LEN, SLOT_LEN,
                client.shape().slot_count, client.shape().slot_count,
            ],
            "every buffer of both queries is wiped exactly once"
        );
        assert!(
            wiped.iter().flatten().all(|byte| *byte == 0),
            "the wipe really zeroes the buffers"
        );
        // The caller owns the result: the returned slot is intact.
        assert_ne!(slot.size, 0);
    }

    #[test]
    fn a_failed_blind_query_wipes_its_vectors() {
        // A shard that fails must not leave the query behind either:
        // whatever half failed, both scalar vectors are wiped, and a first
        // answer that already arrived is wiped with them.
        WIPED_PIR.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let failing = Arc::new(FailingKeywordShard { db: demo_db() });
        let honest = Arc::new(InProcessShard::new(demo_db()));
        let client = DiscoveryClient::new(DiscoveryMode::SplitPir, vec![failing, honest], [16u8; 32])
            .expect("the client is built");
        let error = client
            .resolve_keyword("file7")
            .expect_err("the failing shard refuses the query");
        assert!(error.to_string().contains("unreachable"), "unexpected error: {error}");
        let wiped = WIPED_PIR.with(|watch| watch.borrow_mut().take().unwrap());
        assert!(wiped.len() >= 2, "at least both scalar vectors are wiped");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn single_shard_mode_is_rejected_for_split_pir() {
        let db = demo_db();
        let shard = Arc::new(InProcessShard::new(db));
        assert!(DiscoveryClient::new(DiscoveryMode::SplitPir, vec![shard], [2u8; 32]).is_err());
    }

    #[test]
    fn the_same_shard_backend_twice_is_refused() {
        // Two entries of the list that point at the same backend are one
        // operator: it would see both halves of the query and could XOR
        // them. The refusal happens before anything is contacted.
        let shard = Arc::new(InProcessShard::new(demo_db()));
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![shard.clone(), shard],
            [11u8; 32],
        ) {
            Ok(_) => panic!("the same operator twice is not a split"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("independent operators"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn two_handles_of_the_same_shard_database_are_refused() {
        // Two wrappers of one database are still one operator, even though
        // they are two backends.
        let db = demo_db();
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(InProcessShard::new(db.clone())),
                Arc::new(InProcessShard::new(db)),
            ],
            [12u8; 32],
        ) {
            Ok(_) => panic!("the same operator twice is not a split"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("same operator"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn two_direct_shards_with_the_same_address_are_refused_before_any_connection() {
        // Both shards deny direct TCP: they cannot be contacted at all, so
        // a refusal that names the duplicate proves that the check runs
        // before anything is contacted.
        let shards: Vec<Arc<dyn PirBackend>> = vec![
            Arc::new(TcpShard::new("127.0.0.1:9")),
            Arc::new(TcpShard::new("127.0.0.1:9")),
        ];
        let error = match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [13u8; 32]) {
            Ok(_) => panic!("the same operator twice is not a split"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("same operator"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_identity_of_an_endpoint_is_its_parsed_form() {
        // A canonical identity has to fold the spellings of one endpoint:
        // an IPv4 address and its IPv4-mapped IPv6 form, the compressed
        // and the expanded IPv6 form, and the case of a name.
        assert_eq!(
            operator_address("127.0.0.1:80").as_deref(),
            Some("direct://127.0.0.1:80")
        );
        assert_eq!(
            operator_address("[::ffff:127.0.0.1]:80").as_deref(),
            Some("direct://127.0.0.1:80"),
            "a mapped address names the IPv4 endpoint"
        );
        assert_eq!(
            operator_address("[0:0:0:0:0:0:0:1]:80").as_deref(),
            Some("direct://[::1]:80"),
            "the expanded IPv6 form is the same address"
        );
        assert_eq!(
            operator_address("[::1]:80"),
            operator_address("[0:0:0:0:0:0:0:1]:80")
        );
        // A name has no canonical identity that can be computed here: it
        // would be wrong to treat its spelling as one.
        assert_eq!(operator_address("localhost:80"), None);
        assert_eq!(operator_address("example.invalid:80"), None);
        // Neither has an endpoint without a port, or with a broken one.
        assert_eq!(operator_address("127.0.0.1"), None);
        assert_eq!(operator_address("127.0.0.1:http"), None);
        assert_eq!(operator_address("127.0.0.1:99999"), None);
    }

    #[test]
    fn a_name_and_its_literal_endpoint_are_the_same_operator() {
        // `localhost` stands for the loopback of either family; a direct
        // shard that connects to the name and one that connects to the
        // address reach the same endpoint, and the check has to see it.
        let loopback = operator_host_candidates("localhost:9");
        assert!(loopback.contains(&operator_address("127.0.0.1:9").unwrap()));
        assert!(loopback.contains(&operator_address("[::1]:9").unwrap()));
        let direct = operator_host_candidates("127.0.0.1:9");
        assert_eq!(
            direct,
            vec![operator_address("127.0.0.1:9").unwrap()],
            "a literal address has exactly one candidate"
        );
        // A name that stands for nothing provable yields no candidate, and
        // then nothing is deduced.
        assert!(operator_host_candidates("example.invalid:9").is_empty());
        let shards: Vec<Arc<dyn PirBackend>> = vec![
            Arc::new(TcpShard::new("localhost:9")),
            Arc::new(TcpShard::new("example.invalid:9")),
        ];
        let error = match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [15u8; 32]) {
            Ok(_) => panic!("a denied direct shard cannot answer"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("new_allowing_direct_ip_exposure"),
            "a name without a candidate is not a collision, the denied connection is: {error}"
        );
    }

    #[test]
    fn a_name_and_the_address_it_stands_for_are_refused() {
        // The duplicate is proved by the candidates of the name, before
        // anything is contacted: both shards deny direct TCP, and the
        // refusal names the shared endpoint instead of the denied
        // connection.
        let shards: Vec<Arc<dyn PirBackend>> = vec![
            Arc::new(TcpShard::new("localhost:9")),
            Arc::new(TcpShard::new("[::1]:9")),
        ];
        let error = match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [16u8; 32]) {
            Ok(_) => panic!("the same operator twice is not a split"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("same operator"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_spellings_of_one_address_are_refused() {
        // The mapped form of an address and the address itself are one
        // endpoint, and so are the compressed and the expanded IPv6 form.
        let spellings = [
            ("[::ffff:127.0.0.1]:9", "[::ffff:7f00:1]:9"),
            ("[::1]:9", "[0:0:0:0:0:0:0:1]:9"),
            ("[::ffff:127.0.0.1]:9", "127.0.0.1:9"),
        ];
        for (first, second) in spellings {
            assert_eq!(
                operator_address(first),
                operator_address(second),
                "{first} and {second} are one endpoint"
            );
            let shards: Vec<Arc<dyn PirBackend>> = vec![
                Arc::new(TcpShard::new(first)),
                Arc::new(TcpShard::new(second)),
            ];
            match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [17u8; 32]) {
                Ok(_) => panic!("{first} and {second} are one endpoint"),
                Err(error) => assert!(
                    error.to_string().contains("same operator"),
                    "{first} and {second}: unexpected error: {error}"
                ),
            }
        }
    }

    #[test]
    fn two_distinct_direct_shards_are_not_mistaken_for_one_operator() {
        // Distinct addresses pass the duplicate check; the construction
        // then fails at the denied direct connection of the first shard,
        // not at a wrong duplicate verdict.
        let shards: Vec<Arc<dyn PirBackend>> = vec![
            Arc::new(TcpShard::new("127.0.0.1:9")),
            Arc::new(TcpShard::new("127.0.0.1:10")),
        ];
        let error = match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [14u8; 32]) {
            Ok(_) => panic!("a denied direct shard cannot answer"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("new_allowing_direct_ip_exposure"),
            "unexpected error: {error}"
        );
    }

    /// A shard that answers with a different number of slots than its
    /// database holds.
    struct LyingShard {
        db: Arc<ShardDb>,
        slots: usize,
    }

    impl PirBackend for LyingShard {
        fn slot_count(&self) -> Result<usize> {
            Ok(self.slots)
        }

        fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
            self.db.answer(scalars)
        }

        fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
            Ok(self.db.slot_digest())
        }

        fn index_parameters(&self) -> Result<IndexParameters> {
            Ok(IndexParameters {
                bucket_count: self.db.bucket_count(),
                bucket_capacity: self.db.bucket_capacity(),
                keyword_count: self.db.keyword_count(),
            })
        }

        fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
            Ok(self.db.directory_digest())
        }

        fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
            self.db.answer_buckets(scalars)
        }
        fn content_lookup(
            &self,
            content: &[u8; crate::torrent::CONTENT_ID_LEN],
        ) -> Result<Vec<u8>> {
            Ok(self.db.lookup_answer(content))
        }
        fn supports_content_lookup(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_content_id_is_resolved_without_a_prior_search() {
        // A magnet link of the public network is mapped onto a content id
        // that the client never searched for.  The lookup asks the shard
        // for the slot of that id, and the id is not a secret: it is in
        // the link that the user pasted.
        // Two databases, not two handles of one: two handles of the same
        // database are the same operator and are refused, which is what
        // the regression above proves.
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(InProcessShard::new(demo_db())),
                Arc::new(InProcessShard::new(demo_db())),
            ],
            [21u8; 32],
        )
        .expect("the client is built");
        // The slot of the third content, by its id alone.  `demo_db`
        // fills the content id of a slot with its index.
        let content = [3u8; crate::torrent::CONTENT_ID_LEN];
        let slot = client
            .resolve_content(&content)
            .expect("the lookup answers")
            .expect("the content is known");
        assert_eq!(slot.magnet, content);
        assert_eq!(slot.descriptor_id, [3u8; 16]);
        // A content that the index does not know is not an error.
        assert!(client
            .resolve_content(&[0xEEu8; crate::torrent::CONTENT_ID_LEN])
            .expect("the lookup answers")
            .is_none());
    }

    #[test]
    fn a_withdrawal_takes_the_content_out_without_shrinking_the_index() {
        // A withdrawal is a slot of the same content id with the withdrawal
        // flag, appended: nothing is erased and no position moves, so two
        // shards that took the same order of announcements and withdrawals
        // still commit to the same slot vector.
        // The database is handed over by value: `demo_db` hands out a
        // handle, and a handle is for reading - only a handler that owns its
        // index takes the writes of a directory.
        let mut db = (*demo_db()).clone();
        let content = db.slots()[0].magnet;
        let slots_before = db.slot_count();
        let digest_before = db.slot_digest();
        assert!(db.slot_of_content(&content).is_some());

        let position = db
            .retract_slot(&content)
            .expect("the withdrawal is taken")
            .expect("the content was live");
        assert_eq!(position as usize, slots_before);
        assert_eq!(db.slot_count(), slots_before + 1, "nothing was removed");
        assert_ne!(db.slot_digest(), digest_before);
        // The lookup does not find the content any more, and the answer of
        // the lookup says that it was withdrawn instead of saying nothing.
        assert!(db.slot_of_content(&content).is_none());
        let answer = db.lookup_answer(&content);
        assert!(answer.starts_with(WITHDRAWN_ANSWER));
        assert_eq!(
            decode_content_answer(&answer).expect("the answer is read"),
            Some(ContentAnswer::Withdrawn(position))
        );
        assert!(db.withdrawal_of(&content).is_some());
        // The keywords of the content leave the directory, so a search does
        // not offer a title that its publisher took back.  The demo index has
        // one keyword per slot, and only the keyword of this content goes.
        assert!(db.keywords().iter().all(|(_, slot)| *slot != position));
        assert_eq!(db.keyword_count(), 15);

        // A second withdrawal of the same content changes nothing: the
        // withdrawal of one publication is not a ban, and a repeated one is
        // not a way to grow the index.
        assert!(db
            .retract_slot(&content)
            .expect("the second withdrawal is read")
            .is_none());
        assert_eq!(db.slot_count(), slots_before + 1);
    }

    #[test]
    fn a_content_that_is_announced_again_after_a_withdrawal_is_live_again() {
        // The withdrawal of one publication is not a ban of the content: a
        // publisher that announces the same content again - a new plan, a
        // new route - is found again, at the position it was given.
        let mut db = (*demo_db()).clone();
        let content = db.slots()[0].magnet;
        let descriptor_id = db.slots()[0].descriptor_id;
        let node = db.slots()[0].provider_node;
        db.retract_slot(&content).expect("the withdrawal is taken");
        assert!(db.slot_of_content(&content).is_none());

        let fresh = IndexSlot::new(
            content,
            descriptor_id,
            node,
            [7u8; 32],
            1234,
            SLOT_FLAG_ANNOUNCED,
        );
        db.publish_slot(fresh, &["again".to_string()])
            .expect("the announcement is taken")
            .expect("the content was withdrawn, so the slot is new");
        let slot = db
            .slot_of_content(&content)
            .expect("the content is live again");
        assert_eq!(slot.provider_route, [7u8; 32]);
        assert_eq!(slot.size, 1234);
        assert!(db.withdrawal_of(&content).is_none());
    }

    #[test]
    fn the_shards_of_the_index_withdraw_a_content_together() {
        // The client hands the withdrawal to every shard in the same order,
        // exactly like an announcement: two shards that took it hold the same
        // index, so a client that asks either of them gets the same answer.
        // Two handlers of two databases: the two operators of the deployment
        // hold two indexes of their own, and the directory is what makes
        // them agree.
        let demo = demo_db();
        let handler = Arc::new(ShardHandler::new(demo.clone()));
        let other = Arc::new(ShardHandler::new(demo));
        let left = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![handler.clone(), other.clone()],
            [31u8; 32],
        )
        .expect("the client is built");
        let content = demo_db().slots()[1].magnet;
        assert!(left
            .retract(&content)
            .expect("the withdrawal reaches the shards"));
        assert_eq!(handler.slot_digest(), other.slot_digest());
        assert!(left.resolve_content(&content).is_err());
        // A content that the shards do not hold is not a withdrawal.
        assert!(!left
            .retract(&[0xEEu8; crate::torrent::CONTENT_ID_LEN])
            .expect("the shards read the withdrawal"));
    }

    #[test]
    fn a_content_lookup_answers_with_the_slot_of_the_content() {
        let db = demo_db();
        let slot = db
            .slot_of_content(&[5u8; crate::torrent::CONTENT_ID_LEN])
            .expect("the content is in the index");
        assert_eq!(slot.magnet, [5u8; crate::torrent::CONTENT_ID_LEN]);
        // The index counts one entry per content, not one per slot.
        assert_eq!(db.content_count(), db.slot_count());
        // A content that is announced twice is answered with the first
        // announcement: a lookup must not flip between two providers.
        let mut slots = db.slots().to_vec();
        let mut second = slots[0].clone();
        second.descriptor_id = [0xAAu8; 16];
        slots.push(second);
        let twice = ShardDb::build(slots, &HashMap::new());
        let first = twice
            .slot_of_content(&db.slots()[0].magnet)
            .expect("the content is in the index");
        assert_eq!(first.descriptor_id, db.slots()[0].descriptor_id);
    }

    #[test]
    fn a_deployment_without_the_lookup_says_so() {
        // A shard of the first protocol version does not know the
        // operation: the client names the missing feature instead of
        // turning it into a protocol error.
        struct OldShard {
            db: Arc<ShardDb>,
        }
        impl PirBackend for OldShard {
            fn slot_count(&self) -> Result<usize> {
                Ok(self.db.slot_count())
            }
            fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer(scalars)
            }
            fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.slot_digest())
            }
            fn index_parameters(&self) -> Result<IndexParameters> {
                Ok(IndexParameters {
                    bucket_count: self.db.bucket_count(),
                    bucket_capacity: self.db.bucket_capacity(),
                    keyword_count: self.db.keyword_count(),
                })
            }
            fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.directory_digest())
            }
            fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer_buckets(scalars)
            }
            fn content_lookup(
                &self,
                _content: &[u8; crate::torrent::CONTENT_ID_LEN],
            ) -> Result<Vec<u8>> {
                Err(Error::Unsupported(
                    "the shard does not know the lookup of a content id".into(),
                ))
            }
        }
        let db = demo_db();
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(OldShard { db: db.clone() }),
                Arc::new(OldShard { db }),
            ],
            [22u8; 32],
        )
        .expect("the client is built");
        let error = client
            .resolve_content(&[3u8; crate::torrent::CONTENT_ID_LEN])
            .expect_err("the deployment cannot resolve a content id");
        assert!(
            error.to_string().contains("only be searched by keyword"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_lookup_that_answers_with_another_content_is_refused() {
        // A shard that answers a lookup with the slot of another content
        // would send the client to another content: the answer is bound to
        // the id that was asked for.
        struct WrongShard {
            db: Arc<ShardDb>,
        }
        impl PirBackend for WrongShard {
            fn slot_count(&self) -> Result<usize> {
                Ok(self.db.slot_count())
            }
            fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer(scalars)
            }
            fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.slot_digest())
            }
            fn index_parameters(&self) -> Result<IndexParameters> {
                Ok(IndexParameters {
                    bucket_count: self.db.bucket_count(),
                    bucket_capacity: self.db.bucket_capacity(),
                    keyword_count: self.db.keyword_count(),
                })
            }
            fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.directory_digest())
            }
            fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer_buckets(scalars)
            }
            fn content_lookup(
                &self,
                _content: &[u8; crate::torrent::CONTENT_ID_LEN],
            ) -> Result<Vec<u8>> {
                Ok(self.db.slots()[0].to_bytes().to_vec())
            }
            fn supports_content_lookup(&self) -> bool {
                true
            }
        }
        let db = demo_db();
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(WrongShard { db: db.clone() }),
                Arc::new(WrongShard { db }),
            ],
            [23u8; 32],
        )
        .expect("the client is built");
        let error = client
            .resolve_content(&[7u8; crate::torrent::CONTENT_ID_LEN])
            .expect_err("the answer names another content");
        assert!(
            error.to_string().contains("another content"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_shard_that_holds_another_index_is_refused() {
        // The client combines the answers of two shards, and the
        // combination only describes the slot that was asked for if both of
        // them hold the same index.  A shard that is behind would answer
        // for another keyword, and the client would not see it at the
        // moment of the query.
        let db = demo_db();
        let mut keywords = HashMap::new();
        keywords.insert("file0".to_string(), 0u32);
        let other = Arc::new(ShardDb::build(db.slots().to_vec(), &keywords));
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(InProcessShard::new(db.clone())),
                Arc::new(InProcessShard::new(other)),
            ],
            [7u8; 32],
        );
        let error = match client {
            Ok(_) => panic!("the shards do not hold the same index"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("directory"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn an_index_that_announces_too_many_slots_is_refused() {
        // The size of the index decides the size of the blind query: a shard
        // that announces a huge index must not make the client allocate that
        // amount of memory.  The refusal happens when the client is built,
        // before a single scalar is sent.
        let db = demo_db();
        let lying = Arc::new(LyingShard {
            db: db.clone(),
            slots: u32::MAX as usize,
        });
        let honest = Arc::new(LyingShard { db: db.clone(), slots: 16 });
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![lying, honest],
            [3u8; 32],
        ) {
            Ok(_) => panic!("the index is too large"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("slots"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn an_index_with_too_many_slots_is_refused_before_the_query() {
        // The bound is checked before anything is allocated, so the refusal
        // costs nothing.
        let db = demo_db();
        let lying = Arc::new(LyingShard {
            db: db.clone(),
            slots: MAX_INDEX_SLOTS + 1,
        });
        let honest = Arc::new(LyingShard { db: db.clone(), slots: 16 });
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![lying, honest],
            [4u8; 32],
        ) {
            Ok(_) => panic!("the index is too large"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("slots"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_shard_that_holds_another_copy_of_the_slots_is_refused() {
        // The keyword directory and the number of slots can be the same
        // while the slots themselves differ: the shard answers for another
        // content and the client finds out only when the descriptor of the
        // provider does not match the content id.  The commitment of the
        // slot vector lets the client see that a shard drifted when it
        // starts, before it asks for anything.
        let db = demo_db();
        let mut keywords = HashMap::new();
        for index in 0..16u32 {
            keywords.insert(format!("file{index}"), index);
        }
        // The same keywords and the same number of slots, but one slot
        // holds another content.
        let mut slots = db.slots().to_vec();
        let mut other = slots[7].to_bytes();
        other[0] ^= 0xff;
        slots[7] = IndexSlot::from_bytes(&other);
        let other_db = Arc::new(ShardDb::build(slots, &keywords));
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(InProcessShard::new(db.clone())),
                Arc::new(InProcessShard::new(other_db)),
            ],
            [8u8; 32],
        ) {
            Ok(_) => panic!("the shards do not hold the same index"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("same index"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_shard_that_holds_another_number_of_slots_is_refused() {
        // The blind query carries one scalar per slot, and the client
        // sends the same query to the two shards it picked.  A shard that
        // holds a different number of slots would answer with a vector of
        // a different length, and the client would read that as a broken
        // answer instead of as a shard that holds another index.
        let db = demo_db();
        let honest = Arc::new(LyingShard { db: db.clone(), slots: 16 });
        let other = Arc::new(LyingShard { db: db.clone(), slots: 8 });
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![honest, other],
            [6u8; 32],
        ) {
            Ok(_) => panic!("the shards do not hold the same index"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("slots"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_keyword_that_points_outside_of_the_index_does_not_panic() {
        // A broken database must not take the process down with it.
        let mut slots = Vec::new();
        for i in 0..4u32 {
            slots.push(IndexSlot::new(
                [i as u8; crate::torrent::CONTENT_ID_LEN],
                [i as u8; 16],
                crate::transport::NodeId::from_public_key(&[i as u8; 32]),
                [i as u8; 32],
                1024,
                0,
            ));
        }
        let mut keyword_map = HashMap::new();
        keyword_map.insert("broken".to_string(), 99);
        keyword_map.insert("fine".to_string(), 2);
        let db = Arc::new(ShardDb::build(slots.clone(), &keyword_map));
        // The broken keyword is dropped when the database is built.
        assert_eq!(db.keywords().len(), 1);
        // The intact keyword still resolves. The two shards are two
        // operators that hold the same copy of the index.
        let shard_a = Arc::new(InProcessShard::new(db));
        let shard_b = Arc::new(InProcessShard::new(Arc::new(ShardDb::build(
            slots.clone(),
            &keyword_map,
        ))));
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![shard_a, shard_b],
            [6u8; 32],
        )
        .expect("the client is built");
        assert!(client.resolve_keyword("broken").is_err());
        let slot = client.resolve_keyword("fine").expect("the keyword resolves");
        assert_eq!(slot.size, 1024);

        // A database that is built by hand and points outside of the slot
        // vector is refused as well, it does not panic either.
        // The entries are what a shard holds, the view is derived from
        // them: a keyword that points outside of the slot vector is the
        // only way a database is broken by hand, and the derivation is the
        // same for both copies.
        let broken = ShardDb::from_entries(ShardEntries {
            slots: slots.clone(),
            keywords: vec![(keyword_hash("broken"), 99)],
        });
        let broken_again = ShardDb::from_entries(ShardEntries {
            slots,
            keywords: vec![(keyword_hash("broken"), 99)],
        });
        let client = DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![
                Arc::new(InProcessShard::new(Arc::new(broken))),
                Arc::new(InProcessShard::new(Arc::new(broken_again))),
            ],
            [7u8; 32],
        )
        .expect("the client is built");
        assert!(
            client.resolve_keyword("broken").is_err(),
            "the keyword points outside of the index"
        );
    }

    #[test]
    fn a_directory_with_too_many_buckets_is_refused() {
        // The number of buckets is the length of the blind keyword query:
        // a shard that announces a huge number of buckets must not make
        // the client allocate that amount of memory.  The refusal happens
        // when the client is built, before a single scalar is sent.
        struct HugeDirectory;
        impl PirBackend for HugeDirectory {
            fn slot_count(&self) -> Result<usize> {
                Ok(1)
            }
            fn blind_query(&self, _scalars: &[u8]) -> Result<Vec<u8>> {
                Ok(vec![0u8; SLOT_LEN])
            }
            fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok([0u8; SLOT_DIGEST_LEN])
            }
            fn index_parameters(&self) -> Result<IndexParameters> {
                Ok(IndexParameters {
                    bucket_count: MAX_BUCKETS + 1,
                    bucket_capacity: BUCKET_CAPACITY,
                    keyword_count: 1,
                })
            }
            fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok([0u8; SLOT_DIGEST_LEN])
            }
            fn blind_keyword_query(&self, _scalars: &[u8]) -> Result<Vec<u8>> {
                Ok(vec![0u8; BUCKET_CAPACITY * KEYWORD_ENTRY_LEN])
            }
            fn content_lookup(
                &self,
                _content: &[u8; crate::torrent::CONTENT_ID_LEN],
            ) -> Result<Vec<u8>> {
                Ok(Vec::new())
            }
            fn supports_content_lookup(&self) -> bool {
                true
            }
        }
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![Arc::new(HugeDirectory), Arc::new(HugeDirectory)],
            [5u8; 32],
        ) {
            Ok(_) => panic!("the directory is too large"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("buckets"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_shard_that_announces_another_layout_of_the_directory_is_refused() {
        // The shards have to cut the directory in the same way, or the
        // combination of their answers is a mixture and the keyword of the
        // client is not found in it.
        struct OtherLayout {
            db: Arc<ShardDb>,
        }
        impl PirBackend for OtherLayout {
            fn slot_count(&self) -> Result<usize> {
                Ok(self.db.slot_count())
            }
            fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer(scalars)
            }
            fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.slot_digest())
            }
            fn index_parameters(&self) -> Result<IndexParameters> {
                Ok(IndexParameters {
                    bucket_count: self.db.bucket_count() + 1,
                    bucket_capacity: self.db.bucket_capacity(),
                    keyword_count: self.db.keyword_count(),
                })
            }
            fn directory_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok(self.db.directory_digest())
            }
            fn blind_keyword_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
                self.db.answer_buckets(scalars)
            }
            fn content_lookup(
                &self,
                content: &[u8; crate::torrent::CONTENT_ID_LEN],
            ) -> Result<Vec<u8>> {
                Ok(self.db.lookup_answer(content))
            }
            fn supports_content_lookup(&self) -> bool {
                true
            }
        }
        let db = demo_db();
        let honest = Arc::new(InProcessShard::new(db.clone()));
        let other = Arc::new(OtherLayout { db: db.clone() });
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![honest, other],
            [5u8; 32],
        ) {
            Ok(_) => panic!("the shards do not hold the same index"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("same index"),
            "unexpected error: {error}"
        );
    }

    /// A reader that hands out a fixed number of bytes and then stops.
    ///
    /// It remembers the largest buffer it was asked to fill, so a test can
    /// see how much memory the reader of a body is willing to reserve.
    struct ShortReader {
        data: Vec<u8>,
        largest_read: usize,
    }

    impl Read for ShortReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.largest_read = self.largest_read.max(buffer.len());
            if self.data.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the peer stopped talking",
                ));
            }
            let take = buffer.len().min(self.data.len());
            buffer[..take].copy_from_slice(&self.data[..take]);
            self.data.drain(..take);
            Ok(take)
        }
    }

    #[test]
    fn a_body_is_read_in_pieces_and_is_not_reserved() {
        // The length of a body comes from the peer.  A peer that announces
        // sixteen megabytes and sends nine bytes must not make the reader
        // reserve sixteen megabytes of memory: the body is read in pieces,
        // and the memory grows with the bytes that really arrive.
        let mut reader = ShortReader {
            data: vec![7u8; 9],
            largest_read: 0,
        };
        let outcome = read_framed_body(&mut reader, 16 * 1024 * 1024);

        assert!(
            outcome.is_err(),
            "a body that does not arrive is an error"
        );
        assert!(
            reader.largest_read <= FRAME_PIECE,
            "the reader asked for {} bytes at once",
            reader.largest_read
        );
    }

    #[test]
    fn a_body_that_arrives_is_read_completely() {
        // The reader does not lose a byte of a body that really arrives.
        let payload: Vec<u8> = (0..5000u32).map(|value| (value % 251) as u8).collect();
        let mut reader = ShortReader {
            data: payload.clone(),
            largest_read: 0,
        };
        let body = read_framed_body(&mut reader, payload.len()).expect("the body arrives");
        assert_eq!(body, payload);
        assert!(
            reader.largest_read <= FRAME_PIECE,
            "the reader asked for {} bytes at once",
            reader.largest_read
        );
    }

    #[test]
    fn an_empty_body_is_read_without_a_piece() {
        // A body of zero bytes is legitimate, it must not make the reader
        // ask for anything at all.
        let mut reader = ShortReader {
            data: Vec::new(),
            largest_read: 0,
        };
        let body = read_framed_body(&mut reader, 0).expect("an empty body is not an error");
        assert!(body.is_empty());
        assert_eq!(reader.largest_read, 0);
    }

    #[test]
    fn direct_tcp_shard_denies_every_operation_before_connecting() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a local observer listens");
        listener.set_nonblocking(true).expect("nonblocking accept");
        let address = listener.local_addr().expect("the address is known").to_string();
        let shard = TcpShard::new(address.clone());
        let results = [
            shard.slot_count().map(|_| ()),
            shard.blind_query(&[1]).map(|_| ()),
            shard.slot_digest().map(|_| ()),
            shard.index_parameters().map(|_| ()),
            shard.directory_digest().map(|_| ()),
            shard.blind_keyword_query(&[1]).map(|_| ()),
        ];
        for result in results {
            let error = result.expect_err("the direct shard requires explicit permission");
            assert!(matches!(&error, Error::Unsupported(_)));
            assert!(error.to_string().contains("new_allowing_direct_ip_exposure"));
        }
        // Two different addresses: the duplicate-operator check passes, and
        // the construction has to fail at the consent guard of the first
        // shard instead.
        let shards: Vec<Arc<dyn PirBackend>> = vec![
            Arc::new(TcpShard::new(address.clone())),
            Arc::new(TcpShard::new("127.0.0.1:1")),
        ];
        let error = match DiscoveryClient::new(DiscoveryMode::SplitPir, shards, [1u8; 32]) {
            Ok(_) => panic!("constructing a discovery client must not bypass the guard"),
            Err(error) => error,
        };
        assert!(matches!(&error, Error::Unsupported(_)));
        assert!(error.to_string().contains("new_allowing_direct_ip_exposure"));
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("a denied shard contacted the listener: {other:?}"),
        }

        // Even an unresolvable name fails with the consent error, before
        // TcpStream::connect could ask the system resolver to resolve it.
        let error = TcpShard::new("privacy-test.invalid:1234")
            .slot_count()
            .expect_err("a hostname also requires permission");
        assert!(matches!(&error, Error::Unsupported(_)));
    }

    #[test]
    fn explicit_direct_tcp_permission_allows_a_valid_shard_response() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a local shard listens");
        let address = listener.local_addr().expect("the address is known");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("the opted-in client connects");
            let mut header = [0u8; 9];
            stream.read_exact(&mut header).expect("the header arrives");
            assert_eq!(&header[..4], SHARD_MAGIC);
            assert_eq!(header[4], OP_SLOT_COUNT);
            let mut response = Vec::new();
            response.extend_from_slice(SHARD_MAGIC);
            response.push(OP_SLOT_COUNT);
            response.extend_from_slice(&4u32.to_le_bytes());
            response.extend_from_slice(&7u32.to_le_bytes());
            stream.write_all(&response).expect("the answer is sent");
        });
        let shard = TcpShard::new_allowing_direct_ip_exposure(address.to_string());
        assert_eq!(shard.slot_count().expect("the answer arrives"), 7);
        server.join().expect("the shard finishes");
    }

    #[test]
    fn a_shard_that_answers_another_operation_is_refused() {
        // The answer of a shard names the operation it belongs to.  A shard
        // that answers a blind query with the slot count would be read as
        // an answer of the query, and the client would combine two
        // different things into one slot.
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the listener binds");
        let address = listener.local_addr().expect("the address is known");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a client connects");
            let mut header = [0u8; 9];
            stream.read_exact(&mut header).expect("the header arrives");
            // The answer names the operation 0x01 although the client
            // asked for the operation 0x02.
            let mut response = Vec::new();
            response.extend_from_slice(SHARD_MAGIC);
            response.push(0x01);
            response.extend_from_slice(&4u32.to_le_bytes());
            response.extend_from_slice(&[0u8; 4]);
            stream.write_all(&response).expect("the answer is sent");
            stream.flush().expect("the answer is flushed");
        });

        let shard = TcpShard::new_allowing_direct_ip_exposure(address.to_string());
        let error = shard
            .blind_query(&[1u8; 8])
            .expect_err("an answer of another operation is refused");
        assert!(
            error.to_string().contains("operation"),
            "unexpected error: {error}"
        );
        server.join().expect("the server finishes");
    }
}

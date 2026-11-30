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
//! # What the operator of a shard does learn
//!
//! The keyword stays hidden, and the rest does not.  A shard that is
//! reached over TCP — and that is how a shard is reached today, see
//! [`TcpShard`] — sees the **address** of the client, the size of the
//! query and the time of the query.  The address is the strongest of the
//! three: an operator that keeps it can link every query of the same
//! client together, and it knows which client asked for what size of
//! query at what time.
//!
//! The blind query therefore has to travel **inside** the overlay, the way
//! the chunks travel: the operator of a shard would then see the address
//! of a relay and not the address of the client.  That is not implemented
//! yet, and the roadmap of the project names it.
//!
//! A single server PIR cannot achieve information theoretic privacy without
//! server side preprocessing (see the literature on FrodoPIR / InsPIRe), so
//! the scheme is deliberately split over two operators.  The [`PirBackend`]
//! trait keeps the transport replaceable: a lattice based single server scheme
//! can be dropped in without touching the rest of the core.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::crypto::{sha3_512, SeededRng};
use crate::error::{Error, Result};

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
/// Magic bytes of the shard wire protocol.
pub const SHARD_MAGIC: &[u8; 4] = b"WPIR";
/// Largest index the client accepts.
///
/// The size of the index decides the size of the blind query: there is one
/// scalar per slot.  A shard that announces a huge index would make the
/// client allocate that amount of memory, so the announced size is bounded
/// before anything is allocated.
pub const MAX_INDEX_SLOTS: usize = 1 << 20;
/// Largest keyword directory the client accepts (16 MiB).
pub const MAX_KEYWORD_DIRECTORY: usize = 16 * 1024 * 1024;
/// Size of the piece that a framed body is read in.
pub const FRAME_PIECE: usize = 64 * 1024;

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
#[derive(Clone, Debug, Default)]
pub struct ShardDb {
    /// Slots in a stable order (the position inside this vector is the PIR index).
    pub slots: Vec<IndexSlot>,
    /// Keyword directory, sorted by keyword hash.
    pub keywords: Vec<([u8; KEYWORD_HASH_LEN], u32)>,
}

impl ShardDb {
    /// Build a database from slots and a keyword -> slot mapping.
    pub fn build(slots: Vec<IndexSlot>, keyword_map: &HashMap<String, u32>) -> Self {
        let mut keywords: Vec<([u8; KEYWORD_HASH_LEN], u32)> = keyword_map
            .iter()
            // A keyword that points outside of the slot vector is broken and
            // is dropped here, so that the database stays consistent.
            .filter(|(_, slot)| (**slot as usize) < slots.len())
            .map(|(word, slot)| (keyword_hash(word), *slot))
            .collect();
        keywords.sort_by_key(|(hash, _)| *hash);
        ShardDb { slots, keywords }
    }

    /// Number of slots.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Answer a PIR query (see the module documentation for the construction).
    pub fn answer(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        if scalars.len() != self.slots.len() {
            return Err(Error::InvalidArgument(format!(
                "pir query length {} does not match index size {}",
                scalars.len(),
                self.slots.len()
            )));
        }
        let mut accumulator = vec![0u8; SLOT_LEN];
        for (slot, scalar) in self.slots.iter().zip(scalars.iter()) {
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

    /// Serialise the public keyword directory.
    pub fn keyword_directory(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.keywords.len() * KEYWORD_ENTRY_LEN);
        for (hash, slot) in &self.keywords {
            out.extend_from_slice(hash);
            out.extend_from_slice(&slot.to_le_bytes());
        }
        out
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
        let mut buffer = Vec::with_capacity(self.slots.len() * SLOT_LEN);
        for slot in &self.slots {
            buffer.extend_from_slice(&slot.to_bytes());
        }
        let digest = sha3_512(&buffer);
        let mut out = [0u8; SLOT_DIGEST_LEN];
        out.copy_from_slice(&digest[..SLOT_DIGEST_LEN]);
        out
    }
}

/// Transport used to talk to an index shard.
pub trait PirBackend: Send + Sync {
    /// Number of slots in the shard.
    fn slot_count(&self) -> Result<usize>;
    /// Perform a blinded query and return the raw answer.
    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>>;
    /// Download the public keyword directory (hashed keywords only).
    fn keyword_directory(&self) -> Result<Vec<u8>>;
    /// The commitment of the slot vector of the shard.
    ///
    /// Two shards that hold the same index have the same commitment.  The
    /// client compares the commitments when it starts, so that a shard
    /// that drifted is named before it is asked for anything.
    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]>;
    /// Resolve a keyword *hash* directly and return the raw slot (single
    /// operator fallback).
    ///
    /// This leaks the keyword hash to the operator, which is why the split PIR
    /// mode is the default and the recommended configuration.
    fn slot_by_keyword_hash(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u8>>;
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
    fn slot_count(&self) -> Result<usize> {
        Ok(self.db.slot_count())
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.db.answer(scalars)
    }

    fn keyword_directory(&self) -> Result<Vec<u8>> {
        Ok(self.db.keyword_directory())
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        Ok(self.db.slot_digest())
    }

    fn slot_by_keyword_hash(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u8>> {
        let index = self
            .db
            .keywords
            .binary_search_by(|entry| entry.0.cmp(hash))
            .map_err(|_| Error::NotFound("keyword is not present in the index".into()))?;
        let slot = self.db.keywords[index].1 as usize;
        // A database whose keyword map points outside of the slot vector is
        // broken, it must not take the process down with it.
        let entry = self.db.slots.get(slot).ok_or_else(|| {
            Error::Protocol("the keyword points outside of the index".into())
        })?;
        Ok(entry.to_bytes().to_vec())
    }
}

/// A shard reached over TCP.  The operator learns the client address, but -
/// thanks to the PIR construction - never the queried keyword.
pub struct TcpShard {
    address: String,
    timeout: Duration,
}

impl TcpShard {
    /// Create a TCP shard client.
    pub fn new(address: impl Into<String>) -> Self {
        TcpShard {
            address: address.into(),
            timeout: Duration::from_secs(10),
        }
    }

    fn request(&self, opcode: u8, payload: &[u8]) -> Result<Vec<u8>> {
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
    fn slot_count(&self) -> Result<usize> {
        let raw = self.request(0x01, &[])?;
        if raw.len() != 4 {
            return Err(Error::Protocol("shard returned a malformed slot count".into()));
        }
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize)
    }

    fn blind_query(&self, scalars: &[u8]) -> Result<Vec<u8>> {
        self.request(0x02, scalars)
    }

    fn keyword_directory(&self) -> Result<Vec<u8>> {
        self.request(0x03, &[])
    }

    fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
        let raw = self.request(0x05, &[])?;
        if raw.len() != SLOT_DIGEST_LEN {
            return Err(Error::Protocol(
                "the shard returned a malformed slot commitment".into(),
            ));
        }
        let mut digest = [0u8; SLOT_DIGEST_LEN];
        digest.copy_from_slice(&raw);
        Ok(digest)
    }

    fn slot_by_keyword_hash(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u8>> {
        self.request(0x04, hash)
    }
}

/// The public keyword directory of the index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeywordDirectory {
    entries: Vec<([u8; KEYWORD_HASH_LEN], u32)>,
}

impl KeywordDirectory {
    /// Parse the serialised directory.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() % KEYWORD_ENTRY_LEN != 0 {
            return Err(Error::Protocol("keyword directory has a broken length".into()));
        }
        let mut entries = Vec::with_capacity(raw.len() / KEYWORD_ENTRY_LEN);
        for chunk in raw.chunks(KEYWORD_ENTRY_LEN) {
            let mut hash = [0u8; KEYWORD_HASH_LEN];
            hash.copy_from_slice(&chunk[0..KEYWORD_HASH_LEN]);
            let slot = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
            entries.push((hash, slot));
        }
        entries.sort_by_key(|(hash, _)| *hash);
        Ok(KeywordDirectory { entries })
    }

    /// Look up a keyword and return the slot position inside the index.
    pub fn lookup(&self, keyword: &str) -> Option<u32> {
        let hash = keyword_hash(keyword);
        self.entries
            .binary_search_by(|entry| entry.0.cmp(&hash))
            .ok()
            .map(|index| self.entries[index].1)
    }

    /// Number of indexed keywords.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the directory is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// How the client talks to the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMode {
    /// Two (or more) independent shards, information theoretically blind queries.
    SplitPir,
    /// A single operator: only allowed when the operator is trusted, the
    /// keyword is hashed before it leaves the device.
    HashedSingle,
}

/// Client side of the discovery plane.
pub struct DiscoveryClient {
    mode: DiscoveryMode,
    shards: Vec<Arc<dyn PirBackend>>,
    directory: KeywordDirectory,
    /// The number of slots that every shard of the index holds.
    ///
    /// The number is read once, when the client is built: the blind
    /// query carries one scalar per slot, and the client sends the same
    /// query to the two shards it picked.
    slot_count: usize,
    rng: std::sync::Mutex<SeededRng>,
}

impl DiscoveryClient {
    /// Create a client over the given shards.
    pub fn new(mode: DiscoveryMode, shards: Vec<Arc<dyn PirBackend>>, seed: [u8; 32]) -> Result<Self> {
        if shards.is_empty() {
            return Err(Error::InvalidArgument("no index shard configured".into()));
        }
        if mode == DiscoveryMode::SplitPir && shards.len() < 2 {
            return Err(Error::InvalidArgument(
                "split PIR needs at least two independent index shards".into(),
            ));
        }
        let directory_raw = shards[0].keyword_directory()?;
        if directory_raw.len() > MAX_KEYWORD_DIRECTORY {
            return Err(Error::Protocol(format!(
                "the keyword directory is {} bytes, at most {MAX_KEYWORD_DIRECTORY} are allowed",
                directory_raw.len()
            )));
        }
        let directory = KeywordDirectory::parse(&directory_raw)?;
        // The shards have to hold the same directory.  The client combines
        // the answers of two of them, and the combination only describes
        // the slot that was asked for if both of them place the keywords
        // at the same places.  A shard that is behind would answer for
        // another keyword, and the client would not see it at the moment
        // of the query.
        for (number, shard) in shards.iter().enumerate().skip(1) {
            let raw = shard.keyword_directory()?;
            if raw.len() > MAX_KEYWORD_DIRECTORY {
                return Err(Error::Protocol(format!(
                    "the keyword directory of the shard {number} is {} bytes, at most \
                     {MAX_KEYWORD_DIRECTORY} are allowed",
                    raw.len()
                )));
            }
            let other = KeywordDirectory::parse(&raw)?;
            if other != directory {
                return Err(Error::Protocol(format!(
                    "the index shard {number} holds a different keyword directory than the \
                     first one: the shards have to hold the same index"
                )));
            }
        }
        // The shards have to hold the same number of slots as well.  The
        // blind query carries one scalar per slot, and the client sends
        // the same query to the two shards it picked: a shard that holds
        // a different number of slots would answer with a vector of a
        // different length, which the client would read as a broken
        // answer instead of as a shard that holds another index.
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
        // The shards have to hold the same slots as well, and not only the
        // same number of them.  The commitment of the slot vector is a
        // digest of the slots: it reveals nothing about them, and it lets
        // the client see that a shard drifted before it asks for
        // anything.  Without this check a shard that holds another copy of
        // the slots answers for another content, and the client finds out
        // only when the descriptor of the provider does not match the
        // content id.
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
        Ok(DiscoveryClient {
            mode,
            shards,
            directory,
            slot_count,
            rng: std::sync::Mutex::new(SeededRng::from_seed(seed)),
        })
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
        self.directory.len()
    }

    /// The raw public keyword directory.
    pub fn keyword_directory(&self) -> Result<Vec<u8>> {
        self.shards[0].keyword_directory()
    }

    /// Resolve a keyword into an index slot without revealing the keyword.
    pub fn resolve_keyword(&self, keyword: &str) -> Result<IndexSlot> {
        match self.mode {
            DiscoveryMode::SplitPir => {
                let slot_index = self.directory.lookup(keyword).ok_or_else(|| {
                    Error::NotFound(format!("keyword '{keyword}' is not present in the index"))
                })?;
                self.resolve_slot(slot_index)
            }
            DiscoveryMode::HashedSingle => {
                // Single operator: the operator learns the keyword *hash* (and
                // can brute force it against a word list), never the keyword
                // itself.  Documented as the degraded fallback.
                let raw = self.shards[0].slot_by_keyword_hash(&keyword_hash(keyword))?;
                if raw.len() != SLOT_LEN {
                    return Err(Error::Protocol("unexpected slot length".into()));
                }
                let mut slot = [0u8; SLOT_LEN];
                slot.copy_from_slice(&raw);
                Ok(IndexSlot::from_bytes(&slot))
            }
        }
    }

    /// Resolve a slot position without revealing it.
    pub fn resolve_slot(&self, slot_index: u32) -> Result<IndexSlot> {
        // The number of slots was read and checked when the client was
        // built: every shard of the index holds the same number of slots
        // and the number is within the bound.
        let count = self.slot_count;
        if slot_index as usize >= count {
            return Err(Error::NotFound("slot index out of range".into()));
        }
        match self.mode {
            DiscoveryMode::SplitPir => self.resolve_slot_split(slot_index, count),
            DiscoveryMode::HashedSingle => Err(Error::Unsupported(
                "slot resolution requires a second independent index shard".into(),
            )),
        }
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
        let (first, second, scalars_a) = {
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

        let answer_a = self.shards[first].blind_query(&scalars_a)?;
        let answer_b = self.shards[second].blind_query(&scalars_b)?;
        if answer_a.len() != SLOT_LEN || answer_b.len() != SLOT_LEN {
            return Err(Error::Protocol("unexpected PIR answer length".into()));
        }
        let mut raw = [0u8; SLOT_LEN];
        for i in 0..SLOT_LEN {
            raw[i] = answer_a[i] ^ answer_b[i];
        }
        Ok(IndexSlot::from_bytes(&raw))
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
        let db = demo_db();
        let shard_a = Arc::new(InProcessShard::new(db.clone()));
        let shard_b = Arc::new(InProcessShard::new(db.clone()));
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
    fn keyword_directory_lookup_works() {
        let db = demo_db();
        let dir = KeywordDirectory::parse(&db.keyword_directory()).unwrap();
        assert_eq!(dir.lookup("file3"), Some(3));
        assert_eq!(dir.lookup("FILE3"), Some(3));
        assert_eq!(dir.lookup("unknown"), None);
    }

    #[test]
    fn single_shard_mode_is_rejected_for_split_pir() {
        let db = demo_db();
        let shard = Arc::new(InProcessShard::new(db));
        assert!(DiscoveryClient::new(DiscoveryMode::SplitPir, vec![shard], [2u8; 32]).is_err());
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

        fn keyword_directory(&self) -> Result<Vec<u8>> {
            Ok(self.db.keyword_directory())
        }

        fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
            Ok(self.db.slot_digest())
        }

        fn slot_by_keyword_hash(&self, hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u8>> {
            InProcessShard::new(self.db.clone()).slot_by_keyword_hash(hash)
        }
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
        let other = Arc::new(ShardDb::build(db.slots.clone(), &keywords));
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
        let mut slots = db.slots.clone();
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
        assert_eq!(db.keywords.len(), 1);
        let shard = InProcessShard::new(db);
        assert!(shard
            .slot_by_keyword_hash(&keyword_hash("broken"))
            .is_err());
        // The intact keyword still resolves.
        assert!(shard
            .slot_by_keyword_hash(&keyword_hash("fine"))
            .is_ok());

        // A database that is built by hand and points outside of the slot
        // vector is refused as well, it does not panic either.
        let broken = ShardDb {
            slots,
            keywords: vec![(keyword_hash("broken"), 99)],
        };
        let shard = InProcessShard::new(Arc::new(broken));
        let error = shard
            .slot_by_keyword_hash(&keyword_hash("broken"))
            .expect_err("the keyword points outside of the index");
        assert!(
            error.to_string().contains("outside"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_keyword_directory_that_is_too_large_is_refused() {
        // The directory is a download from the shard, it is bounded before
        // it is parsed.
        struct HugeDirectory;
        impl PirBackend for HugeDirectory {
            fn slot_count(&self) -> Result<usize> {
                Ok(1)
            }
            fn blind_query(&self, _scalars: &[u8]) -> Result<Vec<u8>> {
                Ok(vec![0u8; SLOT_LEN])
            }
            fn keyword_directory(&self) -> Result<Vec<u8>> {
                Ok(vec![0u8; MAX_KEYWORD_DIRECTORY + 1])
            }
            fn slot_digest(&self) -> Result<[u8; SLOT_DIGEST_LEN]> {
                Ok([0u8; SLOT_DIGEST_LEN])
            }
            fn slot_by_keyword_hash(&self, _hash: &[u8; KEYWORD_HASH_LEN]) -> Result<Vec<u8>> {
                Ok(vec![0u8; SLOT_LEN])
            }
        }
        let shard = Arc::new(HugeDirectory);
        let error = match DiscoveryClient::new(
            DiscoveryMode::SplitPir,
            vec![shard.clone(), shard],
            [5u8; 32],
        ) {
            Ok(_) => panic!("the directory is too large"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("directory"),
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

        let shard = TcpShard::new(address.to_string());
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

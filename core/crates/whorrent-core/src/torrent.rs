//! Content model: magnet links, descriptors and chunk plans.
//!
//! Whorrent does **not** implement the BitTorrent wire protocol.  The
//! architecture deliberately replaces it with private routed channels, so the
//! container format is private as well:
//!
//! * a *magnet* carries the content id (32 byte SHA3-256 of the descriptor)
//!   and a 20 byte secret that unlocks the encrypted descriptor,
//! * the *descriptor* carries the name, the size and the SHA3-256 hash of
//!   every chunk,
//! * the descriptor is only ever transferred inside the encrypted tunnel and
//!   is stored XOR blinded on disk.

use serde::{Deserialize, Serialize};

use crate::crypto::sha3_256;
use crate::error::{Error, Result};

/// Prefix of the private magnet scheme.
pub const MAGNET_SCHEME: &str = "magnet:?xt=urn:whr:1220";
/// Default chunk size (256 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
/// Version of the descriptor format.
pub const DESCRIPTOR_VERSION: u32 = 1;

/// A parsed magnet link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Magnet {
    /// Content id (32 bytes).
    pub info_hash: [u8; 32],
    /// Secret that unlocks the encrypted descriptor (20 bytes).
    pub secret: [u8; 20],
    /// Optional display name.
    pub name: Option<String>,
    /// Optional seed hints (`ws=host:port`).
    pub seeds: Vec<String>,
    /// Node id of the peer that serves the content.
    pub provider_node: Option<crate::transport::NodeId>,
    /// Route id of the private route published by the provider.
    pub provider_route: Option<[u8; 32]>,
    /// Identifier of the encrypted descriptor.
    pub descriptor_id: Option<[u8; 16]>,
}

impl Magnet {
    /// Build a magnet link for a content id and secret.
    pub fn new(info_hash: [u8; 32], secret: [u8; 20], name: Option<String>) -> Self {
        Magnet {
            info_hash,
            secret,
            name,
            seeds: Vec::new(),
            provider_node: None,
            provider_route: None,
            descriptor_id: None,
        }
    }

    /// Derive the descriptor key from the magnet secret.
    ///
    /// Only a holder of the magnet link can decrypt the descriptor, so the
    /// title and the file list stay private.
    pub fn descriptor_key(&self) -> [u8; 32] {
        descriptor_key_from_secret(&self.secret)
    }

    /// Serialise into the magnet URI format.
    pub fn to_uri(&self) -> String {
        let mut uri = String::from(MAGNET_SCHEME);
        uri.push_str(&hex::encode(self.info_hash));
        uri.push_str(&hex::encode(self.secret));
        if let Some(name) = &self.name {
            uri.push_str("&dn=");
            uri.push_str(&url_encode(name));
        }
        for seed in &self.seeds {
            uri.push_str("&ws=");
            uri.push_str(&url_encode(seed));
        }
        if let Some(provider) = &self.provider_node {
            uri.push_str("&pv=");
            uri.push_str(&provider.to_hex());
        }
        if let Some(route) = &self.provider_route {
            uri.push_str("&pr=");
            uri.push_str(&hex::encode(route));
        }
        if let Some(descriptor) = &self.descriptor_id {
            uri.push_str("&di=");
            uri.push_str(&hex::encode(descriptor));
        }
        uri
    }

    /// Parse a magnet URI.
    pub fn parse(uri: &str) -> Result<Self> {
        let trimmed = uri.trim();
        if !trimmed.starts_with("magnet:") {
            return Err(Error::InvalidArgument("not a magnet link".into()));
        }
        let mut info_hash: Option<[u8; 32]> = None;
        let mut secret: Option<[u8; 20]> = None;
        let mut name = None;
        let mut seeds = Vec::new();
        let mut provider_node = None;
        let mut provider_route = None;
        let mut descriptor_id = None;
        let query = trimmed
            .strip_prefix("magnet:?")
            .unwrap_or_else(|| trimmed.strip_prefix("magnet:").unwrap_or(trimmed));
        for part in query.split('&') {
            let (key, value) = match part.split_once('=') {
                Some(kv) => kv,
                None => continue,
            };
            match key {
                "xt" => {
                    let raw = value.trim_start_matches("urn:");
                    if let Some(rest) = raw.strip_prefix("whr:1220") {
                        if rest.len() < 104 {
                            return Err(Error::InvalidArgument("truncated whr magnet".into()));
                        }
                        let hash_bytes = hex::decode(&rest[0..64])
                            .map_err(|_| Error::InvalidArgument("invalid magnet hash".into()))?;
                        let secret_bytes = hex::decode(&rest[64..104])
                            .map_err(|_| Error::InvalidArgument("invalid magnet secret".into()))?;
                        let mut hash = [0u8; 32];
                        hash.copy_from_slice(&hash_bytes);
                        let mut sec = [0u8; 20];
                        sec.copy_from_slice(&secret_bytes);
                        info_hash = Some(hash);
                        secret = Some(sec);
                    } else if let Some(rest) = raw.strip_prefix("btih:") {
                        // Legacy BitTorrent magnets are accepted but mapped to
                        // our own content id; the payload itself is not
                        // BitTorrent compatible.
                        let bytes = hex::decode(rest)
                            .map_err(|_| Error::InvalidArgument("invalid btih hash".into()))?;
                        info_hash = Some(sha3_256(&bytes));
                    }
                }
                "dn" => name = Some(url_decode(value)),
                "ws" => seeds.push(url_decode(value)),
                "pv" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid provider node".into()))?;
                    if bytes.len() == 32 {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&bytes);
                        provider_node = Some(crate::transport::NodeId(id));
                    }
                }
                "pr" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid provider route".into()))?;
                    if bytes.len() == 32 {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&bytes);
                        provider_route = Some(id);
                    }
                }
                "di" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid descriptor id".into()))?;
                    if bytes.len() == 16 {
                        let mut id = [0u8; 16];
                        id.copy_from_slice(&bytes);
                        descriptor_id = Some(id);
                    }
                }
                _ => {}
            }
        }
        let info_hash =
            info_hash.ok_or_else(|| Error::InvalidArgument("magnet has no content id".into()))?;
        let secret = secret.unwrap_or([0u8; 20]);
        Ok(Magnet {
            info_hash,
            secret,
            name,
            seeds,
            provider_node,
            provider_route,
            descriptor_id,
        })
    }
}

/// Derive the descriptor key from a 20 byte magnet secret.
///
/// The secret travels inside the encrypted tunnel (or inside a shared magnet
/// link), the blind index never learns it.
pub fn descriptor_key_from_secret(secret: &[u8; 20]) -> [u8; 32] {
    crate::crypto::derive_key(secret, b"whorrent-descriptor-v1")
}

/// Minimal percent encoding for magnet parameters.
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            b' ' => out.push_str("%20"),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Minimal percent decoding for magnet parameters.
pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Description of a single chunk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkDescriptor {
    /// Index of the chunk inside the content.
    pub index: u64,
    /// SHA3-256 hash of the plaintext chunk.
    pub hash: [u8; 32],
    /// Size of the chunk in bytes.
    pub len: u32,
}

/// The encrypted description of a content.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TorrentDescriptor {
    /// Format version.
    pub version: u32,
    /// Display name (only known to holders of the magnet secret).
    pub name: String,
    /// Total size in bytes.
    pub size: u64,
    /// Size of a full chunk in bytes.
    pub chunk_size: u32,
    /// Content id.
    pub info_hash: [u8; 32],
    /// Chunk list.
    pub chunks: Vec<ChunkDescriptor>,
}

impl TorrentDescriptor {
    /// Number of chunks.
    pub fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }

    /// Compute the content id from the chunk hashes.
    pub fn compute_info_hash(&self) -> [u8; 32] {
        let mut material = Vec::with_capacity(self.chunks.len() * 32);
        for chunk in &self.chunks {
            material.extend_from_slice(&chunk.hash);
        }
        material.extend_from_slice(&self.name.as_bytes());
        sha3_256(&material)
    }

    /// Split a payload into chunk descriptors.
    pub fn from_bytes(name: &str, payload: &[u8], chunk_size: u32) -> Self {
        let chunk_size = chunk_size.max(1);
        let mut chunks = Vec::new();
        let mut index = 0u64;
        let mut offset = 0usize;
        while offset < payload.len() {
            let end = (offset + chunk_size as usize).min(payload.len());
            let piece = &payload[offset..end];
            chunks.push(ChunkDescriptor {
                index,
                hash: sha3_256(piece),
                len: piece.len() as u32,
            });
            offset = end;
            index += 1;
        }
        let mut descriptor = TorrentDescriptor {
            version: DESCRIPTOR_VERSION,
            name: name.to_string(),
            size: payload.len() as u64,
            chunk_size,
            info_hash: [0u8; 32],
            chunks,
        };
        descriptor.info_hash = descriptor.compute_info_hash();
        descriptor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magnet_round_trip() {
        let magnet = Magnet::new([7u8; 32], [3u8; 20], Some("My Film".into()));
        let uri = magnet.to_uri();
        let parsed = Magnet::parse(&uri).unwrap();
        assert_eq!(parsed.info_hash, magnet.info_hash);
        assert_eq!(parsed.secret, magnet.secret);
        assert_eq!(parsed.name.as_deref(), Some("My Film"));
    }

    #[test]
    fn legacy_btih_magnets_are_accepted() {
        let parsed = Magnet::parse("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567").unwrap();
        assert_ne!(parsed.info_hash, [0u8; 32]);
    }

    #[test]
    fn descriptor_chunking_is_deterministic() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        assert_eq!(descriptor.chunk_count(), 4);
        assert_eq!(descriptor.size, 1000);
        assert_eq!(descriptor.compute_info_hash(), descriptor.info_hash);
    }
}

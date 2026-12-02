//! Content model: magnet links, descriptors and chunk plans.
//!
//! BlackBox does **not** implement the BitTorrent wire protocol.  The
//! architecture deliberately replaces it with private routed channels, so the
//! container format is private as well:
//!
//! * a *magnet* carries the content id (64 byte SHA3-512 of the descriptor)
//!   and a 20 byte secret that unlocks the encrypted descriptor,
//! * the *descriptor* carries the name, the size and the SHA3-512 hash of
//!   every chunk,
//! * the content id is the hash of the **whole chunk plan**, so a provider
//!   cannot change the plan of a content without invalidating it,
//! * the descriptor is only ever transferred inside the encrypted tunnel and
//!   is stored XOR blinded on disk.

use serde::{Deserialize, Serialize};

use crate::crypto::sha3_512;
use crate::error::{Error, Result};

/// Prefix of the private magnet scheme.
pub const MAGNET_SCHEME: &str = "magnet:?xt=urn:whr";
/// Length of a content id in bytes (SHA3-512).
pub const CONTENT_ID_LEN: usize = 64;
/// Length of the secret that unlocks the descriptor in bytes.
pub const SECRET_LEN: usize = 20;
/// Number of bytes that follow the scheme token of a magnet link.
pub const MAGNET_BODY_LEN: usize = CONTENT_ID_LEN + SECRET_LEN;
/// Number of digits of the length field of the magnet scheme.
///
/// The body is hexadecimal and may start with a digit, so the length is
/// written with a fixed width.
pub const MAGNET_LENGTH_DIGITS: usize = 4;
/// Default chunk size (256 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;
/// Length of the identifier of the public network that a content may carry.
///
/// A public identifier is 20 bytes wide (the `btih` field of a magnet link),
/// and the alias keeps that width so that no public form has to be hashed a
/// second time to fit.
pub const ALIAS_LEN: usize = 20;
/// Version of the descriptor format.
///
/// Version 4 binds the public alias of the content, when it has one, into
/// the content id next to the chunk plan.  Version 3 binds the whole chunk
/// plan — the index and the length of every chunk — but not the alias, so
/// two contents that name the same public identifier could not be told
/// apart by their content id.  Version 2 carried the SHA3-512 digests but
/// hashed only the digests into the content id, so a provider could change
/// the lengths of the chunks without invalidating the content id.  Version 1
/// carried the SHA3-256 digests and is not compatible with it.
pub const DESCRIPTOR_VERSION: u32 = 4;

/// The scheme token of a magnet link, including the length of its body.
pub fn magnet_scheme() -> String {
    format!(
        "{MAGNET_SCHEME}:{:0width$}",
        MAGNET_BODY_LEN,
        width = MAGNET_LENGTH_DIGITS
    )
}

/// A parsed magnet link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Magnet {
    /// Content id (64 bytes).
    pub info_hash: [u8; CONTENT_ID_LEN],
    /// Secret that unlocks the encrypted descriptor (20 bytes).
    pub secret: [u8; SECRET_LEN],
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
    /// Secret of the announcement that the provider made to the directory.
    ///
    /// [`Node::publish_descriptor`] seals the plan of a content to a secret,
    /// and the client that fetches the announcement opens it with the same
    /// one.  The secret lives in the magnet link, next to the content id it
    /// belongs to, so that a link that is handed out carries everything that
    /// is needed to check the announcement.  [`Magnet::new`] derives it, so
    /// a magnet link of either shape opens the announcement of its content.
    ///
    /// [`Node::publish_descriptor`]: crate::node::Node::publish_descriptor
    pub descriptor_secret: [u8; SECRET_LEN],
}

/// The secret that a content is announced to the directory under.
///
/// The secret is a function of the content id alone, so every magnet link of
/// the same content names the same announcement without carrying a second
/// secret, and a provider that announces a content and a client that looks it
/// up agree without any further negotiation.  The secret is not a secret of
/// the content: the announcement is sealed to it and the content id is part
/// of the sealed document, so a directory that hands the wrong blob out is
/// caught by the client that opens it.
pub fn announcement_secret(info_hash: &[u8; CONTENT_ID_LEN]) -> [u8; SECRET_LEN] {
    let digest = sha3_512(&[b"blackbox-announcement-v1".as_slice(), info_hash].concat());
    let mut secret = [0u8; SECRET_LEN];
    secret.copy_from_slice(&digest[..SECRET_LEN]);
    secret
}

impl Magnet {
    /// Build a magnet link for a content id and secret.
    pub fn new(
        info_hash: [u8; CONTENT_ID_LEN],
        secret: [u8; SECRET_LEN],
        name: Option<String>,
    ) -> Self {
        Magnet {
            info_hash,
            secret,
            name,
            seeds: Vec::new(),
            provider_node: None,
            provider_route: None,
            descriptor_id: None,
            descriptor_secret: announcement_secret(&info_hash),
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
        // The scheme token states how many bytes follow, so that the format
        // stays readable when the length of the content id changes.
        let mut uri = magnet_scheme();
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
        let mut info_hash: Option<[u8; CONTENT_ID_LEN]> = None;
        let mut secret: Option<[u8; SECRET_LEN]> = None;
        let mut name = None;
        let mut seeds = Vec::new();
        let mut provider_node = None;
        let mut provider_route = None;
        let mut descriptor_id = None;
        // A magnet link names one content.  A link that names two of them
        // is ambiguous: the secret of one content would be paired with the
        // content id of the other, and the client would look for a
        // descriptor that does not exist.  Such a link is refused.
        let mut named_content = false;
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
                    if raw.starts_with("whr:") || raw.starts_with("btih:") {
                        if named_content {
                            return Err(Error::InvalidArgument(
                                "the magnet link names two contents".into(),
                            ));
                        }
                        named_content = true;
                    }
                    if let Some(rest) = raw.strip_prefix("whr:") {
                        // The token states the number of bytes that follow:
                        // the content id and the secret.  The field has a
                        // fixed width, because the hexadecimal body may start
                        // with a digit.  The body is read as bytes, a magnet
                        // link is untrusted input.
                        let raw_bytes = rest.as_bytes();
                        if raw_bytes.len() < MAGNET_LENGTH_DIGITS {
                            return Err(Error::InvalidArgument("truncated whr magnet".into()));
                        }
                        let digits = &raw_bytes[..MAGNET_LENGTH_DIGITS];
                        if !digits.iter().all(u8::is_ascii_digit) {
                            return Err(Error::InvalidArgument(
                                "invalid magnet length".into(),
                            ));
                        }
                        let length: usize = std::str::from_utf8(digits)
                            .ok()
                            .and_then(|text| text.parse::<usize>().ok())
                            .ok_or_else(|| {
                                Error::InvalidArgument("invalid magnet length".into())
                            })?;
                        if length != MAGNET_BODY_LEN {
                            return Err(Error::InvalidArgument(format!(
                                "unsupported magnet length {length}, expected {MAGNET_BODY_LEN}"
                            )));
                        }
                        let body = &raw_bytes[MAGNET_LENGTH_DIGITS..];
                        if body.len() < length * 2 {
                            return Err(Error::InvalidArgument("truncated whr magnet".into()));
                        }
                        let bytes = hex::decode(&body[..length * 2])
                            .map_err(|_| Error::InvalidArgument("invalid magnet body".into()))?;
                        let mut hash = [0u8; CONTENT_ID_LEN];
                        hash.copy_from_slice(&bytes[..CONTENT_ID_LEN]);
                        let mut sec = [0u8; SECRET_LEN];
                        sec.copy_from_slice(&bytes[CONTENT_ID_LEN..]);
                        info_hash = Some(hash);
                        secret = Some(sec);
                    } else if let Some(rest) = raw.strip_prefix("btih:") {
                        // Legacy BitTorrent magnets are accepted but mapped to
                        // our own content id; the payload itself is not
                        // BitTorrent compatible.
                        let bytes = hex::decode(rest)
                            .map_err(|_| Error::InvalidArgument("invalid btih hash".into()))?;
                        info_hash = Some(sha3_512(&bytes));
                    }
                }
                "dn" => name = Some(url_decode(value)),
                "ws" => seeds.push(url_decode(value)),
                "pv" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid provider node".into()))?;
                    // The fields that the client understands are read
                    // strictly.  A provider that is dropped in silence
                    // leaves a magnet without a provider, and the transfer
                    // fails later with a reason that does not name the
                    // field that was broken.
                    if bytes.len() != 32 {
                        return Err(Error::InvalidArgument(format!(
                            "the provider node is {} bytes long, it has to be 32",
                            bytes.len()
                        )));
                    }
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&bytes);
                    provider_node = Some(crate::transport::NodeId(id));
                }
                "pr" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid provider route".into()))?;
                    if bytes.len() != 32 {
                        return Err(Error::InvalidArgument(format!(
                            "the provider route is {} bytes long, it has to be 32",
                            bytes.len()
                        )));
                    }
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&bytes);
                    provider_route = Some(id);
                }
                "di" => {
                    let bytes = hex::decode(value)
                        .map_err(|_| Error::InvalidArgument("invalid descriptor id".into()))?;
                    if bytes.len() != 16 {
                        return Err(Error::InvalidArgument(format!(
                            "the descriptor id is {} bytes long, it has to be 16",
                            bytes.len()
                        )));
                    }
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&bytes);
                    descriptor_id = Some(id);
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
            // The announcement of a content is opened with the secret that
            // its content id derives: a link that was parsed carries it as
            // well, whether the link was written by this version or not.
            descriptor_secret: announcement_secret(&info_hash),
        })
    }
}

/// Derive the descriptor key from a 20 byte magnet secret.
///
/// The secret travels inside the encrypted tunnel (or inside a shared magnet
/// link), the blind index never learns it.
pub fn descriptor_key_from_secret(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    crate::crypto::derive_key(secret, b"blackbox-descriptor-v1")
}

/// Number of bytes that a descriptor blob grows by per padding step.
///
/// The descriptor of a content is sealed to the magnet secret, and the
/// length of the sealed blob said how big the plan of the content is: a
/// content with a thousand chunks had a longer answer than one with ten.
/// The blob is therefore padded up to the next step before it is sealed,
/// and the padding is part of the sealed plaintext, so a client reads it
/// back as a part of the document and drops it.
pub const DESCRIPTOR_PADDING_STEP: usize = 4096;

/// The identifier of a descriptor, as the index carries it.
///
/// The index does not hold the descriptor, only the slot of it, and the
/// slot needs an identifier that a client can compare with what the plan
/// says.  It is the digest of the plan's commitment - the content id - so
/// it is a function of the plan alone and every party that holds the plan
/// computes the same one.  It is not a secret: the content id is carried by
/// the magnet link, and this is a shorter spelling of it that fits a slot.
pub fn descriptor_id(descriptor: &TorrentDescriptor) -> [u8; 16] {
    let digest = descriptor.compute_info_hash();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Seal a descriptor with the key that the magnet secret derives.
///
/// The descriptor is the cleartext of the answer of a provider, the key is
/// derived from the secret of the content.  Both exist only until the
/// cipher has sealed the descriptor: the serialized copy is wiped right
/// after, and the local copy of the key once the cipher holds it.  The
/// sealed blob is the answer itself and stays untouched.
pub fn seal_descriptor(
    secret: &[u8; SECRET_LEN],
    descriptor: &TorrentDescriptor,
) -> crate::error::Result<Vec<u8>> {
    let mut key = descriptor_key_from_secret(secret);
    let aead = crate::crypto::Aead::new(key);
    crate::crypto::wipe_key_material(&mut key);
    let plaintext = padded_descriptor_document(descriptor)?;
    let plaintext = zeroize::Zeroizing::new(plaintext);
    aead.seal(&plaintext, b"descriptor")
}

/// The cleartext of a sealed descriptor: the length of the JSON document,
/// the document itself and random padding up to the next step.
///
/// The padding is random, not zero: a padding of zeroes would show where
/// the document ends as soon as an attacker learns the plaintext of one
/// blob.  The first four bytes carry the length of the document, so the
/// client does not have to search for the end of the JSON text.  Every
/// plaintext is padded, the small ones by a whole step and the big ones by
/// the rest of their last step: the blob never grows by more than one step,
/// and it never says more than the step that it falls into.
fn padded_descriptor_document(descriptor: &TorrentDescriptor) -> crate::error::Result<Vec<u8>> {
    // The serialized plan is a cleartext copy of the descriptor: it is
    // guarded, so it is wiped as soon as the plaintext is built, also when
    // the padding cannot be filled.
    let document = zeroize::Zeroizing::new(serde_json::to_vec(descriptor)?);
    let used = 4 + document.len();
    let step = DESCRIPTOR_PADDING_STEP;
    let target = (used / step + 1) * step;
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&(document.len() as u32).to_be_bytes());
    out.extend_from_slice(document.as_slice());
    // The padding is random and guarded: it is a part of the plaintext, so
    // it is wiped with it when the buffer is dropped.
    let mut padding = zeroize::Zeroizing::new(vec![0u8; target - used]);
    if !padding.is_empty() {
        crate::crypto::fill_random(padding.as_mut_slice())?;
        out.extend_from_slice(&padding);
    }
    Ok(out)
}

/// The JSON document inside the plaintext of a sealed descriptor.
///
/// A blob of the first format is the JSON document itself and starts with
/// `{`.  A blob of the padded format starts with the length of the
/// document, and that length is far below the value of `{` in the first
/// byte for every blob that fits the bound of the wire (4 MiB), so the two
/// formats cannot be mixed up.  The padded format is what this version
/// seals; the first one is still opened, so that a descriptor that was
/// sealed by an older seeder stays readable.
fn descriptor_document(plaintext: &[u8]) -> crate::error::Result<&[u8]> {
    if plaintext.first() == Some(&b'{') {
        return Ok(plaintext);
    }
    if plaintext.len() < 4 {
        return Err(Error::Protocol(
            "the sealed descriptor is shorter than its length field".into(),
        ));
    }
    let len = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .filter(|end| *end <= plaintext.len())
        .ok_or_else(|| {
            Error::Protocol("the sealed descriptor is shorter than its document".into())
        })?;
    Ok(&plaintext[4..end])
}

/// Open a descriptor with the key that the magnet secret derives.
///
/// The counterpart of [`seal_descriptor`]: the local copy of the key is
/// wiped once the cipher holds it, and the buffer of the cleartext is
/// wiped right after the descriptor was parsed out of it.
pub fn open_descriptor(
    secret: &[u8; SECRET_LEN],
    blob: &[u8],
) -> crate::error::Result<TorrentDescriptor> {
    let mut key = descriptor_key_from_secret(secret);
    let aead = crate::crypto::Aead::new(key);
    crate::crypto::wipe_key_material(&mut key);
    let plaintext = zeroize::Zeroizing::new(aead.open(blob, b"descriptor")?);
    Ok(serde_json::from_slice(descriptor_document(&plaintext)?)?)
}

/// Prove that a peer knows the secret of a content.
///
/// The route of a content is **not** a secret: the directory stores it and
/// the index knows its identifier.  A peer that wants to download the
/// chunks therefore has to prove that it holds the magnet secret, otherwise
/// everybody who learns the route id could download the content of a
/// torrent that was never shared with them.
///
/// The proof is bound to the content id and to the index of the chunk, so
/// a proof for one chunk does not open another one.
pub fn chunk_proof(
    secret: &[u8; SECRET_LEN],
    info_hash: &[u8; CONTENT_ID_LEN],
    index: u64,
) -> [u8; 32] {
    let key = crate::crypto::derive_key(secret, b"blackbox-chunk-proof-v1");
    let mut material = Vec::with_capacity(8 + CONTENT_ID_LEN);
    material.extend_from_slice(&index.to_be_bytes());
    material.extend_from_slice(info_hash);
    let digest = crate::crypto::hmac_sha3_512(&key, &material);
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&digest[..32]);
    proof
}

/// Check a proof of the knowledge of the secret.
///
/// The comparison is constant time, the proof is a secret itself.
pub fn verify_chunk_proof(
    secret: &[u8; SECRET_LEN],
    info_hash: &[u8; CONTENT_ID_LEN],
    index: u64,
    proof: &[u8; 32],
) -> bool {
    let expected = chunk_proof(secret, info_hash, index);
    crate::crypto::ct_eq(&expected, proof)
}

/// The range of a chunk inside the content.
///
/// The index of a chunk travels through the network, so the multiplication
/// with the chunk size must not overflow: an index that does not address a
/// chunk of the content is refused instead of wrapping around.  A peer that
/// holds the magnet secret would otherwise be able to make the provider
/// answer with the wrong bytes.
pub fn chunk_range(index: u64, chunk_size: u32, content_len: usize) -> Option<(usize, usize)> {
    if chunk_size == 0 {
        return None;
    }
    let start = index.checked_mul(chunk_size as u64)?;
    let start = usize::try_from(start).ok()?;
    if start >= content_len {
        return None;
    }
    let end = start.saturating_add(chunk_size as usize).min(content_len);
    Some((start, end))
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
    /// SHA3-512 hash of the plaintext chunk.
    #[serde(with = "crate::crypto::digest")]
    pub hash: [u8; CONTENT_ID_LEN],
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
    #[serde(with = "crate::crypto::digest")]
    pub info_hash: [u8; CONTENT_ID_LEN],
    /// The identifier of the content in the public network, when a public
    /// magnet link is the way the user found it.
    ///
    /// The alias is part of the descriptor, and therefore part of the
    /// content id: a provider that claims an alias cannot do so for a
    /// content whose id names another alias.  A content of the overlay that
    /// was never mapped from a public link has no alias.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alias_opt")]
    pub alias: Option<[u8; ALIAS_LEN]>,
    /// Chunk list.
    pub chunks: Vec<ChunkDescriptor>,
}

/// Serde support for the optional public alias.
///
/// The alias is an optional field of a document that also exists in older
/// versions: a descriptor of version 3 has none, and one of version 4 may
/// have none as well.  The field travels as a list of bytes like the
/// digests, and its absence is written as a missing field rather than as a
/// null, so that a document of a version without the alias stays readable.
mod alias_opt {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialise the alias.
    pub fn serialize<S: Serializer>(
        value: &Option<[u8; super::ALIAS_LEN]>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match value {
            Some(alias) => {
                let slice: &[u8] = alias;
                slice.serialize(serializer)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Deserialise the alias.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<[u8; super::ALIAS_LEN]>, D::Error> {
        let bytes = Option::<Vec<u8>>::deserialize(deserializer)?;
        match bytes {
            None => Ok(None),
            Some(bytes) => {
                if bytes.len() != super::ALIAS_LEN {
                    return Err(serde::de::Error::custom(format!(
                        "a public alias has {} bytes, it has {}",
                        bytes.len(),
                        super::ALIAS_LEN
                    )));
                }
                let mut alias = [0u8; super::ALIAS_LEN];
                alias.copy_from_slice(&bytes);
                Ok(Some(alias))
            }
        }
    }
}

impl TorrentDescriptor {
    /// Number of chunks.
    pub fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }

    /// Check that the descriptor belongs to the content with the given id.
    ///
    /// The content id is the hash of the whole chunk plan, so a descriptor
    /// that does not match it does not describe the content that was asked
    /// for.  A provider knows the secret of its content and could seal the
    /// descriptor of another content: without this check the client would
    /// store the chunks of the wrong content under the name of the content
    /// it wanted.
    pub fn verify_content_id(&self, expected: &[u8; CONTENT_ID_LEN]) -> Result<()> {
        if self.compute_info_hash() != self.info_hash {
            return Err(Error::Protocol(
                "the descriptor does not match its own content id".into(),
            ));
        }
        if &self.info_hash != expected {
            return Err(Error::Protocol(
                "the descriptor belongs to another content".into(),
            ));
        }
        Ok(())
    }

    /// Compute the content id from the chunk plan.
    ///
    /// The content id is the commitment of the client to the whole plan of
    /// the content: the index and the length of every chunk together with
    /// its hash, the size of the content and its name.  A provider that
    /// serves a descriptor therefore cannot change any part of the plan
    /// without invalidating the content id of the magnet link.
    pub fn compute_info_hash(&self) -> [u8; CONTENT_ID_LEN] {
        // The capacity is not reserved: the number of chunks comes from the
        // network, a reservation would be an allocation the peer could ask
        // for.
        let mut material: Vec<u8> = Vec::new();
        for chunk in &self.chunks {
            material.extend_from_slice(&chunk.index.to_be_bytes());
            material.extend_from_slice(&chunk.len.to_be_bytes());
            material.extend_from_slice(&chunk.hash);
        }
        material.extend_from_slice(&self.chunk_size.to_be_bytes());
        material.extend_from_slice(&self.size.to_be_bytes());
        material.extend_from_slice(self.name.as_bytes());
        // The public alias is part of the commitment.  A content that is
        // reachable under a public identifier has an id of its own, and a
        // provider cannot slap another alias onto it: the id would change
        // and the magnet link of the content would not open it any more.
        // The presence of the alias is bound as well, so that a content
        // without one is not the same commitment as a content whose alias
        // is all zeroes.
        match &self.alias {
            None => material.push(0),
            Some(alias) => {
                material.push(1);
                material.extend_from_slice(alias);
            }
        }
        sha3_512(&material)
    }

    /// Check that the descriptor describes a content at all.
    ///
    /// The descriptor comes from the provider, so every field of it is under
    /// the control of a remote peer.  A descriptor whose plan does not fit
    /// together — a size that does not match the chunk list, chunk indices
    /// that skip a chunk, a chunk that does not fit into the chunk size — is
    /// refused here, before the client acts on it.
    pub fn validate(&self) -> Result<()> {
        if self.chunk_size == 0 {
            return Err(Error::Protocol("the descriptor has no chunk size".into()));
        }
        // The alias is part of the content id, so a descriptor that carries
        // one has to carry it in the only shape that the id is computed
        // over: a fixed width identifier.
        if let Some(alias) = &self.alias {
            if alias == &[0u8; ALIAS_LEN] {
                return Err(Error::Protocol(
                    "the descriptor names an empty public alias".into(),
                ));
            }
        }
        if self.chunks.is_empty() {
            // A content without a chunk is empty, that is the only plan that
            // may have no chunk at all.
            if self.size != 0 {
                return Err(Error::Protocol(
                    "the descriptor describes no chunk but a content".into(),
                ));
            }
            return Ok(());
        }
        let mut total: u64 = 0;
        for (position, chunk) in self.chunks.iter().enumerate() {
            // The indices have to be consecutive: the client asks for the
            // chunks by their position in the plan.
            if chunk.index != position as u64 {
                return Err(Error::Protocol(
                    "the chunk indices of the descriptor are not consecutive".into(),
                ));
            }
            if chunk.len == 0 || chunk.len > self.chunk_size {
                return Err(Error::Protocol(
                    "a chunk of the descriptor does not fit into the chunk size".into(),
                ));
            }
            // Every chunk but the last one is a full chunk.
            if position + 1 < self.chunks.len() && chunk.len != self.chunk_size {
                return Err(Error::Protocol(
                    "a chunk of the descriptor is shorter than the chunk size".into(),
                ));
            }
            total = total.saturating_add(chunk.len as u64);
        }
        if total != self.size {
            return Err(Error::Protocol(
                "the size of the descriptor does not match its chunk list".into(),
            ));
        }
        Ok(())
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
                hash: sha3_512(piece),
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
            info_hash: [0u8; CONTENT_ID_LEN],
            alias: None,
            chunks,
        };
        descriptor.info_hash = descriptor.compute_info_hash();
        descriptor
    }

    /// Name the public identifier that this content is reachable under.
    ///
    /// The alias becomes part of the content id, so this has to happen
    /// before the content is announced: a descriptor whose alias changes
    /// afterwards no longer opens under the content id that the index and
    /// the magnet links name.
    pub fn with_alias(mut self, alias: [u8; ALIAS_LEN]) -> Self {
        self.alias = Some(alias);
        self.info_hash = self.compute_info_hash();
        self
    }

    /// Whether the descriptor names the given public identifier.
    pub fn claims_alias(&self, alias: &[u8; ALIAS_LEN]) -> bool {
        self.alias.as_ref() == Some(alias)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magnet_round_trip() {
        let magnet = Magnet::new([7u8; CONTENT_ID_LEN], [3u8; SECRET_LEN], Some("My Film".into()));
        let uri = magnet.to_uri();
        let parsed = Magnet::parse(&uri).unwrap();
        assert_eq!(parsed.info_hash, magnet.info_hash);
        assert_eq!(parsed.secret, magnet.secret);
        assert_eq!(parsed.name.as_deref(), Some("My Film"));
        // The scheme token states the length of the body.
        assert!(uri.starts_with(&magnet_scheme()));
    }

    #[test]
    fn the_secret_of_an_announcement_comes_from_the_content_id() {
        // The announcement of a content is sealed to a secret that the
        // content id derives, so two magnet links of the same content agree
        // on it without carrying it, and a link of another content does not.
        let content = [9u8; CONTENT_ID_LEN];
        let first = Magnet::new(content, [3u8; SECRET_LEN], None);
        let second = Magnet::new(content, [4u8; SECRET_LEN], None);
        assert_eq!(first.descriptor_secret, second.descriptor_secret);
        assert_eq!(first.descriptor_secret, announcement_secret(&content));
        assert_ne!(
            first.descriptor_secret,
            announcement_secret(&[8u8; CONTENT_ID_LEN])
        );
        // A parsed link carries the same derivation, so an old link and a
        // new one open the same announcement.
        let parsed = Magnet::parse(&first.to_uri()).unwrap();
        assert_eq!(parsed.descriptor_secret, first.descriptor_secret);
        // The announcement secret is not the secret of the link.
        assert_ne!(first.descriptor_secret, first.secret);
    }

    #[test]
    fn magnets_that_start_with_digits_are_parsed() {
        // The hexadecimal body may start with a digit, the length field must
        // not swallow it.
        let mut hash = [0u8; CONTENT_ID_LEN];
        hash[0] = 0x12;
        hash[1] = 0x34;
        let magnet = Magnet::new(hash, [0u8; SECRET_LEN], None);
        let parsed = Magnet::parse(&magnet.to_uri()).unwrap();
        assert_eq!(parsed.info_hash, hash);
    }

    #[test]
    fn magnets_of_an_unknown_length_are_rejected() {
        let uri = format!("magnet:?xt=urn:whr:0052{}", "00".repeat(52));
        assert!(Magnet::parse(&uri).is_err());
    }

    #[test]
    fn legacy_btih_magnets_are_accepted() {
        // A magnet link of the public network is accepted and mapped onto
        // an identifier of the overlay: the bytes of the link are hashed
        // with SHA3-512.  The mapping is the same every time, so the
        // link of the public network names the same content of the
        // overlay for every client, and no tracker of the public network
        // is asked for it.
        let link = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567";
        let parsed = Magnet::parse(link).unwrap();
        assert_ne!(parsed.info_hash, [0u8; CONTENT_ID_LEN]);
        let bytes = hex::decode("0123456789abcdef0123456789abcdef01234567").unwrap();
        assert_eq!(parsed.info_hash, sha3_512(&bytes));
        // The link is read again and it names the same content.
        assert_eq!(Magnet::parse(link).unwrap().info_hash, parsed.info_hash);
        // The link of the overlay is not the link of the public network:
        // the identifier of a content of the overlay is 64 bytes long.
        assert_eq!(parsed.info_hash.len(), CONTENT_ID_LEN);
    }

    #[test]
    fn a_magnet_that_names_two_contents_is_refused() {
        // A magnet link names one content.  A link that names two of them
        // would pair the secret of one content with the content id of the
        // other, and the client would look for a descriptor that does not
        // exist.  The link is refused with a reason instead.
        let whr = format!(
            "urn:whr:{:04}{}",
            MAGNET_BODY_LEN,
            "00".repeat(MAGNET_BODY_LEN)
        );
        let uri = format!("magnet:?xt={whr}&xt=urn:btih:0123456789abcdef0123456789abcdef01234567");
        let error = Magnet::parse(&uri).expect_err("two contents are ambiguous");
        assert!(
            error.to_string().contains("two contents"),
            "unexpected error: {error}"
        );

        // The order of the two tokens does not matter.
        let uri = format!("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&xt={whr}");
        assert!(Magnet::parse(&uri).is_err());

        // A link that names one content is still fine.
        let uri = format!("magnet:?xt={whr}");
        assert!(Magnet::parse(&uri).is_ok());
    }

    #[test]
    fn a_magnet_with_a_broken_provider_field_is_refused() {
        // The fields that the client understands are read strictly.  A
        // provider that is dropped in silence leaves a magnet without a
        // provider, and the transfer fails later with a reason that does
        // not name the field that was broken.
        let whr = format!(
            "urn:whr:{:04}{}",
            MAGNET_BODY_LEN,
            "00".repeat(MAGNET_BODY_LEN)
        );
        let uri = format!("magnet:?xt={whr}&pv=0011");
        let error = Magnet::parse(&uri).expect_err("the provider node is broken");
        assert!(
            error.to_string().contains("provider node"),
            "unexpected error: {error}"
        );

        let uri = format!("magnet:?xt={whr}&pr=0011");
        let error = Magnet::parse(&uri).expect_err("the provider route is broken");
        assert!(
            error.to_string().contains("provider route"),
            "unexpected error: {error}"
        );

        let uri = format!("magnet:?xt={whr}&di=0011");
        let error = Magnet::parse(&uri).expect_err("the descriptor id is broken");
        assert!(
            error.to_string().contains("descriptor id"),
            "unexpected error: {error}"
        );

        // A field that the client does not understand is ignored: a magnet
        // link of the world carries fields that are none of its business.
        // The `tr` field names the trackers of a public swarm, and it is
        // dropped with the rest: the client never asks a tracker of the
        // public network, so a link of that network does not carry the
        // client to one.
        let uri = format!("magnet:?xt={whr}&tr=udp%3A%2F%2Ftracker.example");
        assert!(Magnet::parse(&uri).is_ok());
    }

    #[test]
    fn descriptor_chunking_is_deterministic() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        assert_eq!(descriptor.chunk_count(), 4);
        assert_eq!(descriptor.size, 1000);
        assert_eq!(descriptor.compute_info_hash(), descriptor.info_hash);
    }

    #[test]
    fn a_descriptor_must_belong_to_the_content_it_is_asked_for() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        // The descriptor of the content that was asked for is accepted.
        assert!(descriptor.verify_content_id(&descriptor.info_hash).is_ok());

        // The descriptor of another content is rejected: a provider knows
        // the secret of its content and could seal the descriptor of a
        // different one.
        let other = TorrentDescriptor::from_bytes("other", &payload, 256);
        assert!(descriptor.verify_content_id(&other.info_hash).is_err());

        // A descriptor that does not match its own content id is rejected
        // as well.
        let mut forged = descriptor.clone();
        forged.chunks[0].hash = sha3_512(b"a different chunk");
        assert!(forged.verify_content_id(&descriptor.info_hash).is_err());
        assert!(forged.verify_content_id(&forged.info_hash).is_err());
    }

    #[test]
    fn a_chunk_proof_needs_the_secret() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        let secret = [5u8; SECRET_LEN];

        // The proof is deterministic, the same secret gives the same proof.
        let proof = chunk_proof(&secret, &descriptor.info_hash, 0);
        assert_eq!(proof, chunk_proof(&secret, &descriptor.info_hash, 0));
        assert!(verify_chunk_proof(
            &secret,
            &descriptor.info_hash,
            0,
            &proof
        ));

        // A peer that does not know the secret cannot forge the proof.
        let other = [6u8; SECRET_LEN];
        assert!(!verify_chunk_proof(
            &other,
            &descriptor.info_hash,
            0,
            &proof
        ));

        // The proof is bound to the chunk, a proof for another index does
        // not open this one.
        assert_ne!(proof, chunk_proof(&secret, &descriptor.info_hash, 1));
        assert!(!verify_chunk_proof(
            &secret,
            &descriptor.info_hash,
            1,
            &proof
        ));

        // And it is bound to the content, a proof of another content does
        // not open this one.
        let other_descriptor = TorrentDescriptor::from_bytes("other", &payload, 256);
        assert_ne!(
            proof,
            chunk_proof(&secret, &other_descriptor.info_hash, 0)
        );
        assert!(!verify_chunk_proof(
            &secret,
            &other_descriptor.info_hash,
            0,
            &proof
        ));
    }

    #[test]
    fn the_content_id_binds_the_whole_chunk_plan() {
        // The content id is the commitment of the client to the plan of the
        // content.  A provider that changes the length of a chunk, the size
        // of the content or the name would produce a file that does not
        // match the content id, so the client has to notice the change.
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);

        // The length of a chunk belongs to the plan.
        let mut resized = descriptor.clone();
        resized.chunks[0].len = 1;
        assert_ne!(resized.compute_info_hash(), descriptor.info_hash);
        assert!(resized.verify_content_id(&descriptor.info_hash).is_err());

        // The size of the content belongs to the plan.
        let mut inflated = descriptor.clone();
        inflated.size = u64::MAX;
        assert_ne!(inflated.compute_info_hash(), descriptor.info_hash);
        assert!(inflated.verify_content_id(&descriptor.info_hash).is_err());

        // And so does the name.
        let mut renamed = descriptor.clone();
        renamed.name = "another name".into();
        assert_ne!(renamed.compute_info_hash(), descriptor.info_hash);
        assert!(renamed.verify_content_id(&descriptor.info_hash).is_err());
    }

    #[test]
    fn a_descriptor_that_does_not_fit_together_is_refused() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        // The honest descriptor fits together.
        assert!(descriptor.validate().is_ok());

        // A size that does not match the chunk list.
        let mut wrong_size = descriptor.clone();
        wrong_size.size = 4096;
        assert!(wrong_size.validate().is_err());

        // Chunk indices that skip a chunk.
        let mut skipped = descriptor.clone();
        skipped.chunks[1].index = 7;
        assert!(skipped.validate().is_err());

        // A chunk that is larger than the chunk size.
        let mut oversized = descriptor.clone();
        oversized.chunks[0].len = 4096;
        assert!(oversized.validate().is_err());

        // A chunk without a length.
        let mut empty = descriptor.clone();
        empty.chunks[0].len = 0;
        assert!(empty.validate().is_err());

        // A content without a chunk size.
        let mut without_chunk_size = descriptor.clone();
        without_chunk_size.chunk_size = 0;
        assert!(without_chunk_size.validate().is_err());
    }

    #[test]
    fn a_plan_without_a_chunk_describes_an_empty_content() {
        // A content of zero bytes has no chunk.  That is the only plan that
        // may have no chunk at all: a descriptor without a chunk that
        // claims a content would let a provider announce a size that no
        // chunk ever fills.
        let empty = TorrentDescriptor::from_bytes("empty", &[], 256);
        assert_eq!(empty.chunk_count(), 0);
        assert_eq!(empty.size, 0);
        assert!(empty.validate().is_ok());

        // The same plan with a content that is not empty is refused.
        let mut lying = empty.clone();
        lying.size = 4096;
        assert!(lying.validate().is_err());

        // A plan without a chunk and without a chunk size is refused as
        // well, even when the content is empty.
        let mut without_chunk_size = empty.clone();
        without_chunk_size.chunk_size = 0;
        assert!(without_chunk_size.validate().is_err());
    }

    #[test]
    fn a_descriptor_survives_a_json_round_trip() {
        // The digests are 64 bytes long, they are carried through a format
        // that has no native type for them.
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 256);
        let encoded = serde_json::to_string(&descriptor).unwrap();
        let decoded: TorrentDescriptor = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.info_hash, descriptor.info_hash);
        assert_eq!(decoded.chunks.len(), descriptor.chunks.len());
        for (left, right) in decoded.chunks.iter().zip(descriptor.chunks.iter()) {
            assert_eq!(left.hash, right.hash);
            assert_eq!(left.index, right.index);
        }
    }

    #[test]
    fn a_chunk_index_that_does_not_address_a_chunk_is_refused() {
        // The index of a chunk travels through the network: the range of the
        // chunk is computed with a checked multiplication, a huge index must
        // not wrap around into a range of the content.
        assert_eq!(chunk_range(0, 4, 10), Some((0, 4)));
        assert_eq!(chunk_range(1, 4, 10), Some((4, 8)));
        // The last chunk is shorter than the others.
        assert_eq!(chunk_range(2, 4, 10), Some((8, 10)));
        // An index behind the content does not address a chunk.
        assert_eq!(chunk_range(3, 4, 10), None);
        assert_eq!(chunk_range(1, 4, 0), None);
        // A chunk size of zero would not divide the content.
        assert_eq!(chunk_range(0, 0, 10), None);
        // The multiplication must not overflow.
        assert_eq!(chunk_range(u64::MAX, 4, 10), None);
        assert_eq!(chunk_range(1 << 40, 1 << 20, 10), None);
    }

    #[test]
    fn sealing_and_opening_a_descriptor_leaves_no_key_material_behind() {
        // The descriptor is the cleartext of the answer of a provider.  It
        // is serialized into an owned buffer, sealed with a key that is
        // derived from the magnet secret, and the buffer and the local copy
        // of the key are wiped once the cipher holds them.  Opening does the
        // same on the other side, and the descriptor survives both ways.
        let secret = [4u8; SECRET_LEN];
        let descriptor = TorrentDescriptor::from_bytes("a documentary", b"the payload of the content", 8);
        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let blob = seal_descriptor(&secret, &descriptor).expect("the descriptor is sealed");
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        // The derived key exists twice: the local copy is wiped as soon as
        // the cipher holds it, and the cipher wipes its own copy when it is
        // dropped at the end of the helper.
        assert_eq!(wiped.len(), 2, "the local copy and the copy of the cipher are wiped");
        assert!(wiped.iter().all(|key| key.len() == 32), "every wiped key is a derived key");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));

        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let opened = open_descriptor(&secret, &blob).expect("the descriptor opens");
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), 2, "the local copy and the copy of the cipher are wiped");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        assert_eq!(opened.name, descriptor.name);
        assert_eq!(opened.chunks.len(), descriptor.chunks.len());
        assert_eq!(opened.compute_info_hash(), descriptor.compute_info_hash());
    }

    #[test]
    fn the_length_of_a_sealed_descriptor_does_not_describe_the_content() {
        // Item 2.4: the length of the answer of a provider said how many
        // chunks a content has, and with it how big the content is.  The
        // blob is now padded to a fixed step before it is sealed, so two
        // plans of a different size give the very same answer as long as
        // they fall into the same step, and a bigger plan leaks at most one
        // step of its size.
        let secret = [5u8; SECRET_LEN];
        // One chunk against seven of them: both plans are far below one
        // step, so the two answers have to be one length.
        let tiny = TorrentDescriptor::from_bytes("a tiny content", &[1u8; 8], 8);
        let small = TorrentDescriptor::from_bytes("a small content", &[2u8; 56], 8);
        let big = TorrentDescriptor::from_bytes("a big content", &[3u8; 64 * 1024], 8);
        // The sealed blob is the nonce, the padded plaintext and the tag.
        let overhead = crate::crypto::NONCE_LEN + crate::crypto::TAG_LEN;
        let small_blob = seal_descriptor(&secret, &tiny).expect("the tiny plan is sealed");
        let other_blob = seal_descriptor(&secret, &small).expect("the small plan is sealed");
        let big_blob = seal_descriptor(&secret, &big).expect("the big plan is sealed");
        // Two contents of a different size, one answer.
        assert_ne!(tiny.chunks.len(), small.chunks.len());
        assert_eq!(
            small_blob.len(),
            other_blob.len(),
            "plans of a different size in the same step are one length"
        );
        // A plan of a very different size still quantises: the answer grows
        // in whole steps, so an observer learns the step and not the plan.
        let steps_of = |blob: &[u8]| (blob.len() - overhead) / DESCRIPTOR_PADDING_STEP;
        assert!(big.chunks.len() > 100 * small.chunks.len());
        assert!(steps_of(&big_blob) > steps_of(&small_blob));
        for blob in [&small_blob, &other_blob, &big_blob] {
            assert_eq!(
                (blob.len() - overhead) % DESCRIPTOR_PADDING_STEP,
                0,
                "the plaintext of a sealed descriptor is a whole number of steps"
            );
        }
        // The padding is a part of the sealed plaintext: it does not break
        // the opening, and the client gets the plan that was sealed.
        for (blob, descriptor) in [
            (&small_blob, &tiny),
            (&other_blob, &small),
            (&big_blob, &big),
        ] {
            let opened = open_descriptor(&secret, blob).expect("the plan opens");
            assert_eq!(opened.info_hash, descriptor.info_hash);
            assert_eq!(opened.chunks.len(), descriptor.chunks.len());
        }
    }

    #[test]
    fn a_descriptor_of_the_first_format_still_opens() {
        // A seeder of the first format sealed the JSON document itself.
        // A client of this version has to keep reading it, otherwise an
        // announced content of an older seeder would stop opening.
        let secret = [6u8; SECRET_LEN];
        let descriptor = TorrentDescriptor::from_bytes("a documentary", b"the payload", 8);
        let mut key = descriptor_key_from_secret(&secret);
        let aead = crate::crypto::Aead::new(key);
        crate::crypto::wipe_key_material(&mut key);
        let document = serde_json::to_vec(&descriptor).expect("the plan is serialized");
        let blob = aead.seal(&document, b"descriptor").expect("the blob is sealed");
        let opened = open_descriptor(&secret, &blob).expect("the first format still opens");
        assert_eq!(opened.info_hash, descriptor.info_hash);
    }

    #[test]
    fn every_sealed_descriptor_keeps_the_same_length_across_sealings() {
        // The padding is what an observer counts: two sealings of the same
        // plan have to be the same length, and the padding itself has to be
        // random, otherwise the end of the document is visible in a second
        // blob whose plaintext is known.
        let secret = [8u8; SECRET_LEN];
        let descriptor = TorrentDescriptor::from_bytes("a documentary", b"the payload", 8);
        let first = seal_descriptor(&secret, &descriptor).expect("the plan is sealed");
        let second = seal_descriptor(&secret, &descriptor).expect("the plan is sealed again");
        assert_eq!(first.len(), second.len());
        assert_ne!(first, second, "every sealing uses a fresh nonce and fresh padding");
        // The plaintext of one blob is read back through the length field,
        // and the padding behind the document is random, not a run of
        // zeroes that would mark where the document ends.
        let plaintext = open_descriptor(&secret, &first).expect("the plan opens");
        assert_eq!(plaintext.info_hash, descriptor.info_hash);
        let document = serde_json::to_vec(&descriptor).expect("the plan is serialized");
        let mut key = descriptor_key_from_secret(&secret);
        let aead = crate::crypto::Aead::new(key);
        crate::crypto::wipe_key_material(&mut key);
        let plaintext = aead.open(&first, b"descriptor").expect("the blob opens");
        assert_eq!(&plaintext[4..4 + document.len()], &document[..]);
        let padding = &plaintext[4 + document.len()..];
        assert!(!padding.is_empty(), "the plaintext carries padding");
        assert!(
            padding.iter().any(|byte| *byte != 0),
            "the padding is random, not a run of zeroes"
        );
        assert_eq!(
            padding.len(),
            DESCRIPTOR_PADDING_STEP * ((4 + document.len()) / DESCRIPTOR_PADDING_STEP + 1)
                - (4 + document.len())
        );
    }

    #[test]
    fn a_padded_blob_with_a_length_beyond_its_plaintext_is_refused() {
        // The length field is written by the sealer, but a blob can come
        // from anywhere: a length that points beyond the plaintext is a
        // broken blob and not a panic.
        let secret = [7u8; SECRET_LEN];
        let descriptor = TorrentDescriptor::from_bytes("a documentary", b"the payload", 8);
        let document = serde_json::to_vec(&descriptor).expect("the plan is serialized");
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&u32::MAX.to_be_bytes());
        plaintext.extend_from_slice(&document);
        let mut key = descriptor_key_from_secret(&secret);
        let aead = crate::crypto::Aead::new(key);
        crate::crypto::wipe_key_material(&mut key);
        let blob = aead.seal(&plaintext, b"descriptor").expect("the blob is sealed");
        let error = open_descriptor(&secret, &blob).expect_err("the length is out of range");
        assert!(error.to_string().contains("shorter than its document"), "{error}");
    }

    #[test]
    fn a_descriptor_that_does_not_open_wipes_its_key() {
        // A wrong secret produces a key that does not open the blob: the
        // local copy of that key is wiped as well, so a refusal does not
        // leave key material behind.
        let descriptor = TorrentDescriptor::from_bytes("a documentary", b"the payload", 8);
        let blob = seal_descriptor(&[1u8; SECRET_LEN], &descriptor).expect("the descriptor is sealed");
        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        open_descriptor(&[2u8; SECRET_LEN], &blob).expect_err("the wrong secret cannot open the blob");
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        // The local copy is wiped before the blob is opened, and the
        // cipher wipes its own copy when it is dropped on the refusal.
        assert_eq!(wiped.len(), 2, "both copies of the key are wiped before the failure");
        assert!(wiped.iter().all(|key| key.len() == 32));
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn the_public_alias_is_part_of_the_content_id() {
        // Roadmap 2.2: a user who knows a content by its public identifier
        // has to be able to ask for it by that name.  The alias is carried
        // by the descriptor, and it is covered by the content id, so a
        // provider cannot claim an alias for a content whose id names
        // another one.
        let alias = [0x11u8; ALIAS_LEN];
        let plain = TorrentDescriptor::from_bytes("a documentary", b"the payload of the content", 8);
        let named = plain.clone().with_alias(alias);
        assert!(plain.alias.is_none());
        assert_eq!(named.alias, Some(alias));
        assert!(named.claims_alias(&alias));
        assert!(!named.claims_alias(&[0x22u8; ALIAS_LEN]));
        // The alias is in the commitment: the id of a named content is not
        // the id of the content without the name.
        assert_ne!(named.info_hash, plain.info_hash);
        assert_eq!(named.info_hash, named.compute_info_hash());
        assert!(named.verify_content_id(&named.info_hash).is_ok());
        // A provider cannot move the alias of one content onto another: the
        // id of that content would change, and the magnet link that names
        // the original id no longer opens it.
        let mut stolen = plain.clone();
        stolen.alias = Some(alias);
        assert!(
            stolen.verify_content_id(&plain.info_hash).is_err(),
            "a descriptor that claims an alias without covering it is refused"
        );
        // The same content with the same alias has the same id, and a
        // content without an alias is not the same commitment as a content
        // whose alias is all zeroes.
        assert_eq!(named.info_hash, plain.clone().with_alias(alias).info_hash);
        assert_ne!(
            plain.info_hash,
            plain.clone().with_alias([0u8; ALIAS_LEN]).info_hash
        );
        // The empty alias is refused: it is not a public identifier.
        let error = plain
            .clone()
            .with_alias([0u8; ALIAS_LEN])
            .validate()
            .expect_err("an empty alias is not an identifier");
        assert!(error.to_string().contains("empty public alias"));
        named.validate().expect("a named content is a valid descriptor");
    }
}

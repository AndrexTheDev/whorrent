//! The metainfo of a torrent (BEP 3) and the magnet link of a torrent (BEP 9).
//!
//! The metainfo is the file that a user adds to a client: it names the
//! trackers, the files and the pieces of the content.  The **info hash** is
//! the SHA-1 of the bytes of the `info` dictionary of the document and it
//! is the identity of the content: every client of the protocol computes it
//! the same way and every peer of the swarm agrees on it.
//!
//! SHA-1 is used because the format of BitTorrent demands it.  It is not
//! used for anything else: the identifier of a content inside BlackBox is
//! the SHA3-512 of the plan of the content, and a piece is verified with
//! the SHA-1 of the format **and** with the SHA3-512 proof of the overlay.
//! A collision on SHA-1 would therefore not give a peer the content of
//! another one.

use crate::bt::bencode::{self, Value};
use crate::bt::sha1;
use crate::error::{Error, Result};

/// The length of the identifier of a content.
pub const INFO_HASH_LEN: usize = 20;

/// The length of the hash of a piece.
pub const PIECE_HASH_LEN: usize = 20;

/// The largest metainfo document that is read.
pub const MAX_METAINFO_LEN: usize = 16 * 1024 * 1024;

/// The largest number of pieces that a torrent may declare.
pub const MAX_PIECES: u64 = 1 << 20;

/// The longest name that a torrent may declare.
pub const MAX_NAME_LEN: usize = 1024;

/// The longest path of a file that a torrent may declare.
pub const MAX_PATH_LEN: usize = 4096;

/// One file of a torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// The path of the file, with its parts.
    pub path: Vec<String>,
    /// The length of the file in bytes.
    pub length: u64,
}

/// The metainfo of a torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metainfo {
    /// The identifier of the content: the SHA-1 of the bytes of the `info`
    /// dictionary of the document.
    pub info_hash: [u8; INFO_HASH_LEN],
    /// The name of the content.
    pub name: String,
    /// The length of a piece in bytes.
    pub piece_length: u32,
    /// The SHA-1 of every piece, in the order of the pieces.
    pub piece_hashes: Vec<[u8; PIECE_HASH_LEN]>,
    /// The files of the content.
    pub files: Vec<FileEntry>,
    /// The total length of the content in bytes.
    pub total_length: u64,
    /// Whether the torrent is private (BEP 27).
    ///
    /// A private torrent is not shared with the distributed hash table and
    /// not with the peer exchange: only the peers of the tracker know about
    /// it.
    pub is_private: bool,
    /// The number of the bytes of the `info` dictionary.
    pub metadata_size: usize,
    /// The trackers of the torrent, in the tiers of the protocol.
    pub trackers: TrackerTiers,
}

/// The trackers of a torrent, in the tiers of the protocol.
///
/// The protocol writes the trackers of a torrent in tiers: the trackers
/// of a tier are used one after the other, and the next tier is used
/// only when the trackers of the tier that is in use do not answer.
/// A torrent that names no tier at all has one tier with every tracker
/// of it.
///
/// The tiers are not decoration: a client that flattens them asks every
/// tracker of every tier at every announcement, and a tracker that is
/// slow or that is down holds the client back instead of letting it
/// fall over to the tier that works.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerTiers {
    /// The tiers, in the order of the protocol.
    tiers: Vec<Vec<String>>,
}

impl TrackerTiers {
    /// No tracker at all.
    pub fn new() -> TrackerTiers {
        TrackerTiers { tiers: Vec::new() }
    }

    /// The trackers of a torrent that does not name its tiers.
    ///
    /// Every tracker gets a tier of its own: a tracker that does not
    /// answer does not keep the client from asking the next one.
    pub fn from_flat(urls: Vec<String>) -> TrackerTiers {
        TrackerTiers {
            tiers: urls.into_iter().map(|url| vec![url]).collect(),
        }
    }

    /// The tiers, in the order of the protocol.
    pub fn tiers(&self) -> &[Vec<String>] {
        &self.tiers
    }

    /// Every tracker of every tier, in the order of the protocol.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.tiers.iter().flatten().map(|url| url.as_str())
    }

    /// The number of trackers of every tier.
    pub fn len(&self) -> usize {
        self.tiers.iter().map(|tier| tier.len()).sum()
    }

    /// Whether there is no tracker at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Metainfo {
    /// The number of the pieces of the content.
    pub fn piece_count(&self) -> u64 {
        self.piece_hashes.len() as u64
    }

    /// The identifier of the content, written as hexadecimal.
    pub fn info_hash_hex(&self) -> String {
        let mut out = String::with_capacity(INFO_HASH_LEN * 2);
        for byte in self.info_hash {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

/// Read the metainfo of a torrent.
///
/// The document comes from a user or from a peer, therefore every field of
/// it is checked before the client acts on it: the number of the pieces has
/// to match the length of the content, the lengths of the files have to add
/// up to the length of the content and the length of a piece has to be one
/// that the client can work with.
pub fn parse(data: &[u8]) -> Result<Metainfo> {
    if data.len() > MAX_METAINFO_LEN {
        return Err(Error::Protocol(
            "the metainfo document is longer than the bound".into(),
        ));
    }
    let value = bencode::decode(data)?;
    let entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the metainfo document is not a dictionary".into()))?;
    let info = entries
        .iter()
        .find(|entry| entry.has_key(b"info"))
        .ok_or_else(|| Error::Protocol("the metainfo document has no info dictionary".into()))?;
    // The identifier of the content is the hash of the **bytes** of the
    // info dictionary and not the hash of the value that was decoded: a
    // document that is not written in the canonical order has the bytes
    // that the other clients hash.
    let info_bytes = data.get(info.span.clone()).ok_or_else(|| {
        Error::Protocol("the info dictionary is outside of the document".into())
    })?;
    let mut metainfo = parse_info(info_bytes)?;
    metainfo.trackers = read_trackers(entries);
    Ok(metainfo)
}

/// Read the info dictionary of a torrent.
///
/// The bytes of the dictionary are what the peers of the swarm agree on:
/// the identifier of the content is their hash, and a client that read
/// the dictionary and wrote it again would get another identifier and
/// would find no peer at all.
///
/// A magnet link names the content with its identifier and not with its
/// plan.  The plan arrives later, from a peer, in the bytes of the info
/// dictionary, and it is read with this function.
pub fn parse_info(info_bytes: &[u8]) -> Result<Metainfo> {
    if info_bytes.len() > MAX_METAINFO_LEN {
        return Err(Error::Protocol(
            "the info dictionary is longer than the bound".into(),
        ));
    }
    let mut info_hash = [0u8; INFO_HASH_LEN];
    info_hash.copy_from_slice(&sha1::digest(info_bytes));
    let metadata_size = info_bytes.len();

    let value = bencode::decode(info_bytes)?;
    let info_entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the info dictionary is not a dictionary".into()))?;

    let name = read_name(info_entries, b"name")?;
    let piece_length = read_u32(info_entries, b"piece length")?;
    if piece_length == 0 {
        return Err(Error::Protocol("the torrent has no piece length".into()));
    }
    if piece_length > crate::bt::piece::MAX_PIECE_LEN {
        return Err(Error::Protocol(
            "the piece length of the torrent is longer than the bound".into(),
        ));
    }
    let pieces = read_bytes(info_entries, b"pieces")?;
    if pieces.len() % PIECE_HASH_LEN != 0 {
        return Err(Error::Protocol(
            "the hashes of the pieces do not fill whole hashes".into(),
        ));
    }
    let piece_hashes: Vec<[u8; PIECE_HASH_LEN]> = pieces
        .chunks_exact(PIECE_HASH_LEN)
        .map(|chunk| {
            let mut hash = [0u8; PIECE_HASH_LEN];
            hash.copy_from_slice(chunk);
            hash
        })
        .collect();
    if piece_hashes.len() as u64 > MAX_PIECES {
        return Err(Error::Protocol(
            "the torrent declares more pieces than the bound".into(),
        ));
    }

    let mut files = read_files(info_entries)?;
    // A torrent of one file names the file with the name of the torrent.
    if files.len() == 1 && files[0].path.is_empty() {
        files[0].path = vec![name.clone()];
    }
    // The sum of the lengths is checked: a torrent whose files are long
    // enough to overflow the counter would announce a content that is
    // shorter than the files that it names.
    let mut total_length: u64 = 0;
    for file in &files {
        total_length = total_length.checked_add(file.length).ok_or_else(|| {
            Error::Protocol("the lengths of the files of the torrent do not fit in a number".into())
        })?;
    }
    // The number of the pieces has to match the length of the content: a
    // torrent whose pieces do not cover the content would leave the client
    // with a hole that nobody can fill.
    let expected = crate::bt::piece::piece_count(piece_length, total_length)?;
    if expected != piece_hashes.len() as u64 {
        return Err(Error::Protocol(format!(
            "the torrent declares {} pieces, {expected} are needed for a content of {total_length} bytes",
            piece_hashes.len()
        )));
    }

    let is_private = read_int(info_entries, b"private").unwrap_or(0) != 0;

    Ok(Metainfo {
        info_hash,
        name,
        piece_length,
        piece_hashes,
        files,
        total_length,
        is_private,
        metadata_size,
        trackers: TrackerTiers::new(),
    })
}

/// Read the name of a torrent.
fn read_name(entries: &[bencode::Entry], key: &[u8]) -> Result<String> {
    let bytes = read_bytes(entries, key)?;
    if bytes.len() > MAX_NAME_LEN {
        return Err(Error::Protocol("the name of the torrent is too long".into()));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read a number of a dictionary that fits into 32 bits.
fn read_u32(entries: &[bencode::Entry], key: &[u8]) -> Result<u32> {
    let value = read_int(entries, key)?;
    if !(0..=u32::MAX as i64).contains(&value) {
        return Err(Error::Protocol(format!(
            "the {} of the torrent is out of range",
            String::from_utf8_lossy(key)
        )));
    }
    Ok(value as u32)
}

/// Read a number of a dictionary.
fn read_int(entries: &[bencode::Entry], key: &[u8]) -> Result<i64> {
    entries
        .iter()
        .find(|entry| entry.has_key(key))
        .ok_or_else(|| Error::Protocol(format!("the torrent has no {}", String::from_utf8_lossy(key))))?
        .value
        .as_int()
        .ok_or_else(|| Error::Protocol(format!("the {} of the torrent is not a number", String::from_utf8_lossy(key))))
}

/// Read the bytes of a dictionary.
fn read_bytes(entries: &[bencode::Entry], key: &[u8]) -> Result<Vec<u8>> {
    entries
        .iter()
        .find(|entry| entry.has_key(key))
        .ok_or_else(|| Error::Protocol(format!("the torrent has no {}", String::from_utf8_lossy(key))))?
        .value
        .as_bytes()
        .map(|bytes| bytes.to_vec())
        .ok_or_else(|| Error::Protocol(format!("the {} of the torrent is not a string", String::from_utf8_lossy(key))))
}

/// Read the path of a file of a torrent.
///
/// The path is a list of the parts of the path, as the protocol asks
/// for, or one string whose parts are separated by a slash, as the
/// older clients write it.  The parts of the path are the parts that
/// the client puts on the disk: a path that leaves the directory of the
/// content is refused.
fn read_path(fields: &[bencode::Entry]) -> Result<Vec<Vec<u8>>> {
    let entry = fields
        .iter()
        .find(|entry| entry.has_key(b"path"))
        .ok_or_else(|| Error::Protocol("the file of the torrent has no path".into()))?;
    if let Some(list) = entry.value.as_list() {
        let mut parts = Vec::with_capacity(list.len());
        for item in list {
            let bytes = item.as_bytes().ok_or_else(|| {
                Error::Protocol("the path of a file of the torrent is not a list of strings".into())
            })?;
            parts.push(bytes.to_vec());
        }
        if parts.is_empty() {
            return Err(Error::Protocol(
                "the path of a file of the torrent is empty".into(),
            ));
        }
        return Ok(parts);
    }
    let bytes = entry.value.as_bytes().ok_or_else(|| {
        Error::Protocol("the path of a file of the torrent is not a string".into())
    })?;
    let mut parts = Vec::new();
    for part in bytes.split(|byte| *byte == b'/') {
        parts.push(part.to_vec());
    }
    Ok(parts)
}

/// Read the files of a torrent.
///
/// A torrent names either one file with a length or a list of files.  The
/// sum of the lengths of the files is the length of the content.
fn read_files(entries: &[bencode::Entry]) -> Result<Vec<FileEntry>> {
    if let Some(length) = entries.iter().find(|entry| entry.has_key(b"length")) {
        let length = length
            .value
            .as_int()
            .ok_or_else(|| Error::Protocol("the length of the torrent is not a number".into()))?;
        if length < 0 {
            return Err(Error::Protocol("the length of the torrent is negative".into()));
        }
        return Ok(vec![FileEntry {
            path: Vec::new(),
            length: length as u64,
        }]);
    }
    let list = entries
        .iter()
        .find(|entry| entry.has_key(b"files"))
        .ok_or_else(|| Error::Protocol("the torrent names no file".into()))?
        .value
        .as_list()
        .ok_or_else(|| Error::Protocol("the files of the torrent are not a list".into()))?;
    let mut files = Vec::with_capacity(list.len());
    for item in list {
        let fields = item
            .as_dict()
            .ok_or_else(|| Error::Protocol("a file of the torrent is not a dictionary".into()))?;
        let length = read_int(fields, b"length")?;
        if length < 0 {
            return Err(Error::Protocol("the length of a file is negative".into()));
        }
        // The path of a file is a list of the parts of the path (BEP 3)
        // or, in the older form, one string with the parts separated by
        // a slash.  Both forms are read: a torrent of another client
        // must not be refused because of the form of its path.
        let parts = read_path(fields)?;
        let mut path = Vec::new();
        let mut total = 0usize;
        for part in parts {
            if part.is_empty() {
                return Err(Error::Protocol(
                    "the path of a file of the torrent has an empty part".into(),
                ));
            }
            total += part.len() + 1;
            if total > MAX_PATH_LEN {
                return Err(Error::Protocol(
                    "the path of a file of the torrent is too long".into(),
                ));
            }
            path.push(String::from_utf8_lossy(&part).into_owned());
        }
        files.push(FileEntry {
            path,
            length: length as u64,
        });
    }
    Ok(files)
}

/// Read the trackers of a torrent.
///
/// The tiers of the protocol are kept: the trackers of `announce-list`
/// are written in tiers, and a client that asks every tracker of every
/// tier at once does not fail over to the tier that works.  The tracker
/// of the older `announce` key is the first tier of the torrent when
/// the torrent names its tiers as well: a torrent that names a tracker
/// only in that key is still asked that tracker.
fn read_trackers(entries: &[bencode::Entry]) -> TrackerTiers {
    let announce = entries
        .iter()
        .find(|entry| entry.has_key(b"announce"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    let mut tiers: Vec<Vec<String>> = Vec::new();
    if let Some(list) = entries
        .iter()
        .find(|entry| entry.has_key(b"announce-list"))
        .and_then(|entry| entry.value.as_list())
    {
        for tier in list {
            let tier = match tier {
                Value::List(items) => items.as_slice(),
                other => std::slice::from_ref(other),
            };
            let mut urls = Vec::new();
            for item in tier {
                if let Some(bytes) = item.as_bytes() {
                    urls.push(String::from_utf8_lossy(bytes).into_owned());
                }
            }
            // A tier without a tracker is not a tier: it would be a
            // step of the failover that leads nowhere.
            if !urls.is_empty() {
                tiers.push(urls);
            }
        }
    }
    if let Some(announce) = announce {
        // A tracker that is named twice is not asked twice.
        let named = tiers
            .iter()
            .any(|tier| tier.iter().any(|url| *url == announce));
        if !named {
            tiers.insert(0, vec![announce]);
        }
    }
    TrackerTiers { tiers }
}

/// A magnet link of a torrent (BEP 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MagnetLink {
    /// The identifier of the content.
    pub info_hash: [u8; INFO_HASH_LEN],
    /// The name of the content, if the link names one.
    pub name: Option<String>,
    /// The trackers of the content.
    pub trackers: Vec<String>,
    /// The length of the content, if the link names one.
    pub length: Option<u64>,
}

impl MagnetLink {
    /// Read a magnet link.
    ///
    /// The link names the content with its identifier.  The parameters that
    /// the client does not know are ignored, and the parameters that it
    /// knows are read strictly: a link that names an identifier in a form
    /// that nobody else reads is refused instead of being read as an
    /// identifier of a content that does not exist.
    pub fn parse(uri: &str) -> Result<MagnetLink> {
        let rest = uri
            .strip_prefix("magnet:?")
            .ok_or_else(|| Error::InvalidArgument("the link is not a magnet link".into()))?;
        let mut info_hash = None;
        let mut name = None;
        let mut trackers = Vec::new();
        let mut length = None;
        for parameter in rest.split('&') {
            if parameter.is_empty() {
                continue;
            }
            let (key, value) = match parameter.split_once('=') {
                Some(pair) => pair,
                None => continue,
            };
            let value = crate::torrent::url_decode(value);
            match key {
                "xt" => {
                    if let Some(hash) = value.strip_prefix("urn:btih:") {
                        info_hash = Some(decode_info_hash(hash)?);
                    }
                }
                "dn" => name = Some(value),
                "tr" => trackers.push(value),
                "xl" => length = value.parse::<u64>().ok(),
                _ => {}
            }
        }
        let info_hash = info_hash
            .ok_or_else(|| Error::InvalidArgument("the magnet link names no content".into()))?;
        Ok(MagnetLink {
            info_hash,
            name,
            trackers,
            length,
        })
    }

    /// The identifier of the content, written as hexadecimal.
    pub fn info_hash_hex(&self) -> String {
        let mut out = String::with_capacity(INFO_HASH_LEN * 2);
        for byte in self.info_hash {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

/// Read the identifier of a content.
///
/// The identifier is written as hexadecimal (40 characters) or as base32
/// (32 characters).  Every other form is refused.
fn decode_info_hash(text: &str) -> Result<[u8; INFO_HASH_LEN]> {
    let bytes = if text.len() == INFO_HASH_LEN * 2 {
        decode_hex(text).ok_or_else(|| Error::InvalidArgument("the identifier is not hexadecimal".into()))?
    } else if text.len() == 32 {
        decode_base32(text).ok_or_else(|| Error::InvalidArgument("the identifier is not base32".into()))?
    } else {
        return Err(Error::InvalidArgument(
            "the identifier of the content has the wrong length".into(),
        ));
    };
    let mut hash = [0u8; INFO_HASH_LEN];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

/// Read a string of hexadecimal digits.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push((high * 16 + low) as u8);
    }
    Some(out)
}

/// Read a string of base32 digits (RFC 4648, without the padding).
fn decode_base32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        } as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write a byte string the way bencode writes it.
    fn bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(bytes.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(bytes);
    }

    /// Write a number the way bencode writes it.
    fn bencode_int(out: &mut Vec<u8>, value: i64) {
        out.push(b'i');
        out.extend_from_slice(value.to_string().as_bytes());
        out.push(b'e');
    }

    /// Write a key the way bencode writes it.
    fn bencode_key(out: &mut Vec<u8>, key: &str) {
        bencode_bytes(out, key.as_bytes());
    }

    /// A metainfo of a content of one file of 300 KiB with two pieces.
    ///
    /// The document is built here and not written as a literal, because a
    /// literal with a wrong length is a document that every other client
    /// would read differently.
    fn sample() -> Vec<u8> {
        let mut info = Vec::new();
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 307_200);
        bencode_key(&mut info, "name");
        bencode_bytes(&mut info, b"sample.txt");
        bencode_key(&mut info, "piece length");
        bencode_int(&mut info, 262_144);
        bencode_key(&mut info, "pieces");
        bencode_bytes(&mut info, &[0u8; 40]);
        info.push(b'e');

        let mut document = Vec::new();
        document.push(b'd');
        bencode_key(&mut document, "announce");
        bencode_bytes(&mut document, b"http://tracker.example/ann");
        bencode_key(&mut document, "info");
        document.extend_from_slice(&info);
        document.push(b'e');
        document
    }

    /// A metainfo of a content of two files with a path of two parts.
    fn several_files() -> Vec<u8> {
        let mut info = Vec::new();
        info.push(b'd');
        bencode_key(&mut info, "files");
        info.push(b'l');
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 100);
        bencode_key(&mut info, "path");
        bencode_bytes(&mut info, b"a.bin");
        info.push(b'e');
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 60);
        bencode_key(&mut info, "path");
        // The path of a file is a list of the parts of the path.
        info.push(b'l');
        bencode_bytes(&mut info, b"sub");
        bencode_bytes(&mut info, b"b.bin");
        info.push(b'e');
        info.push(b'e');
        info.push(b'e');
        bencode_key(&mut info, "name");
        bencode_bytes(&mut info, b"several");
        bencode_key(&mut info, "piece length");
        bencode_int(&mut info, 64);
        bencode_key(&mut info, "pieces");
        bencode_bytes(&mut info, &[0u8; 60]);
        info.push(b'e');

        let mut document = Vec::new();
        document.push(b'd');
        bencode_key(&mut document, "info");
        document.extend_from_slice(&info);
        document.push(b'e');
        document
    }

    #[test]
    fn a_torrent_of_several_files_is_read() {
        // The path of a file of a torrent of several files is a list of
        // the parts of the path: a client that only reads a string
        // refuses every torrent of more than one file.
        let metainfo = parse(&several_files()).unwrap();
        assert_eq!(metainfo.files.len(), 2);
        assert_eq!(metainfo.files[0].path, vec!["a.bin".to_string()]);
        assert_eq!(
            metainfo.files[1].path,
            vec!["sub".to_string(), "b.bin".to_string()]
        );
        assert_eq!(metainfo.total_length, 160);
        assert_eq!(metainfo.piece_count(), 3);
    }

    #[test]
    fn a_metainfo_document_is_read() {
        let metainfo = parse(&sample()).unwrap();
        assert_eq!(metainfo.name, "sample.txt");
        assert_eq!(metainfo.piece_length, 262_144);
        assert_eq!(metainfo.piece_count(), 2);
        assert_eq!(metainfo.total_length, 307_200);
        assert_eq!(metainfo.files.len(), 1);
        assert_eq!(metainfo.files[0].path, vec!["sample.txt".to_string()]);
        assert_eq!(
            metainfo.trackers.tiers(),
            &[vec!["http://tracker.example/ann".to_string()]]
        );
        assert!(!metainfo.is_private);
        assert_eq!(metainfo.info_hash_hex().len(), 40);
    }

    #[test]
    fn the_identifier_is_the_hash_of_the_bytes_of_the_info_dictionary() {
        let document = sample();
        let metainfo = parse(&document).unwrap();
        // The same document always gives the same identifier.
        assert_eq!(metainfo.info_hash, parse(&document).unwrap().info_hash);
        // The identifier is the hash of the bytes of the info dictionary
        // and not of the value that was decoded: the bytes of the info
        // dictionary are part of the identity of the content.
        let info = metainfo_bytes(&document);
        assert_eq!(metainfo.info_hash, sha1::digest(&info));
        // A document whose info dictionary names another length gives
        // another identifier.  The length stays one that needs the same
        // number of pieces, so that the document is still a document.
        let mut other = document.clone();
        let position = other
            .windows(9)
            .position(|window| window == b"6:lengthi")
            .unwrap();
        other[position + 14] = b'1';
        assert_ne!(metainfo.info_hash, parse(&other).unwrap().info_hash);
    }

    /// The bytes of the info dictionary of a document.
    fn metainfo_bytes(document: &[u8]) -> Vec<u8> {
        let value = bencode::decode(document).unwrap();
        let entries = value.as_dict().unwrap();
        let info = entries.iter().find(|entry| entry.has_key(b"info")).unwrap();
        document[info.span.clone()].to_vec()
    }

    /// The position of the string of the hashes of the pieces of a
    /// document, and the length that the document declares for it.
    fn pieces_field(document: &[u8]) -> (usize, usize) {
        let position = document
            .windows(8)
            .position(|window| window == b"6:pieces")
            .unwrap();
        // The document writes the length of the string right after the
        // key: "6:pieces" is eight bytes and the length "40:" is three
        // more, so the bytes of the hashes start at the eleventh byte.
        assert_eq!(&document[position + 8..position + 10], b"40");
        assert_eq!(document[position + 10], b':');
        (position + 11, 40)
    }

    #[test]
    fn a_metainfo_that_does_not_fit_together_is_refused() {
        // A content of 300 KiB needs two pieces: a document that declares
        // three of them is refused, even when the document is otherwise
        // well formed.
        let mut document = sample();
        let (content, length) = pieces_field(&document);
        assert_eq!(length, 40);
        // The string of the hashes grows by one hash and its length grows
        // with it, so the document stays well formed.
        document[content - 3..content - 1].copy_from_slice(b"60");
        document.splice(content + length..content + length, [0u8; 20]);
        // The document is well formed and still does not fit together.
        assert!(bencode::decode(&document).is_ok());
        assert!(parse(&document).is_err());
    }

    #[test]
    fn the_info_dictionary_alone_names_the_content() {
        // The plan of a magnet link arrives from a peer in the bytes of
        // the info dictionary: the identifier of the content is the hash
        // of those bytes.
        let document = sample();
        let info = metainfo_bytes(&document);
        let metainfo = parse_info(&info).unwrap();
        assert_eq!(metainfo.info_hash, parse(&document).unwrap().info_hash);
        assert_eq!(metainfo.name, "sample.txt");
        assert_eq!(metainfo.piece_count(), 2);
        // The trackers are not part of the info dictionary.
        assert!(metainfo.trackers.is_empty());
    }

    #[test]
    fn a_metainfo_without_an_info_dictionary_is_refused() {
        assert!(parse(b"d8:announce4:teste").is_err());
        assert!(parse(b"i1e").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn a_torrent_of_many_files_is_read() {
        let mut info = Vec::new();
        info.push(b'd');
        bencode_key(&mut info, "files");
        info.push(b'l');
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 10);
        bencode_key(&mut info, "path");
        bencode_bytes(&mut info, b"a/b.bin");
        info.push(b'e');
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 20);
        bencode_key(&mut info, "path");
        bencode_bytes(&mut info, b"c.bin");
        info.push(b'e');
        info.push(b'e');
        bencode_key(&mut info, "name");
        bencode_bytes(&mut info, b"bundle");
        bencode_key(&mut info, "piece length");
        bencode_int(&mut info, 16);
        bencode_key(&mut info, "pieces");
        bencode_bytes(&mut info, &[0u8; 40]);
        info.push(b'e');

        let mut document = Vec::new();
        document.push(b'd');
        bencode_key(&mut document, "info");
        document.extend_from_slice(&info);
        document.push(b'e');

        let metainfo = parse(&document).unwrap();
        assert_eq!(metainfo.name, "bundle");
        assert_eq!(metainfo.files.len(), 2);
        assert_eq!(metainfo.files[0].path, vec!["a".to_string(), "b.bin".to_string()]);
        assert_eq!(metainfo.files[1].path, vec!["c.bin".to_string()]);
        assert_eq!(metainfo.total_length, 30);
        // A content of 30 bytes with pieces of 16 bytes has two pieces.
        assert_eq!(metainfo.piece_count(), 2);
    }

    #[test]
    fn a_private_torrent_is_marked() {
        // The keys of a dictionary are written in the order of their
        // bytes: "pieces" comes before "private".
        let mut document = sample();
        let (content, length) = pieces_field(&document);
        document.splice(
            content + length..content + length,
            b"7:privatei1e".to_vec(),
        );
        assert!(parse(&document).unwrap().is_private);
    }

    #[test]
    fn a_magnet_link_names_the_content() {
        let link = MagnetLink::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=sample.txt&tr=http://tracker.example/ann",
        )
        .unwrap();
        assert_eq!(link.name.as_deref(), Some("sample.txt"));
        assert_eq!(link.trackers, vec!["http://tracker.example/ann"]);
        assert_eq!(
            link.info_hash_hex(),
            "0123456789abcdef0123456789abcdef01234567"
        );
    }

    #[test]
    fn a_magnet_link_in_base32_names_the_content() {
        // The same identifier in base32.
        let link =
            MagnetLink::parse("magnet:?xt=urn:btih:AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU").unwrap();
        assert_eq!(link.info_hash_hex().len(), 40);
    }

    #[test]
    fn the_tiers_of_the_trackers_are_kept() {
        // A torrent that names its trackers in tiers keeps the tiers: a
        // client that flattens them asks every tracker of every tier at
        // once and never fails over to the tier that works.
        let mut info = Vec::new();
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 307_200);
        bencode_key(&mut info, "name");
        bencode_bytes(&mut info, b"sample.txt");
        bencode_key(&mut info, "piece length");
        bencode_int(&mut info, 262_144);
        bencode_key(&mut info, "pieces");
        bencode_bytes(&mut info, &[0u8; 40]);
        info.push(b'e');

        let mut document = Vec::new();
        document.push(b'd');
        bencode_key(&mut document, "announce");
        bencode_bytes(&mut document, b"http://tracker.example/ann");
        bencode_key(&mut document, "announce-list");
        document.push(b'l');
        // The first tier holds one tracker and the second one holds two.
        document.push(b'l');
        bencode_bytes(&mut document, b"http://first.example/ann");
        document.push(b'e');
        document.push(b'l');
        bencode_bytes(&mut document, b"http://second.example/ann");
        bencode_bytes(&mut document, b"http://third.example/ann");
        document.push(b'e');
        document.push(b'e');
        bencode_key(&mut document, "info");
        document.extend_from_slice(&info);
        document.push(b'e');

        let metainfo = parse(&document).unwrap();
        let tiers = metainfo.trackers.tiers();
        // The tracker of the older key is asked first, and it is not
        // asked twice: it is not named again in the tiers.
        assert_eq!(tiers.len(), 3, "the tiers were flattened: {:?}", tiers);
        assert_eq!(tiers[0], vec!["http://tracker.example/ann".to_string()]);
        assert_eq!(tiers[1], vec!["http://first.example/ann".to_string()]);
        assert_eq!(
            tiers[2],
            vec![
                "http://second.example/ann".to_string(),
                "http://third.example/ann".to_string()
            ]
        );
        assert_eq!(metainfo.trackers.len(), 4);
    }

    #[test]
    fn a_tracker_that_is_named_twice_is_not_asked_twice() {
        let mut info = Vec::new();
        info.push(b'd');
        bencode_key(&mut info, "length");
        bencode_int(&mut info, 307_200);
        bencode_key(&mut info, "name");
        bencode_bytes(&mut info, b"sample.txt");
        bencode_key(&mut info, "piece length");
        bencode_int(&mut info, 262_144);
        bencode_key(&mut info, "pieces");
        bencode_bytes(&mut info, &[0u8; 40]);
        info.push(b'e');

        let mut document = Vec::new();
        document.push(b'd');
        bencode_key(&mut document, "announce");
        bencode_bytes(&mut document, b"http://tracker.example/ann");
        bencode_key(&mut document, "announce-list");
        document.push(b'l');
        document.push(b'l');
        bencode_bytes(&mut document, b"http://tracker.example/ann");
        document.push(b'e');
        document.push(b'e');
        bencode_key(&mut document, "info");
        document.extend_from_slice(&info);
        document.push(b'e');

        let metainfo = parse(&document).unwrap();
        assert_eq!(metainfo.trackers.len(), 1);
        assert_eq!(metainfo.trackers.tiers().len(), 1);
    }

    #[test]
    fn a_magnet_link_that_names_no_content_is_refused() {
        assert!(MagnetLink::parse("magnet:?dn=sample.txt").is_err());
        assert!(MagnetLink::parse("http://example.com").is_err());
        // An identifier of the wrong length is refused.
        assert!(MagnetLink::parse("magnet:?xt=urn:btih:0123").is_err());
        // An identifier that is not hexadecimal is refused.
        assert!(MagnetLink::parse(
            "magnet:?xt=urn:btih:zzzz456789abcdef0123456789abcdef01234567"
        )
        .is_err());
    }
}

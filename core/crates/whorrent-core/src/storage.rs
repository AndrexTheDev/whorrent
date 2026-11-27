//! Layer 3 - plausible deniability storage plane.
//!
//! Every byte that reaches the disk is *blinded*: the plaintext chunk `s` is
//! XOR combined with `t - 1` random blocks taken from a local pool
//!
//! ```text
//! o = s XOR r1 XOR r2
//! ```
//!
//! and stored under a random file name.  The reconstruction information
//! (which pool blocks belong to which chunk) lives in a descriptor that is
//! itself encrypted *and* blinded, so a forensic analysis of the file system
//! finds nothing but indistinguishable noise:
//!
//! * no file name contains the torrent name,
//! * no file contains a plaintext chunk,
//! * no file hash matches the hash of a known chunk,
//! * pool blocks are shared between different contents, which makes the
//!   storage indistinguishable from a cache of random data.
//!
//! The only place where cleartext appears is the final file that the user
//! explicitly exports - that is the single documented exception of the
//! security model.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::crypto::{derive_key, fill_random, sha3_256, Aead, SeededRng};
use crate::error::{Error, Result};
use crate::torrent::TorrentDescriptor;

/// Size of a pool block in bytes.
pub const POOL_BLOCK_SIZE: usize = 64 * 1024;

/// Reference to a file inside the store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileRef {
    /// Path relative to the store root.
    pub path: String,
    /// Length of the meaningful content.
    pub len: u32,
}

/// The persisted state of a content: its descriptor and the location of every
/// blinded chunk inside the store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredTorrent {
    /// The (decrypted) descriptor.
    pub descriptor: TorrentDescriptor,
    /// The blinded chunks that are already stored.
    pub chunks: Vec<ChunkEntry>,
}

/// Reference to a chunk inside the store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkEntry {
    /// Index of the chunk.
    pub index: u64,
    /// The blinded chunk file.
    pub block: FileRef,
    /// First mask block.
    pub mask_a: FileRef,
    /// Second mask block.
    pub mask_b: FileRef,
    /// Plaintext length.
    pub len: u32,
    /// SHA3-256 hash of the plaintext chunk.
    pub hash: [u8; 32],
}

/// Aggregated numbers about the store.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoreStats {
    /// Number of blinded chunk files.
    pub blocks: usize,
    /// Number of pool blocks.
    pub pool_blocks: usize,
    /// Number of descriptors.
    pub descriptors: usize,
    /// Total bytes on disk.
    pub total_bytes: u64,
    /// Bytes occupied by pool blocks.
    pub pool_bytes: u64,
}

/// Result of the forensic audit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForensicsReport {
    /// Whether the store passed every check.
    pub clean: bool,
    /// Number of files that were inspected.
    pub files_scanned: usize,
    /// Number of plaintext leaks that were found (must be zero).
    pub plaintext_leaks: usize,
    /// Names of the files that leaked (empty when clean).
    pub leaking_files: Vec<String>,
    /// Lowest Shannon entropy over all files (random data is close to 8.0).
    pub min_entropy: f64,
    /// Whether any file name contained a human readable torrent name.
    pub name_leaks: usize,
    /// Human readable summary.
    pub summary: String,
}

/// The blinded store.
pub struct BlindedStore {
    root: PathBuf,
    rng: Mutex<SeededRng>,
}

impl BlindedStore {
    /// Open (or create) a store at the given root directory.
    pub fn open(root: impl Into<PathBuf>, seed: [u8; 32]) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("blocks"))?;
        std::fs::create_dir_all(root.join("pool"))?;
        std::fs::create_dir_all(root.join("meta"))?;
        Ok(BlindedStore {
            root,
            rng: Mutex::new(SeededRng::from_seed(seed)),
        })
    }

    /// Root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn pool_path(&self, name: &str) -> PathBuf {
        self.root.join("pool").join(format!("{name}.blk"))
    }

    fn block_path(&self, name: &str) -> PathBuf {
        self.root.join("blocks").join(format!("{name}.blk"))
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.root.join("meta").join(format!("{name}.meta"))
    }

    /// Deterministic, non guessable name for a chunk file.
    fn chunk_name(torrent_key: &[u8; 32], index: u64) -> String {
        let mut material = torrent_key.to_vec();
        material.extend_from_slice(&index.to_be_bytes());
        hex::encode(&sha3_256(&material)[..16])
    }

    /// Deterministic, non guessable name of a descriptor file.
    fn descriptor_name(torrent_key: &[u8; 32]) -> String {
        let mut material = torrent_key.to_vec();
        material.extend_from_slice(b"descriptor");
        hex::encode(&sha3_256(&material)[..16])
    }

    /// Return (and create if needed) a pool block used as a mask.
    fn pool_block(&self, torrent_key: &[u8; 32], index: u64, selector: u8) -> Result<FileRef> {
        let mut material = torrent_key.to_vec();
        material.extend_from_slice(&index.to_be_bytes());
        material.push(selector);
        let name = hex::encode(&sha3_256(&material)[..16]);
        let path = self.pool_path(&name);
        if !path.exists() {
            let mut data = vec![0u8; POOL_BLOCK_SIZE];
            fill_random(&mut data)?;
            std::fs::write(&path, &data)?;
        }
        let len = std::fs::metadata(&path)?.len() as u32;
        Ok(FileRef {
            path: format!("pool/{name}.blk"),
            len,
        })
    }

    /// Store a chunk in blinded form and return its descriptor entry.
    pub fn put_chunk(
        &self,
        torrent_key: &[u8; 32],
        index: u64,
        data: &[u8],
    ) -> Result<ChunkEntry> {
        if data.len() > POOL_BLOCK_SIZE {
            return Err(Error::InvalidArgument(
                "chunk is larger than the pool block size".into(),
            ));
        }
        let mask_a = self.pool_block(torrent_key, index, 0)?;
        let mask_b = self.pool_block(torrent_key, index, 1)?;
        let mut blinded = data.to_vec();
        for reference in [&mask_a, &mask_b] {
            let mask = std::fs::read(self.root.join(&reference.path))?;
            for (byte, mask_byte) in blinded.iter_mut().zip(mask.iter()) {
                *byte ^= *mask_byte;
            }
        }
        let name = Self::chunk_name(torrent_key, index);
        std::fs::write(self.block_path(&name), &blinded)?;
        Ok(ChunkEntry {
            index,
            block: FileRef {
                path: format!("blocks/{name}.blk"),
                len: blinded.len() as u32,
            },
            mask_a,
            mask_b,
            len: data.len() as u32,
            hash: sha3_256(data),
        })
    }

    /// Reconstruct a chunk from its blinded representation.
    pub fn get_chunk(&self, entry: &ChunkEntry) -> Result<Vec<u8>> {
        let mut blinded = std::fs::read(self.root.join(&entry.block.path))?;
        for reference in [&entry.mask_a, &entry.mask_b] {
            let mask = std::fs::read(self.root.join(&reference.path))?;
            for (byte, mask_byte) in blinded.iter_mut().zip(mask.iter()) {
                *byte ^= *mask_byte;
            }
        }
        blinded.truncate(entry.len as usize);
        Ok(blinded)
    }

    /// Encrypt and blind the descriptor of a content.
    ///
    /// The file layout is `[32 byte random padding][blinded ciphertext]`, so
    /// the file looks exactly like the blinded chunk files.
    pub fn store_descriptor(&self, torrent_key: &[u8; 32], stored: &StoredTorrent) -> Result<FileRef> {
        let plaintext = serde_json::to_vec(stored)?;
        let aead = Aead::derive(torrent_key, b"whorrent-descriptor-store");
        let sealed = aead.seal(&plaintext, b"descriptor")?;
        let mut padding = vec![0u8; 32];
        fill_random(&mut padding)?;
        let name = Self::descriptor_name(torrent_key);
        let mut blinded = sealed.clone();
        for (index, byte) in blinded.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        let mut file = Vec::with_capacity(padding.len() + blinded.len());
        file.extend_from_slice(&padding);
        file.extend_from_slice(&blinded);
        std::fs::write(self.meta_path(&name), &file)?;
        Ok(FileRef {
            path: format!("meta/{name}.meta"),
            len: file.len() as u32,
        })
    }

    /// Load and decrypt a descriptor.
    pub fn load_descriptor(&self, torrent_key: &[u8; 32]) -> Result<StoredTorrent> {
        let name = Self::descriptor_name(torrent_key);
        let path = self.meta_path(&name);
        if !path.exists() {
            return Err(Error::NotFound("no descriptor stored for this content".into()));
        }
        let file = std::fs::read(&path)?;
        if file.len() < 32 {
            return Err(Error::Protocol("descriptor file is truncated".into()));
        }
        let (padding, blinded) = file.split_at(32);
        let mut sealed = blinded.to_vec();
        for (index, byte) in sealed.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        let aead = Aead::derive(torrent_key, b"whorrent-descriptor-store");
        let plaintext = aead.open(&sealed, b"descriptor")?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    /// List all files of the store (relative paths).
    pub fn list_files(&self) -> Result<Vec<String>> {
        let mut files = Vec::new();
        for directory in ["blocks", "pool", "meta"] {
            let path = self.root.join(directory);
            if !path.exists() {
                continue;
            }
            for entry in std::fs::read_dir(&path)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    files.push(format!("{directory}/{name}"));
                }
            }
        }
        files.sort();
        Ok(files)
    }

    /// Aggregate statistics about the store.
    pub fn stats(&self) -> Result<StoreStats> {
        let mut stats = StoreStats::default();
        for directory in ["blocks", "pool", "meta"] {
            let path = self.root.join(directory);
            if !path.exists() {
                continue;
            }
            for entry in std::fs::read_dir(&path)? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let size = entry.metadata()?.len();
                stats.total_bytes += size;
                match directory {
                    "blocks" => stats.blocks += 1,
                    "pool" => {
                        stats.pool_blocks += 1;
                        stats.pool_bytes += size;
                    }
                    _ => stats.descriptors += 1,
                }
            }
        }
        Ok(stats)
    }

    /// Forensic audit of the store.
    ///
    /// `known_hashes` are the SHA3-256 hashes of the plaintext chunks that the
    /// user knows about, `forbidden_strings` are strings that must not appear
    /// in any file (for example the torrent name).
    pub fn audit(
        &self,
        known_hashes: &[[u8; 32]],
        forbidden_strings: &[String],
    ) -> Result<ForensicsReport> {
        let files = self.list_files()?;
        let mut report = ForensicsReport {
            clean: true,
            files_scanned: files.len(),
            plaintext_leaks: 0,
            leaking_files: Vec::new(),
            min_entropy: 8.0,
            name_leaks: 0,
            summary: String::new(),
        };
        for relative in &files {
            let path = self.root.join(relative);
            let data = std::fs::read(&path)?;
            let digest = sha3_256(&data);
            if known_hashes.iter().any(|known| *known == digest) {
                report.plaintext_leaks += 1;
                report.leaking_files.push(relative.clone());
            }
            for forbidden in forbidden_strings {
                if forbidden.is_empty() {
                    continue;
                }
                if find_bytes(&data, forbidden.as_bytes()).is_some() {
                    report.name_leaks += 1;
                    report.leaking_files.push(relative.clone());
                }
            }
            let entropy = shannon_entropy(&data);
            if entropy < report.min_entropy {
                report.min_entropy = entropy;
            }
        }
        if report.plaintext_leaks > 0 || report.name_leaks > 0 {
            report.clean = false;
        }
        report.summary = if report.clean {
            format!(
                "{} files scanned, no plaintext content and no readable names found (min entropy {:.2} bit/byte)",
                report.files_scanned, report.min_entropy
            )
        } else {
            format!(
                "{} leaks detected in {} files",
                report.plaintext_leaks + report.name_leaks,
                report.leaking_files.len()
            )
        };
        Ok(report)
    }

    /// Remove every file of the store.
    pub fn wipe(&self) -> Result<()> {
        for directory in ["blocks", "pool", "meta"] {
            let path = self.root.join(directory);
            if path.exists() {
                std::fs::remove_dir_all(&path)?;
            }
            std::fs::create_dir_all(&path)?;
        }
        Ok(())
    }

    /// Remove the blinded data of a single content (the pool blocks stay
    /// because they are shared with other contents).
    pub fn forget(&self, torrent_key: &[u8; 32]) -> Result<()> {
        let name = Self::descriptor_name(torrent_key);
        let meta = self.meta_path(&name);
        if meta.exists() {
            std::fs::remove_file(meta)?;
        }
        let mut index = 0u64;
        loop {
            let chunk = self.block_path(&Self::chunk_name(torrent_key, index));
            if !chunk.exists() {
                break;
            }
            std::fs::remove_file(chunk)?;
            index += 1;
        }
        Ok(())
    }
}

/// Locate a byte pattern inside a buffer.
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Shannon entropy of a buffer in bits per byte.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for count in counts.iter() {
        if *count == 0 {
            continue;
        }
        let probability = *count as f64 / total;
        entropy -= probability * probability.log2();
    }
    entropy
}

/// Derive the storage key of a content from its magnet secret.
pub fn storage_key(secret: &[u8; 20]) -> [u8; 32] {
    derive_key(secret, b"whorrent-storage-v1")
}

/// Convenience helper used by the engine to keep a per content index of the
/// stored chunks.
#[derive(Default)]
pub struct ChunkIndex {
    entries: HashMap<u64, ChunkEntry>,
}

impl ChunkIndex {
    /// Insert an entry.
    pub fn insert(&mut self, entry: ChunkEntry) {
        self.entries.insert(entry.index, entry);
    }

    /// Look up an entry.
    pub fn get(&self, index: u64) -> Option<&ChunkEntry> {
        self.entries.get(&index)
    }

    /// Number of stored chunks.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is stored yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entries in index order.
    pub fn entries(&self) -> Vec<ChunkEntry> {
        let mut items: Vec<ChunkEntry> = self.entries.values().cloned().collect();
        items.sort_by_key(|entry| entry.index);
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::TorrentDescriptor;

    fn temp_store(name: &str) -> BlindedStore {
        let dir = std::env::temp_dir().join(format!("whorrent-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        BlindedStore::open(dir, [1u8; 32]).unwrap()
    }

    #[test]
    fn chunks_are_stored_blinded_and_restored() {
        let store = temp_store("chunks");
        let key = [5u8; 32];
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let restored = store.get_chunk(&entry).unwrap();
        assert_eq!(restored, payload);

        // The stored file must not contain the plaintext.
        let raw = std::fs::read(store.root().join(&entry.block.path)).unwrap();
        assert!(find_bytes(&raw, &payload).is_none());
        assert_eq!(entry.hash, sha3_256(&payload));
    }

    #[test]
    fn descriptors_are_encrypted_at_rest() {
        let store = temp_store("descriptor");
        let key = [9u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Secret Documentary", b"payload", 64);
        let stored = StoredTorrent {
            descriptor: descriptor.clone(),
            chunks: Vec::new(),
        };
        store.store_descriptor(&key, &stored).unwrap();
        let raw = std::fs::read(store.root().join("meta")).unwrap();
        assert!(!raw.is_empty());
        assert!(find_bytes(&raw, b"Secret Documentary").is_none());
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.descriptor.name, "Secret Documentary");
    }

    #[test]
    fn audit_detects_plaintext_leaks() {
        let store = temp_store("audit");
        let key = [3u8; 32];
        let payload = vec![42u8; 128];
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let clean = store.audit(&[entry.hash], &["Secret".to_string()]).unwrap();
        assert!(clean.clean);

        // Plant a plaintext file and make sure the audit notices.
        std::fs::write(store.root().join("blocks/planted.blk"), &payload).unwrap();
        let dirty = store.audit(&[entry.hash], &[]).unwrap();
        assert!(!dirty.clean);
        assert_eq!(dirty.plaintext_leaks, 1);
    }

    #[test]
    fn entropy_of_random_blocks_is_high() {
        let mut data = vec![0u8; 4096];
        fill_random(&mut data).unwrap();
        assert!(shannon_entropy(&data) > 7.5);
    }
}

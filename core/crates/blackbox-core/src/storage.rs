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
//! finds no readable content:
//!
//! * no file name contains the torrent name,
//! * no file contains a plaintext chunk,
//! * no file hash matches the hash of a known chunk,
//! * pool blocks are shared between different contents.
//!
//! The audit of the store ([`BlindedStore::audit`]) proves the first three
//! of them for the chunks and for the names that the caller knows about,
//! and it measures the entropy of the files.  It does **not** prove that
//! the store is indistinguishable from random data: that is a claim about
//! every possible observer, and nobody outside this project has audited
//! it.
//!
//! The only place where cleartext appears is the final file that the user
//! explicitly exports - that is the single documented exception of the
//! security model.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{derive_key, fill_random, sha3_512, Aead, NONCE_LEN};
use crate::error::{Error, Result};
use crate::torrent::{TorrentDescriptor, CONTENT_ID_LEN};

/// Size of a pool block in bytes.
pub const POOL_BLOCK_SIZE: usize = 64 * 1024;
/// Number of blocks in the shared pool of random masks.
pub const POOL_BLOCKS: usize = 16;
/// Number of chunk indices that are scanned when a content is forgotten and
/// its descriptor cannot be read.
pub const FORGET_SCAN_LIMIT: u64 = 4096;
/// Version of the metadata file of a content.
///
/// Version 1 keeps the descriptor in the file and the entries of the chunks
/// in a journal of their own.  Version 0 kept both in the same file, so
/// the file had to be rewritten after every chunk.
const JOURNAL_METADATA_VERSION: u32 = 1;
/// Version written by this client. Readers enumerate supported layouts
/// independently, so changing the writer cannot implicitly accept a new one.
const METADATA_VERSION: u32 = JOURNAL_METADATA_VERSION;
/// Size of a block of the keystream that hides the metadata of a content.
const METADATA_BLOCK: usize = 64;

/// Reference to a file inside the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// The file that holds the metadata of a content.
///
/// Version 1 keeps the descriptor in the file and the entries of the chunks
/// in a journal of their own.  Version 0 is the first version of the file:
/// it kept the descriptor and the entries of the chunks in the same file,
/// so the whole file had to be rewritten after every chunk and the cost of
/// a transfer was quadratic in the number of chunks.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct MetadataFile {
    /// Version of the file.
    #[serde(default)]
    version: u32,
    /// The descriptor of the content.
    descriptor: TorrentDescriptor,
    /// The entries of the chunks (only the first version of the file).
    #[serde(default)]
    chunks: Vec<ChunkEntry>,
}

// The writer borrows the descriptor instead of cloning its sensitive fields.
#[derive(Serialize)]
struct MetadataFileRef<'a> {
    version: u32,
    descriptor: &'a TorrentDescriptor,
    chunks: &'a [ChunkEntry],
}

/// Reference to a chunk inside the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkEntry {
    /// Index of the chunk.
    pub index: u64,
    /// The blinded chunk file.
    pub block: FileRef,
    /// First mask block.
    pub mask_a: FileRef,
    /// Second mask block.
    pub mask_b: FileRef,
    /// Nonce that makes the mask of this chunk unique.
    ///
    /// The blocks of the pool are shared between all the chunks, so two
    /// chunks can pick the same pair of blocks.  Without a perturbation a
    /// known plaintext would reveal the mask of every other chunk that uses
    /// the same pair.  The nonce is only known to the holder of the secret,
    /// it lives in the encrypted descriptor, and the keystream of the chunk
    /// is derived from it and from the secret.
    pub nonce: [u8; NONCE_LEN],
    /// Plaintext length.
    pub len: u32,
    /// SHA3-512 hash of the plaintext chunk.
    #[serde(with = "crate::crypto::digest")]
    pub hash: [u8; CONTENT_ID_LEN],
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
    /// Number of journals that hold the entries of the chunks.
    pub journals: usize,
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

/// A file system abstraction of the blinded store.
///
/// The Android client and the command line use the file system backend, the
/// browser build (which has no file system at all) uses the in memory
/// backend.  Both backends hold exactly the same bytes, so the forensic
/// audit produces the same result in every environment.
pub trait StoreBackend: Send + Sync {
    /// Write a file (path relative to the store root).
    fn write(&self, path: &str, data: &[u8]) -> Result<()>;
    /// Replace a descriptor. The default delegates to `write` and may tear;
    /// implementations can override it with an atomic replacement. This does
    /// not promise durable ordering with the journal.
    fn replace_descriptor(&self, path: &str, data: &[u8]) -> Result<()> {
        self.write(path, data)
    }
    /// Prepare a newly staged legacy journal before replacing its descriptor.
    /// The default is a no-op and gives no persistence guarantees. A backend
    /// may synchronize the journal and its directory; an error stops migration
    /// before descriptor replacement.
    fn sync_migration_journal(&self, _path: &str) -> Result<()> {
        Ok(())
    }
    /// Append bytes to a file (the file is created when it is missing).
    ///
    /// The journal of the chunks of a content grows with every chunk, so
    /// the metadata of a content is not rewritten again and again.
    fn append(&self, path: &str, data: &[u8]) -> Result<()>;
    /// Read a file (path relative to the store root).
    fn read(&self, path: &str) -> Result<Vec<u8>>;
    /// Whether the file exists.
    fn exists(&self, path: &str) -> bool;
    /// Length of a file in bytes.
    fn len(&self, path: &str) -> Result<u64>;
    /// The file names inside a directory (relative to the store root).
    fn list(&self, directory: &str) -> Result<Vec<String>>;
    /// Remove a single file.
    fn remove(&self, path: &str) -> Result<()>;
    /// Remove every file of a directory.
    fn clear(&self, directory: &str) -> Result<()>;
}

/// The file system backend of the store.
pub struct FsBackend {
    root: PathBuf,
}

impl FsBackend {
    /// Create the backend and its three directories.
    pub fn new(root: PathBuf) -> Result<Self> {
        for directory in ["blocks", "pool", "meta"] {
            std::fs::create_dir_all(root.join(directory))?;
        }
        Ok(FsBackend { root })
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    // Directory synchronization is used only where this backend explicitly
    // supports it. Other platforms do not obtain a durability guarantee for
    // journal or descriptor directory entries.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn sync_metadata_directory(directory: &Path) -> std::io::Result<()> {
        std::fs::File::open(directory)?.sync_all()
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn sync_metadata_directory(_directory: &Path) -> std::io::Result<()> {
        Ok(())
    }

    // Write the new descriptor into a uniquely created file in the same
    // directory, then rename it over the old descriptor. The injectable
    // writer also lets tests exercise a failure after a partial write.
    fn replace_descriptor_with<F>(&self, relative: &str, write: F) -> Result<()>
    where
        F: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    {
        self.replace_descriptor_with_sync(relative, write, Self::sync_metadata_directory)
    }

    // The separate sync callback permits a test to inject an error after the
    // rename, where the visible descriptor has already changed.
    fn replace_descriptor_with_sync<F, S>(
        &self,
        relative: &str,
        write: F,
        sync_directory: S,
    ) -> Result<()>
    where
        F: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
        S: FnOnce(&Path) -> std::io::Result<()>,
    {
        let target = self.path(relative);
        let directory = target.parent().ok_or_else(|| {
            Error::InvalidArgument("descriptor path has no parent".into())
        })?;
        let mut created = None;
        for _ in 0..16 {
            let mut random = [0u8; 16];
            fill_random(&mut random)?;
            let temporary = directory.join(format!(".blackbox-{}.tmp", hex::encode(random)));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&temporary) {
                Ok(file) => {
                    created = Some((temporary, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let (temporary, mut file) = created.ok_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not create a unique temporary descriptor",
            ))
        })?;
        let result = (|| -> std::io::Result<()> {
            write(&mut file)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, &target)
        })();
        if let Err(error) = result {
            // Cleanup is best-effort. A crash or a removal failure can leave
            // an encrypted temporary file behind.
            let _ = std::fs::remove_file(&temporary);
            return Err(error.into());
        }
        // The rename already committed the visible descriptor. If the
        // directory barrier fails, the result is an error, but it must not
        // imply that the old descriptor remains in place.
        sync_directory(directory).map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("descriptor replaced but directory synchronization failed; durability is uncertain: {error}"),
            ))
        })?;
        Ok(())
    }
}

impl StoreBackend for FsBackend {
    fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        std::fs::write(self.path(path), data)?;
        Ok(())
    }

    fn replace_descriptor(&self, path: &str, data: &[u8]) -> Result<()> {
        self.replace_descriptor_with(path, |file| file.write_all(data))
    }

    fn sync_migration_journal(&self, path: &str) -> Result<()> {
        let journal = self.path(path);
        // Open without truncation; a successful flush in append is not a
        // durable-write barrier. The directory entry needs its own barrier.
        std::fs::OpenOptions::new().write(true).open(&journal)?.sync_all()?;
        let directory = journal.parent().ok_or_else(|| {
            Error::InvalidArgument("journal path has no parent".into())
        })?;
        Self::sync_metadata_directory(directory)?;
        Ok(())
    }

    fn append(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path(path))?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    }

    fn read(&self, path: &str) -> Result<Vec<u8>> {
        Ok(std::fs::read(self.path(path))?)
    }

    fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }

    fn len(&self, path: &str) -> Result<u64> {
        Ok(std::fs::metadata(self.path(path))?.len())
    }

    fn list(&self, directory: &str) -> Result<Vec<String>> {
        let root = self.path(directory);
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                names.push(entry.file_name().to_string_lossy().to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn remove(&self, path: &str) -> Result<()> {
        let file = self.path(path);
        if file.exists() {
            std::fs::remove_file(file)?;
        }
        Ok(())
    }

    fn clear(&self, directory: &str) -> Result<()> {
        let root = self.path(directory);
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        std::fs::create_dir_all(&root)?;
        Ok(())
    }
}

/// The in memory backend of the store (used by the browser build).
#[derive(Default)]
pub struct MemBackend {
    files: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemBackend {
    /// Create an empty backend.
    pub fn new() -> Self {
        MemBackend {
            files: Mutex::new(HashMap::new()),
        }
    }
}

impl StoreBackend for MemBackend {
    fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut files = crate::guard::lock(&self.files);
        files.insert(path.to_string(), data.to_vec());
        Ok(())
    }

    fn append(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut files = crate::guard::lock(&self.files);
        files.entry(path.to_string()).or_default().extend_from_slice(data);
        Ok(())
    }

    fn read(&self, path: &str) -> Result<Vec<u8>> {
        let files = crate::guard::lock(&self.files);
        files
            .get(path)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("the store holds no file {path}")))
    }

    fn exists(&self, path: &str) -> bool {
        let files = crate::guard::lock(&self.files);
        files.contains_key(path)
    }

    fn len(&self, path: &str) -> Result<u64> {
        let files = crate::guard::lock(&self.files);
        let data = files
            .get(path)
            .ok_or_else(|| Error::NotFound(format!("the store holds no file {path}")))?;
        Ok(data.len() as u64)
    }

    fn list(&self, directory: &str) -> Result<Vec<String>> {
        let prefix = format!("{directory}/");
        let files = crate::guard::lock(&self.files);
        let mut names: Vec<String> = files
            .keys()
            .filter_map(|key| key.strip_prefix(&prefix).map(|name| name.to_string()))
            .collect();
        names.sort();
        Ok(names)
    }

    fn remove(&self, path: &str) -> Result<()> {
        let mut files = crate::guard::lock(&self.files);
        files.remove(path);
        Ok(())
    }

    fn clear(&self, directory: &str) -> Result<()> {
        let prefix = format!("{directory}/");
        let mut files = crate::guard::lock(&self.files);
        files.retain(|key, _| !key.starts_with(&prefix));
        Ok(())
    }
}

/// The blinded store.
pub struct BlindedStore {
    backend: Arc<dyn StoreBackend>,
    root: PathBuf,
    /// The version of the store.
    ///
    /// The number is raised by every write, so a reader can tell whether the
    /// bytes on the disk are the ones it has seen before.  The forensic
    /// audit of the engine uses it: the audit reads every file of the store
    /// and it must not do that again and again for the same bytes.
    version: AtomicU64,
}

/// The keystream that hides the mask of a chunk.
///
/// The pool of the masks is in the clear on the disk, so the
/// perturbation that makes the effective mask of a chunk unique has to
/// be secret.  A short nonce that repeats would not be: an attacker who
/// owns the pool could try every pair of blocks and recognise the
/// nonce in the remainder, which would let them confirm a suspected
/// plaintext — and read the file.  The keystream is therefore derived
/// from the key of the content (the magnet secret) and from the nonce
/// of the chunk, so it is different for every chunk and unknown to
/// everybody who does not hold the secret.
pub fn chunk_keystream(
    torrent_key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    index: u64,
    len: usize,
) -> Vec<u8> {
    // Guard the partially built stream if construction unwinds. Append only
    // the required bytes of the last block: extending by a full block and
    // truncating later could reallocate and leave old secret bytes behind.
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut material = Vec::with_capacity(NONCE_LEN + 8 + 4);
        material.extend_from_slice(nonce);
        material.extend_from_slice(&index.to_be_bytes());
        material.extend_from_slice(&counter.to_be_bytes());
        let block = Zeroizing::new(crate::crypto::hmac_sha3_512(torrent_key, &material));
        append_keystream_block(&mut out, &block, len);
        counter = counter.wrapping_add(1);
    }
    std::mem::take(&mut *out)
}

// `out` has capacity for the complete requested stream. Never append beyond
// that length, even temporarily, so the secret buffer does not grow again.
fn append_keystream_block(out: &mut Vec<u8>, block: &[u8; 64], len: usize) {
    let take = (len - out.len()).min(block.len());
    out.extend_from_slice(&block[..take]);
}

// A corrupted block can be longer than its declared chunk length. Wipe the
// reconstructed tail before Vec::truncate makes it inaccessible.
fn wipe_chunk_tail(data: &mut [u8], len: usize) {
    data[len..].zeroize();
}

/// The keystream that hides the metadata of a content.
///
/// The entries of the chunks live in a journal that grows with every chunk.
/// The journal is masked with a stream that is derived from the key of the
/// content, so that the file looks like the random data of the pool.  The
/// stream depends on the position of the byte and not on the length of the
/// file, so a record can be appended to the journal without rewriting it
/// and without breaking the mask of the records that are already there.
/// The returned keystream belongs to the caller, who must protect and wipe it.
pub fn metadata_keystream(torrent_key: &[u8; 32], offset: u64, len: usize) -> Vec<u8> {
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let mut position = offset;
    while out.len() < len {
        let block = position / METADATA_BLOCK as u64;
        let inside = (position % METADATA_BLOCK as u64) as usize;
        let mut material = Vec::with_capacity(20 + 8);
        material.extend_from_slice(b"blackbox-metadata-v1");
        material.extend_from_slice(&block.to_be_bytes());
        let digest = Zeroizing::new(crate::crypto::hmac_sha3_512(torrent_key, &material));
        let take = (METADATA_BLOCK - inside).min(len - out.len());
        out.extend_from_slice(&digest[inside..inside + take]);
        position += take as u64;
    }
    // The public API transfers the stream to its caller, which is responsible
    // for wiping it when appropriate.
    std::mem::take(&mut *out)
}

// Unknown metadata versions must never be treated as the current layout.
fn unsupported_metadata_version(version: u32) -> Error {
    Error::Unsupported(format!("unsupported descriptor metadata version {version}"))
}

/// Whether a byte stream repeats with a short period.
///
/// The keystream that hides the mask of a chunk is a pseudo random stream:
/// it does not repeat with a short period.  A nonce that repeats would be
/// recognisable, and an attacker who owns the pool could use it to confirm
/// a suspected plaintext.
pub fn has_short_period(data: &[u8], period: usize) -> bool {
    if period == 0 || data.len() <= period {
        return false;
    }
    for index in period..data.len() {
        if data[index] != data[index % period] {
            return false;
        }
    }
    true
}

impl BlindedStore {
    /// Open (or create) a store at the given root directory.
    ///
    /// The store has no secret of its own: the confidentiality of the
    /// files comes from the key of the content, which is the secret of the
    /// magnet.  A seed of the store would have to survive every restart
    /// of the client to be of any use, and the seed of a run does not: a
    /// run draws a new one every time it starts.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let backend = FsBackend::new(root.clone())?;
        Ok(BlindedStore {
            backend: Arc::new(backend),
            root,
            version: AtomicU64::new(0),
        })
    }

    /// Open a store that keeps everything in memory.
    ///
    /// The browser build has no file system, the in memory store keeps the
    /// blinded bytes nevertheless and the forensic audit stays meaningful.
    pub fn in_memory() -> Result<Self> {
        Ok(BlindedStore {
            backend: Arc::new(MemBackend::new()),
            root: PathBuf::from("/memory"),
            version: AtomicU64::new(0),
        })
    }

    /// Root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The version of the store.
    ///
    /// The number is raised by every write.  A reader that has seen the
    /// bytes of a version knows that they are still the bytes on the disk.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    /// Record that the store has changed.
    fn changed(&self) {
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Read a raw file of the store (used by the forensic audit).
    pub fn read_raw(&self, path: &str) -> Result<Vec<u8>> {
        self.backend.read(path)
    }

    /// Write a raw file into the store (used by the forensic audit).
    pub fn write_raw(&self, path: &str, data: &[u8]) -> Result<()> {
        self.backend.write(path, data)?;
        self.changed();
        Ok(())
    }

    /// Whether the store holds a file.
    pub fn exists(&self, path: &str) -> bool {
        self.backend.exists(path)
    }

    fn pool_path(&self, name: &str) -> String {
        format!("pool/{name}.blk")
    }

    fn block_path(&self, name: &str) -> String {
        format!("blocks/{name}.blk")
    }

    fn meta_path(&self, name: &str) -> String {
        format!("meta/{name}.meta")
    }

    /// The path of the journal that holds the entries of the chunks.
    ///
    /// The journal is a file of its own so that the metadata of a content
    /// does not have to be rewritten after every chunk.
    fn journal_path(&self, name: &str) -> String {
        format!("meta/{name}.chunks")
    }

    /// Deterministic, non guessable name for a chunk file.
    fn chunk_name(torrent_key: &[u8; 32], index: u64) -> String {
        // The name is derived with the key of the content: the buffer that
        // is hashed is key material and is wiped before the name is used.
        let mut material = Zeroizing::new(torrent_key.to_vec());
        material.extend_from_slice(&index.to_be_bytes());
        hex::encode(&sha3_512(&material)[..16])
    }

    /// Deterministic, non guessable name of a descriptor file.
    fn descriptor_name(torrent_key: &[u8; 32]) -> String {
        // The name is derived with the key of the content: the buffer that
        // is hashed is key material and is wiped before the name is used.
        let mut material = Zeroizing::new(torrent_key.to_vec());
        material.extend_from_slice(b"descriptor");
        hex::encode(&sha3_512(&material)[..16])
    }

    /// Return a block of the shared pool of random masks.
    ///
    /// The pool is **shared between all contents**: the block is picked at
    /// random, so the size of the pool does not reveal how many chunks a
    /// content has.  The mapping from a chunk to its masks lives in the
    /// descriptor, which is encrypted *and* blinded, so an observer of the
    /// file system cannot follow it.
    ///
    /// `exclude` names a block that must not be picked, the two masks of a
    /// chunk have to be different blocks.  Otherwise they would cancel each
    /// other out and the plaintext would end up on the disk.
    fn pool_block(&self, exclude: Option<&str>) -> Result<FileRef> {
        // The listing returns the names of the files, the extension is
        // stripped so that the blocks are named like the other files of the
        // store.
        let mut names: Vec<String> = Vec::new();
        for entry in self.backend.list("pool")? {
            let trimmed = entry.strip_suffix(".blk").unwrap_or(entry.as_str());
            names.push(trimmed.to_string());
        }
        // The pool grows to its target size and never beyond it, the size of
        // the pool does not depend on the number of chunks.
        while names.len() < POOL_BLOCKS {
            let mut name_bytes = [0u8; 16];
            fill_random(&mut name_bytes)?;
            let name = hex::encode(name_bytes);
            let mut data = vec![0u8; POOL_BLOCK_SIZE];
            fill_random(&mut data)?;
            self.backend.write(&self.pool_path(&name), &data)?;
            names.push(name);
        }
        // The excluded block is not a candidate, the two masks of a chunk
        // have to be different blocks.
        let candidates: Vec<String> = names
            .iter()
            .filter(|name| {
                let path = self.pool_path(name.as_str());
                Some(path.as_str()) != exclude
            })
            .cloned()
            .collect();
        if candidates.is_empty() {
            return Err(Error::Protocol("the pool has no block left".into()));
        }
        let mut choice_bytes = [0u8; 8];
        fill_random(&mut choice_bytes)?;
        let choice = u64::from_le_bytes(choice_bytes) as usize % candidates.len();
        let path = self.pool_path(&candidates[choice]);
        // The length of a block of the pool is small, but a truncated
        // value would describe a block that is not the one on the disk.
        let len = u32::try_from(self.backend.len(&path)?).map_err(|_| {
            Error::Protocol("the block of the pool is too large".into())
        })?;
        Ok(FileRef { path, len })
    }

    /// The effective mask of a chunk.
    ///
    /// The two blocks of the pool are combined with the keystream of the
    /// chunk.  The blocks are shared between all the chunks, so two chunks
    /// can pick the same pair of blocks: the keystream makes the effective
    /// mask of every chunk different.  Without it a known plaintext would
    /// reveal the mask of every other chunk that uses the same pair of
    /// blocks.
    fn effective_mask(mask_a: &[u8], mask_b: &[u8], keystream: &[u8], len: usize) -> Vec<u8> {
        let mut mask = vec![0u8; len];
        for (index, byte) in mask.iter_mut().enumerate() {
            let a = mask_a.get(index).copied().unwrap_or(0);
            let b = mask_b.get(index).copied().unwrap_or(0);
            *byte = a ^ b ^ keystream.get(index).copied().unwrap_or(0);
        }
        mask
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
        let mask_a = self.pool_block(None)?;
        let mask_b = self.pool_block(Some(mask_a.path.as_str()))?;
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let block_a = self.backend.read(&mask_a.path)?;
        let block_b = self.backend.read(&mask_b.path)?;
        let keystream = Zeroizing::new(chunk_keystream(torrent_key, &nonce, index, data.len()));
        let mask = Zeroizing::new(Self::effective_mask(&block_a, &block_b, &keystream, data.len()));
        // This buffer briefly contains plaintext before blinding, including
        // on early returns. The caller retains ownership of `data`.
        let mut blinded = Zeroizing::new(data.to_vec());
        for (byte, mask_byte) in blinded.iter_mut().zip(mask.iter()) {
            *byte ^= *mask_byte;
        }
        let name = Self::chunk_name(torrent_key, index);
        self.backend.write(&self.block_path(&name), &blinded)?;
        self.changed();
        Ok(ChunkEntry {
            index,
            block: FileRef {
                path: format!("blocks/{name}.blk"),
                len: blinded.len() as u32,
            },
            mask_a,
            mask_b,
            nonce,
            len: data.len() as u32,
            hash: sha3_512(data),
        })
    }

    /// Reconstruct a chunk from its blinded representation.
    ///
    /// The key of the content is needed: the keystream of the mask is
    /// derived from it, so a chunk cannot be read without the secret of the
    /// content.
    pub fn get_chunk(&self, torrent_key: &[u8; 32], entry: &ChunkEntry) -> Result<Vec<u8>> {
        let mut blinded = self.backend.read(&entry.block.path)?;
        let block_a = self.backend.read(&entry.mask_a.path)?;
        let block_b = self.backend.read(&entry.mask_b.path)?;
        // A mask block that is shorter than the chunk would leave the
        // plaintext of the missing bytes in the clear: the store refuses to
        // serve the chunk instead of handing out a partly readable file.
        if block_a.len() < blinded.len() || block_b.len() < blinded.len() {
            return Err(Error::Protocol(
                "the mask of the chunk is shorter than the chunk".into(),
            ));
        }
        // A block that was cut on the disk is shorter than the plan of the
        // chunk: the chunk cannot be rebuilt from it.
        if (entry.len as usize) > blinded.len() {
            return Err(Error::Protocol(
                "the block of the chunk is shorter than the chunk".into(),
            ));
        }
        let keystream = Zeroizing::new(chunk_keystream(
            torrent_key, &entry.nonce, entry.index, blinded.len(),
        ));
        let mask = Zeroizing::new(Self::effective_mask(&block_a, &block_b, &keystream, blinded.len()));
        for (byte, mask_byte) in blinded.iter_mut().zip(mask.iter()) {
            *byte ^= *mask_byte;
        }
        wipe_chunk_tail(&mut blinded, entry.len as usize);
        blinded.truncate(entry.len as usize);
        Ok(blinded)
    }

    /// Encrypt and blind the descriptor of a content.
    ///
    /// An existing descriptor that is damaged, unauthenticated or has an
    /// unknown metadata version is not overwritten. The error is returned to
    /// the caller so the existing bytes remain available for recovery.
    /// Version 0 migration resumes an existing journal only when every
    /// authenticated record is an exact prefix of the legacy entries. It writes
    /// missing entries before replacing the descriptor and verifies every staged
    /// journal record by reading it back. The filesystem backend stages the descriptor
    /// in the same directory before renaming it and synchronizes
    /// staged journal data first. On Linux and Android, the filesystem backend
    /// also synchronizes the directory before and after the rename. If the
    /// post-rename synchronization fails, an error is returned even though the
    /// descriptor has already been replaced. Custom backends may still tear
    /// writes or skip synchronization. This is not a proven crash-safe
    /// migration; callers must serialize concurrent changes and keep a backup.
    ///
    /// The file layout is `[32 byte random padding][blinded ciphertext]`, so
    /// the file looks exactly like the blinded chunk files.
    ///
    /// The file holds the descriptor and nothing else: the entries of the
    /// chunks live in the journal of the content (see
    /// [`BlindedStore::append_chunk_entry`]), so the file is written once
    /// and not again after every chunk.
    pub fn store_descriptor(
        &self,
        torrent_key: &[u8; 32],
        descriptor: &TorrentDescriptor,
    ) -> Result<FileRef> {
        // A file of the first version kept the entries of the chunks in the
        // file itself.  They are moved to the journal, so that a store that
        // was written by an older client keeps its chunks.
        let legacy = self.legacy_chunk_entries(torrent_key)?;
        let name = Self::descriptor_name(torrent_key);
        let journal = self.journal_path(&name);
        // An interrupted migration can leave a complete prefix of records.
        // Verify every record before writing anything; ambiguous or damaged
        // journals must be retained for manual recovery.
        let mut prefix_len = 0usize;
        if let Some(entries) = &legacy {
            if self.backend.exists(&journal) {
                self.visit_chunk_records(torrent_key, |record| {
                    if entries.get(prefix_len) != Some(&record) {
                        return Err(Error::Unsupported(
                            "existing journal is not a prefix of the legacy metadata; back up and reconcile both files".into(),
                        ));
                    }
                    prefix_len += 1;
                    Ok(())
                })?;
            }
        }
        let file = MetadataFileRef {
            version: METADATA_VERSION,
            descriptor,
            chunks: &[],
        };
        // Keep the partially serialized buffer guarded even if serialization
        // fails. The descriptor itself remains owned by the caller.
        let mut plaintext = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *plaintext, &file)?;
        let aead = Aead::derive(torrent_key, b"blackbox-descriptor-store");
        let sealed = Zeroizing::new(aead.seal(&plaintext, b"descriptor")?);
        let mut padding = vec![0u8; 32];
        fill_random(&mut padding)?;
        // The copy that is masked towards the disk holds the sealed
        // descriptor; it is wiped once the file content exists.
        let mut blinded = Zeroizing::new(sealed.to_vec());
        for (index, byte) in blinded.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        // The file content is the padded, masked ciphertext: it is what the
        // disk holds, and the copy in memory is wiped once the backend has
        // taken it.
        let mut file_bytes = Zeroizing::new(Vec::with_capacity(padding.len() + blinded.len()));
        file_bytes.extend_from_slice(&padding);
        file_bytes.extend_from_slice(&blinded);
        // Keep the v0 descriptor intact until every entry has been appended.
        // A complete matching prefix can be resumed; a truncated record or
        // divergent journal is rejected before any additional writes.
        if let Some(entries) = legacy {
            let has_entries = !entries.is_empty();
            for entry in entries.iter().skip(prefix_len) {
                self.append_chunk_entry(torrent_key, entry)?;
            }
            if has_entries {
                // If the backend cannot finish the barrier, leave the old
                // descriptor in place and retain the staged journal.
                self.backend.sync_migration_journal(&journal)?;
                // Check all records in order, including duplicate indices;
                // the normal journal reader resolves duplicates only later.
                // This detects failures visible on read-back, not a backend
                // that lies about reads or durability.
                let mismatch = || Error::Protocol(
                    "staged journal does not match the legacy metadata; descriptor not replaced".into(),
                );
                let mut expected = entries.iter();
                self.visit_chunk_records(torrent_key, |staged| {
                    if expected.next() != Some(&staged) {
                        return Err(mismatch());
                    }
                    Ok(())
                })?;
                if expected.next().is_some() {
                    return Err(mismatch());
                }
            }
        }
        // A custom backend may partially modify the descriptor on failure.
        let result = self.backend.replace_descriptor(&self.meta_path(&name), &file_bytes);
        self.changed();
        result?;
        Ok(FileRef {
            path: format!("meta/{name}.meta"),
            len: file_bytes.len() as u32,
        })
    }

    /// The entries of the chunks of a file of the first version.
    ///
    /// The first version of the metadata file kept the entries of the
    /// chunks in the file itself.  They are read once, when the file is
    /// replaced, and are moved to the journal.
    fn legacy_chunk_entries(&self, torrent_key: &[u8; 32]) -> Result<Option<Vec<ChunkEntry>>> {
        let name = Self::descriptor_name(torrent_key);
        let path = self.meta_path(&name);
        if !self.backend.exists(&path) {
            return Ok(None);
        }
        let file = self.backend.read(&path)?;
        if file.len() < 32 {
            return Err(Error::Protocol("existing descriptor file is truncated".into()));
        }
        let (padding, blinded) = file.split_at(32);
        // The unmasked ciphertext is wiped as soon as the plaintext exists.
        let mut sealed = Zeroizing::new(blinded.to_vec());
        for (index, byte) in sealed.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        let aead = Aead::derive(torrent_key, b"blackbox-descriptor-store");
        // A file exists at the key-derived path. If it is damaged or uses
        // an unknown format, overwriting it could destroy recoverable data.
        let plaintext = Zeroizing::new(aead.open(&sealed, b"descriptor")?);
        let metadata: MetadataFile = serde_json::from_slice(&plaintext)?;
        match metadata.version {
            0 => Ok(Some(metadata.chunks)),
            JOURNAL_METADATA_VERSION => Ok(None),
            version => Err(unsupported_metadata_version(version)),
        }
    }

    /// Append the entry of a chunk to the journal of a content.
    ///
    /// The journal grows with every chunk: the metadata of a content is not
    /// rewritten after every chunk, so the cost of a transfer stays linear
    /// in the number of chunks.
    ///
    /// Every entry is encrypted on its own and bound to the index of its
    /// chunk, so an entry cannot be moved to another chunk.
    pub fn append_chunk_entry(
        &self,
        torrent_key: &[u8; 32],
        entry: &ChunkEntry,
    ) -> Result<()> {
        let aead = Aead::derive(torrent_key, b"blackbox-chunk-entry-v1");
        let mut plaintext = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *plaintext, entry)?;
        let sealed = aead.seal(&plaintext, &entry.index.to_be_bytes())?;
        let mut record = Zeroizing::new(Vec::with_capacity(12 + sealed.len()));
        record.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        record.extend_from_slice(&entry.index.to_be_bytes());
        record.extend_from_slice(&sealed);
        let path = self.journal_path(&Self::descriptor_name(torrent_key));
        // The journal is masked with a stream that is derived from the key
        // of the content, so that it looks like the random data of the
        // pool.  The stream depends on the position of the byte and not on
        // the length of the file, so a record can be appended without
        // rewriting the file.
        let offset = if self.backend.exists(&path) {
            self.backend.len(&path)?
        } else {
            0
        };
        let mask = Zeroizing::new(metadata_keystream(torrent_key, offset, record.len()));
        for (byte, mask_byte) in record.iter_mut().zip(mask.iter()) {
            *byte ^= *mask_byte;
        }
        // A failed append may have written a prefix. Invalidate caches even
        // when the backend reports an error.
        let result = self.backend.append(&path, &record);
        self.changed();
        result?;
        Ok(())
    }

    // Visit every journal record in order, before resolving duplicate indices.
    // Processing records one at a time avoids retaining duplicate entries.
    fn visit_chunk_records<F>(&self, torrent_key: &[u8; 32], mut visit: F) -> Result<()>
    where
        F: FnMut(ChunkEntry) -> Result<()>,
    {
        let path = self.journal_path(&Self::descriptor_name(torrent_key));
        if !self.backend.exists(&path) {
            return Ok(());
        }
        let raw = self.backend.read(&path)?;
        let mask = Zeroizing::new(metadata_keystream(torrent_key, 0, raw.len()));
        let mut plain = Zeroizing::new(raw);
        for (byte, mask_byte) in plain.iter_mut().zip(mask.iter()) {
            *byte ^= *mask_byte;
        }
        let aead = Aead::derive(torrent_key, b"blackbox-chunk-entry-v1");
        let mut offset = 0usize;
        while offset < plain.len() {
            // The offset never passes the end of the journal, so the
            // remaining bytes can be counted with a subtraction: an
            // addition of a length that comes from the file would wrap
            // around on a 32 bit target, and the journal of a damaged
            // store can hold any length at all.
            if plain.len() - offset < 12 {
                return Err(Error::Protocol(
                    "the journal of the chunks is truncated".into(),
                ));
            }
            let len =
                u32::from_be_bytes(plain[offset..offset + 4].try_into().expect("4 bytes")) as usize;
            let index =
                u64::from_be_bytes(plain[offset + 4..offset + 12].try_into().expect("8 bytes"));
            offset += 12;
            if plain.len() - offset < len {
                return Err(Error::Protocol(
                    "the journal of the chunks is truncated".into(),
                ));
            }
            let sealed = &plain[offset..offset + len];
            offset += len;
            let plaintext = Zeroizing::new(aead.open(sealed, &index.to_be_bytes())?);
            let entry: ChunkEntry = serde_json::from_slice(&plaintext)?;
            if entry.index != index {
                return Err(Error::Protocol(
                    "journal record index does not match its authenticated header".into(),
                ));
            }
            visit(entry)?;
        }
        Ok(())
    }

    /// Read the entries of the chunks from the journal of a content.
    fn load_chunk_entries(&self, torrent_key: &[u8; 32]) -> Result<Vec<ChunkEntry>> {
        let mut entries: Vec<ChunkEntry> = Vec::new();
        self.visit_chunk_records(torrent_key, |entry| {
            // A chunk that is stored again replaces its entry: the masks
            // are picked at random, so the entry has to describe the file
            // that is on the disk now.
            entries.retain(|item| item.index != entry.index);
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    /// Load and decrypt a descriptor. Unknown metadata versions are refused.
    pub fn load_descriptor(&self, torrent_key: &[u8; 32]) -> Result<StoredTorrent> {
        let name = Self::descriptor_name(torrent_key);
        let path = self.meta_path(&name);
        if !self.backend.exists(&path) {
            return Err(Error::NotFound("no descriptor stored for this content".into()));
        }
        let file = self.backend.read(&path)?;
        if file.len() < 32 {
            return Err(Error::Protocol("descriptor file is truncated".into()));
        }
        let (padding, blinded) = file.split_at(32);
        // The unmasked ciphertext is wiped as soon as the plaintext exists.
        let mut sealed = Zeroizing::new(blinded.to_vec());
        for (index, byte) in sealed.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        let aead = Aead::derive(torrent_key, b"blackbox-descriptor-store");
        let plaintext = Zeroizing::new(aead.open(&sealed, b"descriptor")?);
        let metadata: MetadataFile = serde_json::from_slice(&plaintext)?;
        // Only known layouts may be interpreted. A future version is not
        // necessarily compatible with the current journal or cryptography.
        let chunks = match metadata.version {
            0 => metadata.chunks,
            JOURNAL_METADATA_VERSION => self.load_chunk_entries(torrent_key)?,
            version => return Err(unsupported_metadata_version(version)),
        };
        Ok(StoredTorrent {
            descriptor: metadata.descriptor,
            chunks,
        })
    }

    /// List all files of the store (relative paths).
    pub fn list_files(&self) -> Result<Vec<String>> {
        let mut files = Vec::new();
        for directory in ["blocks", "pool", "meta"] {
            for name in self.backend.list(directory)? {
                files.push(format!("{directory}/{name}"));
            }
        }
        files.sort();
        Ok(files)
    }

    /// Aggregate statistics about the store.
    pub fn stats(&self) -> Result<StoreStats> {
        let mut stats = StoreStats::default();
        for directory in ["blocks", "pool", "meta"] {
            for name in self.backend.list(directory)? {
                let size = self.backend.len(&format!("{directory}/{name}"))?;
                stats.total_bytes += size;
                match directory {
                    "blocks" => stats.blocks += 1,
                    "pool" => {
                        stats.pool_blocks += 1;
                        stats.pool_bytes += size;
                    }
                    // The journal of the chunks is a file of its own, it is
                    // counted apart from the descriptor of the content.
                    "meta" => {
                        if name.ends_with(".chunks") {
                            stats.journals += 1;
                        } else {
                            stats.descriptors += 1;
                        }
                    }
                    _ => stats.descriptors += 1,
                }
            }
        }
        Ok(stats)
    }

    /// Forensic audit of the store.
    ///
    /// `known_hashes` are the SHA3-512 hashes of the plaintext chunks that the
    /// user knows about, `forbidden_strings` are strings that must not appear
    /// in any file (for example the torrent name).
    pub fn audit(
        &self,
        known_hashes: &[[u8; CONTENT_ID_LEN]],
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
            let data = self.backend.read(relative)?;
            let digest = sha3_512(&data);
            if known_hashes.contains(&digest) {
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
            self.backend.clear(directory)?;
        }
        self.changed();
        Ok(())
    }

    /// Remove the blinded data of a single content (the pool blocks stay
    /// because they are shared with other contents).
    pub fn forget(&self, torrent_key: &[u8; 32]) -> Result<()> {
        // The stored descriptor knows which chunks exist.  Scanning the
        // indices one by one would stop at the first gap and leave the rest
        // of the blinded data of a cancelled content on the disk.
        let mut indices: Vec<u64> = Vec::new();
        match self.load_descriptor(torrent_key) {
            Ok(stored) => {
                for chunk in &stored.chunks {
                    indices.push(chunk.index);
                }
                for index in 0..stored.descriptor.chunk_count() {
                    indices.push(index);
                }
            }
            Err(_) => {
                // The descriptor is gone (or was never written), the indices
                // are searched within a bound.
                for index in 0..FORGET_SCAN_LIMIT {
                    indices.push(index);
                }
            }
        }
        indices.sort_unstable();
        indices.dedup();
        for index in indices {
            let chunk = self.block_path(&Self::chunk_name(torrent_key, index));
            if self.backend.exists(&chunk) {
                self.backend.remove(&chunk)?;
            }
        }
        // The descriptor is removed last: it is the only file that links a
        // chunk to its masks, and a cancellation that is interrupted can be
        // finished with another call.
        let name = Self::descriptor_name(torrent_key);
        let meta = self.meta_path(&name);
        if self.backend.exists(&meta) {
            self.backend.remove(&meta)?;
        }
        // The journal of the chunks is removed as well: it links a chunk to
        // its masks too.
        let journal = self.journal_path(&name);
        if self.backend.exists(&journal) {
            self.backend.remove(&journal)?;
        }
        self.changed();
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
///
/// The key is derived from the **secret** and not from the content id: the
/// content id is public (it is the hash of the descriptor and travels in the
/// magnet link and in the blind index).  A key that is derived from a public
/// value would let anybody who knows the content id compute the names of the
/// blinded files, which would link the directory to the content and would
/// reveal which pool blocks belong to which chunk.
///
/// The secret arrives with the encrypted descriptor, that is before the first
/// chunk is transferred, so every chunk can be blinded under the same key.
pub fn storage_key(secret: &[u8; 20]) -> [u8; 32] {
    derive_key(secret, b"blackbox-storage-v1")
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
        let dir = std::env::temp_dir().join(format!("blackbox-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        BlindedStore::open(dir).unwrap()
    }

    #[test]
    fn chunk_keystream_keeps_its_format_without_growing_past_the_target() {
        // Independently generated from the legacy 128-byte-pad construction
        // in crypto.rs; this protects the existing on-disk format.
        let expected = hex::decode(concat!(
            "0e6488fbb1871bfd7eb87e4a257784bb752d988b308ec76714abfff41624c3cc",
            "507af19d3adcdd267648d6a288221322067c8e5760f445c0465b9aee622ae7ac",
            "3a374d168b1ed6d40b4316d41ddfcd678e78c2c8e5c02ee75603b7daa249aad",
            "53a72226cd45f579f448093211bc3f825a92843674bccaf32af859d4dc7e7d9b12f38",
        )).unwrap();
        for len in [0usize, 1, 63, 64, 65, 130] {
            let stream = chunk_keystream(&[7; 32], &[3; NONCE_LEN], 19, len);
            assert_eq!(stream, expected[..len]);

            // Exercise each append, including the last partial block. The
            // buffer must not reallocate or temporarily exceed the target.
            let mut out = Vec::with_capacity(len);
            let capacity = out.capacity();
            let address = out.as_ptr();
            while out.len() < len {
                append_keystream_block(&mut out, &[0xa5; 64], len);
                assert!(out.len() <= len);
                assert_eq!(out.capacity(), capacity);
                assert_eq!(out.as_ptr(), address);
            }
            assert_eq!(out, vec![0xa5; len]);
        }
    }

    #[test]
    fn an_oversized_chunk_has_its_reconstructed_tail_wiped() {
        let mut bytes = vec![1, 2, 3, 4, 5];
        wipe_chunk_tail(&mut bytes, 3);
        // Inspect the tail before truncation makes those bytes inaccessible.
        assert_eq!(bytes, vec![1, 2, 3, 0, 0]);

        // An oversized block remains readable for compatibility, but the
        // result still contains only the planned chunk.
        let store = temp_store("oversized-chunk-tail");
        let key = [8u8; 32];
        let payload = vec![19u8; 129];
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let mut raw = store.read_raw(&entry.block.path).unwrap();
        raw.extend_from_slice(&[77; 7]);
        store.write_raw(&entry.block.path, &raw).unwrap();
        assert_eq!(store.get_chunk(&key, &entry).unwrap(), payload);
    }

    #[test]
    fn chunks_are_stored_blinded_and_restored() {
        let store = temp_store("chunks");
        let key = [5u8; 32];
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let restored = store.get_chunk(&key, &entry).unwrap();
        assert_eq!(restored, payload);

        // The stored file must not contain the plaintext.
        let raw = store.read_raw(&entry.block.path).unwrap();
        assert!(find_bytes(&raw, &payload).is_none());
        assert_eq!(entry.hash, sha3_512(&payload));
    }

    #[test]
    fn a_chunk_with_a_short_mask_is_not_served() {
        // A mask block that is shorter than the chunk would leave the
        // plaintext of the missing bytes in the clear.  The store refuses to
        // serve the chunk instead of handing out a partly readable file.
        let store = temp_store("shortmask");
        let key = [3u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        // The block of the pool is longer than the chunk, it is cut so that
        // it is shorter than the chunk.
        let block = store.read_raw(&entry.mask_a.path).unwrap();
        assert!(block.len() > payload.len());
        store
            .write_raw(&entry.mask_a.path, &block[..payload.len() / 2])
            .unwrap();
        let error = store
            .get_chunk(&key, &entry)
            .expect_err("the mask of the chunk is too short");
        assert!(
            error.to_string().contains("mask"),
            "unexpected error: {error}"
        );
        // The block of the pool is shared between the chunks: it is put
        // back, otherwise the next chunk could pick the broken block and the
        // test would depend on the order of the blocks.
        store.write_raw(&entry.mask_a.path, &block).unwrap();
        // The intact chunk is still served.
        let entry = store.put_chunk(&key, 1, &payload).unwrap();
        assert_eq!(store.get_chunk(&key, &entry).unwrap(), payload);
    }

    #[test]
    fn a_truncated_chunk_is_not_served() {
        // A block that was cut on the disk is shorter than the plan of the
        // chunk: the chunk cannot be rebuilt from it and the store must not
        // hand out a short piece.
        let store = temp_store("truncated");
        let key = [23u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 239) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let raw = store.read_raw(&entry.block.path).unwrap();
        store
            .write_raw(&entry.block.path, &raw[..raw.len() / 2])
            .unwrap();
        let error = store
            .get_chunk(&key, &entry)
            .expect_err("the truncated chunk must not be served");
        assert!(
            error.to_string().contains("chunk"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_pool_does_not_confirm_a_suspected_plaintext() {
        // An attacker who owns the pool of the masks — it is in the clear on
        // the disk — must not be able to confirm that the store holds a file
        // they suspect.  They can try every pair of blocks; the remainder of
        // such a try is the keystream of the chunk, which is derived from
        // the secret of the content.  A short repeating nonce would be
        // recognisable here, and the attacker would be able to read the
        // file.
        let store = temp_store("suspect");
        let key = [17u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let blinded = store.read_raw(&entry.block.path).unwrap();
        let pool: Vec<String> = store
            .list_files()
            .unwrap()
            .into_iter()
            .filter(|path| path.starts_with("pool/"))
            .collect();
        assert!(pool.len() >= 2, "the pool holds more than one block");
        let mut confirmed = false;
        for first in &pool {
            for second in &pool {
                if first == second {
                    continue;
                }
                let block_a = store.read_raw(first).unwrap();
                let block_b = store.read_raw(second).unwrap();
                let remainder: Vec<u8> = (0..payload.len())
                    .map(|index| {
                        blinded[index] ^ block_a[index] ^ block_b[index] ^ payload[index]
                    })
                    .collect();
                if has_short_period(&remainder, NONCE_LEN) {
                    confirmed = true;
                }
            }
        }
        assert!(!confirmed, "the pool confirmed the suspected plaintext");
    }

    #[test]
    fn a_chunk_cannot_be_read_without_the_secret_of_the_content() {
        // The keystream of the mask is derived from the key of the content:
        // a chunk that is read with another key does not come back.
        let store = temp_store("wrongkey");
        let key = [19u8; 32];
        let other = [20u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 241) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        assert_eq!(store.get_chunk(&key, &entry).unwrap(), payload);
        let wrong = store.get_chunk(&other, &entry).unwrap();
        assert_ne!(wrong, payload, "the wrong key must not read the chunk");
        assert_ne!(wrong, vec![0u8; payload.len()]);
    }

    #[test]
    fn descriptors_are_encrypted_at_rest() {
        let store = temp_store("descriptor");
        let key = [9u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Secret Documentary", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let raw = store.read_raw(&reference.path).unwrap();
        assert!(!raw.is_empty());
        assert!(find_bytes(&raw, b"Secret Documentary").is_none());
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.descriptor.name, "Secret Documentary");
    }

    #[test]
    fn the_metadata_of_a_content_is_not_rewritten_for_every_chunk() {
        // The metadata of a content used to be rewritten after every chunk:
        // the file grew with every chunk and was written again and again, so
        // the cost of a transfer was quadratic in the number of chunks.  The
        // entries of the chunks live in a journal now, the file of the
        // descriptor keeps the size it has.
        let store = temp_store("journal");
        let key = [7u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Journal Demo", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let before = store.read_raw(&reference.path).unwrap().len();
        let payload: Vec<u8> = (0..128u32).map(|i| (i % 251) as u8).collect();
        for index in 0..64u64 {
            let entry = store.put_chunk(&key, index, &payload).unwrap();
            store.append_chunk_entry(&key, &entry).unwrap();
        }
        let after = store.read_raw(&reference.path).unwrap().len();
        assert_eq!(
            before, after,
            "the file of the descriptor must not grow with the chunks"
        );
        // The journal holds the entries of the chunks.
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 64);
        assert_eq!(loaded.descriptor.name, "Journal Demo");
        // The journal is masked: it does not contain the plaintext of a
        // chunk and it does not look like a list of records.
        let journal = store
            .list_files()
            .unwrap()
            .into_iter()
            .find(|path| path.ends_with(".chunks"))
            .expect("the journal of the chunks");
        let raw = store.read_raw(&journal).unwrap();
        assert!(find_bytes(&raw, &payload).is_none());
        assert!(find_bytes(&raw, b"Journal Demo").is_none());
    }

    #[test]
    fn an_entry_cannot_be_moved_to_another_chunk() {
        // Every entry of the journal is bound to the index of its chunk, so
        // an attacker who can write to the disk cannot move an entry to a
        // chunk that it does not describe.
        let store = temp_store("bound");
        let key = [27u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Bound Demo", b"payload", 64);
        store.store_descriptor(&key, &descriptor).unwrap();
        let payload: Vec<u8> = (0..128u32).map(|i| (i % 251) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        store.append_chunk_entry(&key, &entry).unwrap();
        let journal = store
            .list_files()
            .unwrap()
            .into_iter()
            .find(|path| path.ends_with(".chunks"))
            .expect("the journal of the chunks");
        let raw = store.read_raw(&journal).unwrap();
        let mask = metadata_keystream(&key, 0, raw.len());
        let plain: Vec<u8> = raw
            .iter()
            .zip(mask.iter())
            .map(|(byte, mask_byte)| byte ^ mask_byte)
            .collect();
        // The index of the first record is the fourth byte of the header.
        let mut moved = plain.clone();
        moved[4..12].copy_from_slice(&7u64.to_be_bytes());
        let mask = metadata_keystream(&key, 0, moved.len());
        let masked: Vec<u8> = moved
            .iter()
            .zip(mask.iter())
            .map(|(byte, mask_byte)| byte ^ mask_byte)
            .collect();
        store.write_raw(&journal, &masked).unwrap();
        let error = store
            .load_descriptor(&key)
            .expect_err("the entry must not open with another index");
        assert!(
            error.to_string().contains("crypto"),
            "unexpected error: {error}"
        );
    }

    // Build an authenticated metadata file with caller-controlled plaintext.
    fn metadata_fixture(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let aead = Aead::derive(key, b"blackbox-descriptor-store");
        let sealed = aead.seal(plaintext, b"descriptor").unwrap();
        let padding = [0x39u8; 32];
        let mut file = padding.to_vec();
        file.extend(sealed.iter().enumerate().map(|(i, byte)| *byte ^ padding[i % 32]));
        file
    }

    #[test]
    fn borrowed_descriptor_serialization_preserves_the_metadata_layout() {
        let descriptor = TorrentDescriptor::from_bytes("Name \"with\" unicode: ü", b"payload", 64);
        let previous = MetadataFile {
            version: METADATA_VERSION,
            descriptor: descriptor.clone(),
            chunks: Vec::new(),
        };
        let borrowed = MetadataFileRef {
            version: METADATA_VERSION,
            descriptor: &descriptor,
            chunks: &[],
        };
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *bytes, &borrowed).unwrap();
        assert_eq!(*bytes, serde_json::to_vec(&previous).unwrap());
    }

    #[test]
    fn authenticated_malformed_journal_entry_is_refused_without_changes() {
        let store = temp_store("malformed-authenticated-journal");
        let key = [43u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Journal", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let descriptor_before = store.read_raw(&reference.path).unwrap();
        let aead = Aead::derive(&key, b"blackbox-chunk-entry-v1");
        let index = 42u64;
        let sealed = aead.seal(br#"{"index":42}"#, &index.to_be_bytes()).unwrap();
        let mut record = Vec::new();
        record.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        record.extend_from_slice(&index.to_be_bytes());
        record.extend_from_slice(&sealed);
        let mask = metadata_keystream(&key, 0, record.len());
        for (byte, mask_byte) in record.iter_mut().zip(mask) {
            *byte ^= mask_byte;
        }
        let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
        store.write_raw(&journal, &record).unwrap();
        let version_before = store.version();
        assert!(matches!(store.load_descriptor(&key), Err(Error::Serde(_))));
        assert_eq!(store.read_raw(&reference.path).unwrap(), descriptor_before);
        assert_eq!(store.read_raw(&journal).unwrap(), record);
        assert_eq!(store.version(), version_before);
    }

    #[test]
    fn unsupported_metadata_versions_are_not_read_or_overwritten() {
        let store = temp_store("future-metadata");
        let key = [31u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Future", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let payload = vec![77u8; 128];
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        store.append_chunk_entry(&key, &entry).unwrap();
        let journal = store.list_files().unwrap().into_iter()
            .find(|path| path.ends_with(".chunks")).unwrap();
        let journal_before = store.read_raw(&journal).unwrap();
        let chunk_before = store.read_raw(&entry.block.path).unwrap();
        for version in [METADATA_VERSION + 1, u32::MAX] {
            let file = MetadataFile { version, descriptor: descriptor.clone(), chunks: vec![entry.clone()] };
            let bytes = metadata_fixture(&key, &serde_json::to_vec(&file).unwrap());
            store.write_raw(&reference.path, &bytes).unwrap();
            let store_version = store.version();
            for error in [
                store.load_descriptor(&key).unwrap_err(),
                store.store_descriptor(&key, &descriptor).unwrap_err(),
            ] {
                assert!(matches!(&error, Error::Unsupported(_)));
                assert!(error.to_string().contains(&version.to_string()));
            }
            assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
            assert_eq!(store.read_raw(&journal).unwrap(), journal_before);
            assert_eq!(store.read_raw(&entry.block.path).unwrap(), chunk_before);
            assert_eq!(store.version(), store_version);
        }
        assert_eq!(store.get_chunk(&key, &entry).unwrap(), payload);
    }

    #[test]
    fn damaged_existing_metadata_is_not_silently_overwritten() {
        let store = temp_store("damaged-existing-metadata");
        let key = [34u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Damaged", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        // A short file, an unauthenticated file, and authenticated but
        // malformed JSON are all errors, not a license to erase the old file.
        let fixtures = [
            vec![4u8; 12],
            vec![0u8; 64],
            metadata_fixture(&key, br#"{"version":2}"#),
        ];
        for bytes in fixtures {
            store.write_raw(&reference.path, &bytes).unwrap();
            let store_version = store.version();
            assert!(store.load_descriptor(&key).is_err());
            assert!(store.store_descriptor(&key, &descriptor).is_err());
            assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
            assert_eq!(store.version(), store_version);
        }
    }

    #[test]
    fn a_store_of_the_first_version_is_still_readable() {
        // The first version of the metadata file kept the entries of the
        // chunks in the file itself.  A store that was written by an older
        // client must still be readable, and its entries must not be lost
        // when the file is replaced.
        let store = temp_store("legacy");
        let key = [31u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Legacy Demo", b"payload", 64);
        let payload: Vec<u8> = (0..128u32).map(|i| (i % 251) as u8).collect();
        let entry = store.put_chunk(&key, 0, &payload).unwrap();
        let reference = store.store_descriptor(&key, &descriptor).unwrap();

        // The file of the first version: the descriptor and the entries of
        // the chunks in the same document.
        let legacy = StoredTorrent {
            descriptor: descriptor.clone(),
            chunks: vec![entry],
        };
        let plaintext = serde_json::to_vec(&legacy).unwrap();
        let aead = Aead::derive(&key, b"blackbox-descriptor-store");
        let sealed = aead.seal(&plaintext, b"descriptor").unwrap();
        let mut padding = vec![0u8; 32];
        fill_random(&mut padding).unwrap();
        let mut blinded = sealed.clone();
        for (index, byte) in blinded.iter_mut().enumerate() {
            *byte ^= padding[index % padding.len()];
        }
        let mut file = Vec::new();
        file.extend_from_slice(&padding);
        file.extend_from_slice(&blinded);
        store.write_raw(&reference.path, &file).unwrap();

        // The file of the first version is still readable.
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.descriptor.name, "Legacy Demo");
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), payload);

        // The entries are moved to the journal when the file is replaced.
        store.store_descriptor(&key, &descriptor).unwrap();
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), payload);
        // Rewriting v1 metadata with its journal is still supported.
        store.store_descriptor(&key, &descriptor).unwrap();
        let reloaded = store.load_descriptor(&key).unwrap();
        assert_eq!(reloaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &reloaded.chunks[0]).unwrap(), payload);
    }

    #[test]
    fn filesystem_descriptor_replacement_keeps_the_old_file_on_staging_failure() {
        let store = temp_store("atomic-descriptor-backend");
        let backend = FsBackend::new(store.root().to_path_buf()).unwrap();
        let path = "meta/descriptor.meta";
        backend.write(path, b"old descriptor").unwrap();
        let before = backend.list("meta").unwrap();
        let failure = backend.replace_descriptor_with(path, |file| {
            file.write_all(b"partial new descriptor")?;
            Err(std::io::Error::other("injected staging failure"))
        });
        assert!(matches!(failure, Err(Error::Io(_))));
        assert_eq!(backend.read(path).unwrap(), b"old descriptor".to_vec());
        assert_eq!(backend.list("meta").unwrap(), before);

        backend.replace_descriptor(path, b"new descriptor").unwrap();
        assert_eq!(backend.read(path).unwrap(), b"new descriptor".to_vec());
        assert_eq!(backend.list("meta").unwrap(), before);
        backend.replace_descriptor("meta/created.meta", b"created").unwrap();
        assert_eq!(backend.read("meta/created.meta").unwrap(), b"created".to_vec());

        // A target directory makes rename fail. The temporary file is removed.
        std::fs::create_dir(store.root().join("meta/occupied.meta")).unwrap();
        let before_rename_failure = backend.list("meta").unwrap();
        assert!(backend.replace_descriptor("meta/occupied.meta", b"data").is_err());
        assert!(store.root().join("meta/occupied.meta").is_dir());
        assert_eq!(backend.list("meta").unwrap(), before_rename_failure);
    }

    #[test]
    fn filesystem_directory_sync_failure_reports_the_visible_replacement() {
        let store = temp_store("descriptor-directory-sync-failure");
        let backend = FsBackend::new(store.root().to_path_buf()).unwrap();
        let path = "meta/descriptor.meta";
        backend.write(path, b"old descriptor").unwrap();
        let before = backend.list("meta").unwrap();
        let result = backend.replace_descriptor_with_sync(
            path,
            |file| file.write_all(b"new descriptor"),
            |directory| {
                // The callback runs after the rename, not merely after staging.
                assert_eq!(std::fs::read(directory.join("descriptor.meta"))?, b"new descriptor".to_vec());
                Err(std::io::Error::other("injected directory sync failure"))
            },
        );
        let error = result.unwrap_err();
        assert!(matches!(&error, Error::Io(_)));
        assert!(error.to_string().contains("descriptor replaced"));
        assert!(error.to_string().contains("durability is uncertain"));
        assert_eq!(backend.read(path).unwrap(), b"new descriptor".to_vec());
        assert_eq!(backend.list("meta").unwrap(), before);
    }

    struct StagingFailureBackend {
        inner: FsBackend,
        // 0: success, 1: partial staging failure, 2: post-rename sync failure.
        fail: std::sync::atomic::AtomicUsize,
    }

    impl StoreBackend for StagingFailureBackend {
        fn write(&self, path: &str, data: &[u8]) -> Result<()> { self.inner.write(path, data) }
        fn replace_descriptor(&self, path: &str, data: &[u8]) -> Result<()> {
            match self.fail.load(Ordering::Relaxed) {
                1 => self.inner.replace_descriptor_with(path, |file| {
                    file.write_all(&data[..data.len().min(5)])?;
                    Err(std::io::Error::other("injected staging failure"))
                }),
                2 => self.inner.replace_descriptor_with_sync(
                    path,
                    |file| file.write_all(data),
                    |_| Err(std::io::Error::other("injected directory sync failure")),
                ),
                _ => self.inner.replace_descriptor(path, data),
            }
        }
        fn sync_migration_journal(&self, path: &str) -> Result<()> {
            self.inner.sync_migration_journal(path)
        }
        fn append(&self, path: &str, data: &[u8]) -> Result<()> { self.inner.append(path, data) }
        fn read(&self, path: &str) -> Result<Vec<u8>> { self.inner.read(path) }
        fn exists(&self, path: &str) -> bool { self.inner.exists(path) }
        fn len(&self, path: &str) -> Result<u64> { self.inner.len(path) }
        fn list(&self, directory: &str) -> Result<Vec<String>> { self.inner.list(directory) }
        fn remove(&self, path: &str) -> Result<()> { self.inner.remove(path) }
        fn clear(&self, directory: &str) -> Result<()> { self.inner.clear(directory) }
    }

    #[test]
    fn failed_filesystem_staging_preserves_the_legacy_descriptor_and_journal() {
        let dir = std::env::temp_dir().join("blackbox-test-fs-staging-migration");
        let _ = std::fs::remove_dir_all(&dir);
        let backend = Arc::new(StagingFailureBackend {
            inner: FsBackend::new(dir.clone()).unwrap(),
            fail: std::sync::atomic::AtomicUsize::new(0),
        });
        let store = BlindedStore {
            backend: backend.clone(),
            root: dir,
            version: AtomicU64::new(0),
        };
        let key = [50u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
        let entry = store.put_chunk(&key, 0, b"first").unwrap();
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: vec![entry] };
        let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
        store.write_raw(&reference.path, &bytes).unwrap();
        backend.fail.store(1, Ordering::Relaxed);
        assert!(matches!(store.store_descriptor(&key, &descriptor), Err(Error::Io(_))));
        assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
        let staged = store.load_chunk_entries(&key).unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(store.get_chunk(&key, &staged[0]).unwrap(), b"first".to_vec());
        assert_eq!(backend.list("meta").unwrap().len(), 2);
        let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
        let journal_before = store.read_raw(&journal).unwrap();
        backend.fail.store(0, Ordering::Relaxed);
        store.store_descriptor(&key, &descriptor).unwrap();
        assert_eq!(store.read_raw(&journal).unwrap(), journal_before);
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
    }

    #[test]
    fn post_rename_sync_failure_can_leave_a_migrated_descriptor_visible() {
        let dir = std::env::temp_dir().join("blackbox-test-fs-post-rename-sync");
        let _ = std::fs::remove_dir_all(&dir);
        let backend = Arc::new(StagingFailureBackend {
            inner: FsBackend::new(dir.clone()).unwrap(),
            fail: std::sync::atomic::AtomicUsize::new(0),
        });
        let store = BlindedStore {
            backend: backend.clone(),
            root: dir,
            version: AtomicU64::new(0),
        };
        let key = [52u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
        let entry = store.put_chunk(&key, 0, b"first").unwrap();
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: vec![entry] };
        let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
        store.write_raw(&reference.path, &bytes).unwrap();
        let version_before = store.version();
        backend.fail.store(2, Ordering::Relaxed);
        let error = store.store_descriptor(&key, &descriptor).unwrap_err();
        assert!(matches!(&error, Error::Io(_)));
        assert!(error.to_string().contains("descriptor replaced"));
        assert!(store.version() > version_before);
        assert_ne!(store.read_raw(&reference.path).unwrap(), bytes);
        assert!(store.legacy_chunk_entries(&key).unwrap().is_none());
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
        assert_eq!(backend.list("meta").unwrap().len(), 2);
        // This is an ordinary v1 rewrite, not a second v0 migration.
        backend.fail.store(0, Ordering::Relaxed);
        store.store_descriptor(&key, &descriptor).unwrap();
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
    }

    #[test]
    fn filesystem_journal_barrier_propagates_errors_and_preserves_bytes() {
        let store = temp_store("journal-sync");
        let backend = FsBackend::new(store.root().to_path_buf()).unwrap();
        let path = "meta/staged.chunks";
        assert!(matches!(backend.sync_migration_journal(path), Err(Error::Io(_))));
        backend.append(path, b"staged journal").unwrap();
        backend.sync_migration_journal(path).unwrap();
        assert_eq!(backend.read(path).unwrap(), b"staged journal".to_vec());
    }

    struct BarrierBackend {
        inner: MemBackend,
        events: Mutex<Vec<&'static str>>,
        fail_sync: std::sync::atomic::AtomicBool,
        substitute_at_sync: Mutex<Option<Vec<u8>>>,
    }

    impl StoreBackend for BarrierBackend {
        fn write(&self, path: &str, data: &[u8]) -> Result<()> { self.inner.write(path, data) }
        fn replace_descriptor(&self, path: &str, data: &[u8]) -> Result<()> {
            crate::guard::lock(&self.events).push("replace");
            self.inner.write(path, data)
        }
        fn sync_migration_journal(&self, path: &str) -> Result<()> {
            crate::guard::lock(&self.events).push("sync");
            // The file must already exist before the barrier is requested.
            self.inner.read(path)?;
            if self.fail_sync.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("injected journal sync failure").into());
            }
            if let Some(bytes) = crate::guard::lock(&self.substitute_at_sync).as_ref() {
                self.inner.write(path, bytes)?;
            }
            Ok(())
        }
        fn append(&self, path: &str, data: &[u8]) -> Result<()> {
            crate::guard::lock(&self.events).push("append");
            self.inner.append(path, data)
        }
        fn read(&self, path: &str) -> Result<Vec<u8>> { self.inner.read(path) }
        fn exists(&self, path: &str) -> bool { self.inner.exists(path) }
        fn len(&self, path: &str) -> Result<u64> { self.inner.len(path) }
        fn list(&self, directory: &str) -> Result<Vec<String>> { self.inner.list(directory) }
        fn remove(&self, path: &str) -> Result<()> { self.inner.remove(path) }
        fn clear(&self, directory: &str) -> Result<()> { self.inner.clear(directory) }
    }

    #[test]
    fn legacy_migration_waits_for_the_journal_barrier_and_preserves_on_failure() {
        for (fail_sync, has_entries) in [(false, true), (true, true), (false, false)] {
            let backend = Arc::new(BarrierBackend {
                inner: MemBackend::new(),
                events: Mutex::new(Vec::new()),
                fail_sync: std::sync::atomic::AtomicBool::new(fail_sync),
                substitute_at_sync: Mutex::new(None),
            });
            let store = BlindedStore {
                backend: backend.clone(),
                root: PathBuf::from("/memory"),
                version: AtomicU64::new(0),
            };
            let key = [51u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let entries = if has_entries {
                vec![store.put_chunk(&key, 0, b"first").unwrap(),
                     store.put_chunk(&key, 1, b"second").unwrap()]
            } else {
                Vec::new()
            };
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: entries };
            let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &bytes).unwrap();
            crate::guard::lock(&backend.events).clear();
            let result = store.store_descriptor(&key, &descriptor);
            let events = crate::guard::lock(&backend.events).clone();
            if fail_sync {
                assert!(matches!(result, Err(Error::Io(_))));
                assert_eq!(events, vec!["append", "append", "sync"]);
                assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
                let loaded = store.load_descriptor(&key).unwrap();
                assert_eq!(loaded.chunks.len(), 2);
                assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
                let staged = store.load_chunk_entries(&key).unwrap();
                assert_eq!(staged.len(), 2);
                let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
                let staged_bytes = store.read_raw(&journal).unwrap();
                backend.fail_sync.store(false, Ordering::Relaxed);
                crate::guard::lock(&backend.events).clear();
                store.store_descriptor(&key, &descriptor).unwrap();
                assert_eq!(store.read_raw(&journal).unwrap(), staged_bytes);
                assert_eq!(*crate::guard::lock(&backend.events), vec!["sync", "replace"]);
                assert_eq!(store.load_descriptor(&key).unwrap().chunks.len(), 2);
            } else {
                result.unwrap();
                if has_entries {
                    assert_eq!(events, vec!["append", "append", "sync", "replace"]);
                    assert_eq!(store.load_descriptor(&key).unwrap().chunks.len(), 2);
                } else {
                    assert_eq!(events, vec!["replace"]);
                    assert!(store.load_descriptor(&key).unwrap().chunks.is_empty());
                }
            }
        }
    }

    #[test]
    fn migration_verifies_every_staged_record_before_replacing_metadata() {
        for fault in ["missing", "changed_duplicate", "reordered", "truncated", "empty"] {
            let backend = Arc::new(BarrierBackend {
                inner: MemBackend::new(),
                events: Mutex::new(Vec::new()),
                fail_sync: std::sync::atomic::AtomicBool::new(false),
                substitute_at_sync: Mutex::new(None),
            });
            let store = BlindedStore {
                backend: backend.clone(),
                root: PathBuf::from("/memory"),
                version: AtomicU64::new(0),
            };
            let key = [53u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let first = store.put_chunk(&key, 0, b"first").unwrap();
            let second = store.put_chunk(&key, 1, b"second").unwrap();
            // The final duplicate is intentionally identical: changing or
            // omitting the earlier record would be invisible after deduping.
            let entries = vec![first.clone(), second.clone(), first.clone()];
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: entries.clone() };
            let metadata = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &metadata).unwrap();
            let mut fake_entries = entries.clone();
            match fault {
                "missing" => { fake_entries.remove(0); }
                "changed_duplicate" => { fake_entries[0].hash[0] ^= 1; }
                "reordered" => { fake_entries.swap(0, 1); }
                _ => {}
            }
            let surrogate = BlindedStore::in_memory().unwrap();
            for entry in &fake_entries {
                surrogate.append_chunk_entry(&key, entry).unwrap();
            }
            let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
            let mut fake = surrogate.read_raw(&journal).unwrap();
            if fault == "truncated" { fake.truncate(fake.len() - 1); }
            if fault == "empty" { fake.clear(); }
            *crate::guard::lock(&backend.substitute_at_sync) = Some(fake.clone());
            crate::guard::lock(&backend.events).clear();
            let error = store.store_descriptor(&key, &descriptor).unwrap_err();
            assert!(matches!(&error, Error::Protocol(_)), "{fault}: {error}");
            if fault != "truncated" {
                assert!(error.to_string().contains("staged journal does not match"));
            }
            assert_eq!(*crate::guard::lock(&backend.events), vec!["append", "append", "append", "sync"]);
            assert_eq!(store.read_raw(&reference.path).unwrap(), metadata);
            assert_eq!(store.read_raw(&journal).unwrap(), fake);
            let loaded = store.load_descriptor(&key).unwrap();
            assert_eq!(loaded.chunks, entries);
            assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
            assert_eq!(store.get_chunk(&key, &loaded.chunks[1]).unwrap(), b"second".to_vec());
            if fault == "empty" {
                // An empty journal is a valid empty prefix once the faulty
                // backend stops changing it during synchronization.
                *crate::guard::lock(&backend.substitute_at_sync) = None;
                store.store_descriptor(&key, &descriptor).unwrap();
                let mut records = Vec::new();
                store.visit_chunk_records(&key, |entry| { records.push(entry); Ok(()) }).unwrap();
                assert_eq!(records, entries);
            } else {
                assert!(store.store_descriptor(&key, &descriptor).is_err());
                assert_eq!(store.read_raw(&reference.path).unwrap(), metadata);
                assert_eq!(store.read_raw(&journal).unwrap(), fake);
            }
        }
    }

    #[test]
    fn migration_verification_preserves_duplicate_record_and_read_semantics() {
        let store = BlindedStore::in_memory().unwrap();
        let key = [54u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
        let first = store.put_chunk(&key, 0, b"first").unwrap();
        let second = store.put_chunk(&key, 1, b"second").unwrap();
        let mut older = first.clone();
        older.hash[0] ^= 1;
        let entries = vec![older, second.clone(), first.clone()];
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: entries.clone() };
        store.write_raw(&reference.path, &metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap())).unwrap();
        store.store_descriptor(&key, &descriptor).unwrap();
        let mut records = Vec::new();
        store.visit_chunk_records(&key, |entry| { records.push(entry); Ok(()) }).unwrap();
        assert_eq!(records, entries);
        let loaded = store.load_descriptor(&key).unwrap();
        assert_eq!(loaded.chunks, vec![second, first]);
        assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"second".to_vec());
        assert_eq!(store.get_chunk(&key, &loaded.chunks[1]).unwrap(), b"first".to_vec());
    }

    #[test]
    fn legacy_migration_refuses_a_divergent_journal_without_modifying_files() {
        for empty_entries in [true, false] {
            let store = BlindedStore::in_memory().unwrap();
            let key = [47u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let entry = store.put_chunk(&key, 0, b"first").unwrap();
            let newer = store.put_chunk(&key, 1, b"second").unwrap();
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent {
                descriptor: descriptor.clone(),
                chunks: if empty_entries { vec![] } else { vec![entry.clone()] },
            };
            let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &bytes).unwrap();
            let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
            store.append_chunk_entry(&key, &newer).unwrap();
            let journal_before = store.read_raw(&journal).unwrap();
            let entry_before = store.read_raw(&entry.block.path).unwrap();
            let newer_before = store.read_raw(&newer.block.path).unwrap();
            let version = store.version();
            let error = store.store_descriptor(&key, &descriptor).unwrap_err();
            assert!(matches!(error, Error::Unsupported(_)));
            assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
            assert_eq!(store.read_raw(&journal).unwrap(), journal_before);
            assert_eq!(store.read_raw(&entry.block.path).unwrap(), entry_before);
            assert_eq!(store.read_raw(&newer.block.path).unwrap(), newer_before);
            assert_eq!(store.version(), version);
            assert_eq!(store.load_descriptor(&key).unwrap().chunks.len(), usize::from(!empty_entries));
        }
    }

    #[test]
    fn legacy_migration_resumes_each_matching_journal_prefix_without_duplicates() {
        for prefix_len in 0..=3 {
            let store = BlindedStore::in_memory().unwrap();
            let key = [55u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let first = store.put_chunk(&key, 0, b"first").unwrap();
            let second = store.put_chunk(&key, 1, b"second").unwrap();
            let entries = vec![first.clone(), second.clone(), first.clone()];
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: entries.clone() };
            store.write_raw(&reference.path, &metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap())).unwrap();
            let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
            if prefix_len == 0 {
                store.write_raw(&journal, &[]).unwrap();
            } else {
                for entry in entries.iter().take(prefix_len) {
                    store.append_chunk_entry(&key, entry).unwrap();
                }
            }
            let original_prefix = store.read_raw(&journal).unwrap();
            store.store_descriptor(&key, &descriptor).unwrap();
            let journal_after = store.read_raw(&journal).unwrap();
            assert!(journal_after.starts_with(&original_prefix));
            if prefix_len == entries.len() {
                assert_eq!(journal_after, original_prefix);
            }
            let mut actual = Vec::new();
            store.visit_chunk_records(&key, |entry| { actual.push(entry); Ok(()) }).unwrap();
            assert_eq!(actual, entries);
            let loaded = store.load_descriptor(&key).unwrap();
            assert_eq!(loaded.chunks, vec![second, first]);
            assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"second".to_vec());
            assert_eq!(store.get_chunk(&key, &loaded.chunks[1]).unwrap(), b"first".to_vec());
        }
    }

    #[test]
    fn empty_legacy_metadata_can_resume_with_an_empty_journal() {
        let store = BlindedStore::in_memory().unwrap();
        let key = [58u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("empty legacy", b"payload", 64);
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: Vec::new() };
        store.write_raw(&reference.path, &metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap())).unwrap();
        let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
        store.write_raw(&journal, &[]).unwrap();
        store.store_descriptor(&key, &descriptor).unwrap();
        assert!(store.read_raw(&journal).unwrap().is_empty());
        assert!(store.load_descriptor(&key).unwrap().chunks.is_empty());
    }

    #[test]
    fn migration_refuses_extra_torn_or_unauthenticated_journal_records() {
        for fault in ["extra", "torn", "unauthenticated"] {
            let store = BlindedStore::in_memory().unwrap();
            let key = [56u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let first = store.put_chunk(&key, 0, b"first").unwrap();
            let second = store.put_chunk(&key, 1, b"second").unwrap();
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: vec![first.clone(), second.clone()] };
            let original = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &original).unwrap();
            let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
            store.append_chunk_entry(&key, &first).unwrap();
            store.append_chunk_entry(&key, &second).unwrap();
            if fault == "extra" {
                store.append_chunk_entry(&key, &first).unwrap();
            } else {
                let mut raw = store.read_raw(&journal).unwrap();
                if fault == "torn" {
                    raw.truncate(raw.len() - 1);
                } else {
                    let last = raw.len() - 1;
                    raw[last] ^= 1;
                }
                store.write_raw(&journal, &raw).unwrap();
            }
            let before = store.read_raw(&journal).unwrap();
            let version = store.version();
            assert!(store.store_descriptor(&key, &descriptor).is_err(), "{fault}");
            assert_eq!(store.read_raw(&reference.path).unwrap(), original);
            assert_eq!(store.read_raw(&journal).unwrap(), before);
            assert_eq!(store.version(), version);
            let legacy_loaded = store.load_descriptor(&key).unwrap();
            assert_eq!(legacy_loaded.chunks.len(), 2);
            assert_eq!(store.get_chunk(&key, &legacy_loaded.chunks[0]).unwrap(), b"first".to_vec());
        }
    }

    #[test]
    fn authenticated_journal_header_must_match_the_entry_index() {
        let store = BlindedStore::in_memory().unwrap();
        let key = [57u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
        let entry = store.put_chunk(&key, 0, b"first").unwrap();
        let reference = store.store_descriptor(&key, &descriptor).unwrap();
        let aead = Aead::derive(&key, b"blackbox-chunk-entry-v1");
        let header_index = 99u64;
        let sealed = aead.seal(&serde_json::to_vec(&entry).unwrap(), &header_index.to_be_bytes()).unwrap();
        let mut record = Vec::new();
        record.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        record.extend_from_slice(&header_index.to_be_bytes());
        record.extend_from_slice(&sealed);
        let mask = metadata_keystream(&key, 0, record.len());
        for (byte, mask_byte) in record.iter_mut().zip(mask) { *byte ^= mask_byte; }
        let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
        store.write_raw(&journal, &record).unwrap();
        // Both ordinary v1 reading and legacy resumption must reject the
        // authenticated but inconsistent header, even when the body matches.
        assert!(matches!(store.load_descriptor(&key), Err(Error::Protocol(_))));
        let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: vec![entry] };
        let metadata = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
        store.write_raw(&reference.path, &metadata).unwrap();
        let version = store.version();
        let error = store.store_descriptor(&key, &descriptor).unwrap_err();
        assert!(matches!(&error, Error::Protocol(_)));
        assert!(error.to_string().contains("index does not match"));
        assert_eq!(store.read_raw(&reference.path).unwrap(), metadata);
        assert_eq!(store.read_raw(&journal).unwrap(), record);
        assert_eq!(store.version(), version);
    }

    // Inject failures before or during writes, as a real filesystem can do.
    struct FailingBackend {
        inner: MemBackend,
        calls: std::sync::atomic::AtomicUsize,
        fail_at: usize,
        descriptor_failure: std::sync::atomic::AtomicUsize,
    }

    impl StoreBackend for FailingBackend {
        fn write(&self, path: &str, data: &[u8]) -> Result<()> {
            if path.ends_with(".meta") {
                let failure = self.descriptor_failure.load(Ordering::Relaxed);
                if failure != 0 {
                    if failure == 2 {
                        self.inner.write(path, &data[..data.len().min(5)])?;
                    }
                    return Err(std::io::Error::other("injected descriptor write failure").into());
                }
            }
            self.inner.write(path, data)
        }
        fn append(&self, path: &str, data: &[u8]) -> Result<()> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
            if call == self.fail_at {
                self.inner.append(path, &data[..data.len().min(5)])?;
                return Err(std::io::Error::other("injected partial append").into());
            }
            self.inner.append(path, data)
        }
        fn read(&self, path: &str) -> Result<Vec<u8>> { self.inner.read(path) }
        fn exists(&self, path: &str) -> bool { self.inner.exists(path) }
        fn len(&self, path: &str) -> Result<u64> { self.inner.len(path) }
        fn list(&self, directory: &str) -> Result<Vec<String>> { self.inner.list(directory) }
        fn remove(&self, path: &str) -> Result<()> { self.inner.remove(path) }
        fn clear(&self, directory: &str) -> Result<()> { self.inner.clear(directory) }
    }

    #[test]
    fn failed_legacy_journal_appends_keep_the_old_descriptor_and_block_retry() {
        for fail_at in [1, 2] {
            let backend = Arc::new(FailingBackend {
                inner: MemBackend::new(),
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail_at,
                descriptor_failure: std::sync::atomic::AtomicUsize::new(0),
            });
            let store = BlindedStore {
                backend,
                root: PathBuf::from("/memory"),
                version: AtomicU64::new(0),
            };
            let key = [48u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let first = store.put_chunk(&key, 0, b"first").unwrap();
            let second = store.put_chunk(&key, 1, b"second").unwrap();
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent {
                descriptor: descriptor.clone(),
                chunks: vec![first, second],
            };
            let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &bytes).unwrap();
            let version = store.version();
            assert!(matches!(store.store_descriptor(&key, &descriptor), Err(Error::Io(_))));
            assert!(store.version() > version);
            assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
            let loaded = store.load_descriptor(&key).unwrap();
            assert_eq!(loaded.chunks.len(), 2);
            assert_eq!(store.get_chunk(&key, &loaded.chunks[0]).unwrap(), b"first".to_vec());
            assert_eq!(store.get_chunk(&key, &loaded.chunks[1]).unwrap(), b"second".to_vec());
            let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
            let partial = store.read_raw(&journal).unwrap();
            assert!(!partial.is_empty());
            let after_failure = store.version();
            assert!(store.store_descriptor(&key, &descriptor).is_err());
            assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
            assert_eq!(store.read_raw(&journal).unwrap(), partial);
            assert_eq!(store.version(), after_failure);
        }
    }

    #[test]
    fn descriptor_write_failures_after_staging_are_not_claimed_crash_safe() {
        // A write failure before modification leaves the old descriptor; a
        // torn descriptor write may destroy it despite the staged journal.
        for failure in [1, 2] {
            let backend = Arc::new(FailingBackend {
                inner: MemBackend::new(),
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail_at: usize::MAX,
                descriptor_failure: std::sync::atomic::AtomicUsize::new(0),
            });
            let store = BlindedStore {
                backend: backend.clone(),
                root: PathBuf::from("/memory"),
                version: AtomicU64::new(0),
            };
            let key = [49u8; 32];
            let descriptor = TorrentDescriptor::from_bytes("legacy", b"payload", 64);
            let entry = store.put_chunk(&key, 0, b"first").unwrap();
            let reference = store.store_descriptor(&key, &descriptor).unwrap();
            let legacy = StoredTorrent { descriptor: descriptor.clone(), chunks: vec![entry] };
            let bytes = metadata_fixture(&key, &serde_json::to_vec(&legacy).unwrap());
            store.write_raw(&reference.path, &bytes).unwrap();
            let before = store.version();
            backend.descriptor_failure.store(failure, Ordering::Relaxed);
            assert!(matches!(store.store_descriptor(&key, &descriptor), Err(Error::Io(_))));
            assert!(store.version() > before);
            let staged = store.load_chunk_entries(&key).unwrap();
            assert_eq!(staged.len(), 1);
            assert_eq!(store.get_chunk(&key, &staged[0]).unwrap(), b"first".to_vec());
            if failure == 1 {
                assert_eq!(store.read_raw(&reference.path).unwrap(), bytes);
                assert_eq!(store.load_descriptor(&key).unwrap().chunks.len(), 1);
                let journal = store.journal_path(&BlindedStore::descriptor_name(&key));
                let journal_before = store.read_raw(&journal).unwrap();
                backend.descriptor_failure.store(0, Ordering::Relaxed);
                store.store_descriptor(&key, &descriptor).unwrap();
                assert_eq!(store.read_raw(&journal).unwrap(), journal_before);
                assert_eq!(store.load_descriptor(&key).unwrap().chunks.len(), 1);
            } else {
                assert_eq!(store.read_raw(&reference.path).unwrap().len(), 5);
                assert!(store.load_descriptor(&key).is_err());
            }
        }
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
        store.write_raw("blocks/planted.blk", &payload).unwrap();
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

    #[test]
    fn the_pool_is_shared_between_contents() {
        // The pool is shared, so its size does not reveal how many chunks a
        // content has.
        let store = temp_store("shared-pool");
        let first = [11u8; 32];
        let second = [12u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        for index in 0..8u64 {
            store.put_chunk(&first, index, &payload).unwrap();
        }
        let after_first = store.stats().unwrap();
        store.put_chunk(&second, 0, &payload).unwrap();
        let after_second = store.stats().unwrap();
        assert_eq!(after_first.pool_blocks, after_second.pool_blocks);
        assert!(after_first.pool_blocks <= POOL_BLOCKS);
        // The chunks of the second content live in the same pool.
        assert!(after_second.blocks > after_first.blocks);
    }

    #[test]
    fn the_two_masks_of_a_chunk_are_different() {
        // Two masks that are the same block would cancel each other out and
        // the plaintext would reach the disk.
        let store = temp_store("masks");
        let key = [13u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        for index in 0..16u64 {
            let entry = store.put_chunk(&key, index, &payload).unwrap();
            assert_ne!(entry.mask_a.path, entry.mask_b.path);
            let raw = store.read_raw(&entry.block.path).unwrap();
            assert!(find_bytes(&raw, &payload).is_none());
            assert_eq!(store.get_chunk(&key, &entry).unwrap(), payload);
        }
    }

    #[test]
    fn the_mask_of_a_chunk_is_unique() {
        // The blocks of the pool are shared, so two chunks can pick the same
        // pair of blocks.  The keystream has to make the effective mask of
        // every chunk different, otherwise a known plaintext would reveal
        // the mask of every other chunk that uses the same pair.
        let store = temp_store("unique-mask");
        let key = [21u8; 32];
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut masks = Vec::new();
        for index in 0..24u64 {
            let entry = store.put_chunk(&key, index, &payload).unwrap();
            let block_a = store.read_raw(&entry.mask_a.path).unwrap();
            let block_b = store.read_raw(&entry.mask_b.path).unwrap();
            let keystream = chunk_keystream(&key, &entry.nonce, entry.index, payload.len());
            let mask = BlindedStore::effective_mask(&block_a, &block_b, &keystream, payload.len());
            assert_eq!(mask.len(), payload.len());
            // The mask is not the plaintext and it is not the same twice.
            assert_ne!(mask, payload);
            assert!(!masks.contains(&mask));
            masks.push(mask);
        }
    }

    #[test]
    fn the_pool_never_grows_beyond_its_size() {
        // The number of blocks of the pool must not depend on the number of
        // chunks that are stored, otherwise the size of the store would
        // reveal how big a content is.
        let store = temp_store("pool-bound");
        let key = [19u8; 32];
        let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        for index in 0..40u64 {
            store.put_chunk(&key, index, &payload).unwrap();
        }
        let stats = store.stats().unwrap();
        assert_eq!(stats.pool_blocks, POOL_BLOCKS);
    }

    #[test]
    fn the_storage_key_depends_on_the_secret() {
        // The content id is public, the key of the store must not be derived
        // from it: anybody who knows the content id could otherwise compute
        // the names of the blinded files and read the store.
        let first = storage_key(&[1u8; 20]);
        let second = storage_key(&[2u8; 20]);
        assert_ne!(first, second);
        assert_ne!(first, [0u8; 32]);

        // Two contents with the same secret share the key, the files of one
        // content cannot be mistaken for the files of another one.
        let store = temp_store("key-privacy");
        let payload: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let one = store.put_chunk(&first, 0, &payload).unwrap();
        let two = store.put_chunk(&second, 0, &payload).unwrap();
        assert_ne!(one.block.path, two.block.path);
    }

    #[test]
    fn forgetting_a_content_removes_every_chunk() {
        // A gap in the chunk indices must not leave blinded files behind.
        let store = temp_store("forget");
        let key = [17u8; 32];
        let payload: Vec<u8> = (0..128u32).map(|i| (i % 251) as u8).collect();
        let first = store.put_chunk(&key, 0, &payload).unwrap();
        let third = store.put_chunk(&key, 2, &payload).unwrap();
        let descriptor = TorrentDescriptor::from_bytes("demo", &payload, 64);
        store.store_descriptor(&key, &descriptor).unwrap();
        store.append_chunk_entry(&key, &first).unwrap();
        store.append_chunk_entry(&key, &third).unwrap();
        assert!(store
            .list_files()
            .unwrap()
            .iter()
            .any(|path| path.starts_with("blocks/")));

        store.forget(&key).unwrap();
        // Nothing of the content is left, only the shared pool.
        for path in store.list_files().unwrap() {
            assert!(path.starts_with("pool/"), "{path} was not removed");
        }
    }

    #[test]
    fn a_damaged_journal_is_refused() {
        // The journal of a content is a file on the disk: a card that
        // fails, or a file that is edited by hand, holds any length at
        // all.  The length of a record is added to the offset of the
        // record, and that addition wraps around on a 32 bit target: the
        // reader of the journal has to count the bytes that are left
        // instead of adding a length that it cannot trust.
        let store = temp_store("damaged-journal");
        let key = [23u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Damaged", b"payload", 64);
        store.store_descriptor(&key, &descriptor).unwrap();

        // A record that announces the largest length that a field of the
        // journal can hold.
        let mut record = Vec::new();
        record.extend_from_slice(&u32::MAX.to_be_bytes());
        record.extend_from_slice(&0u64.to_be_bytes());
        let mask = metadata_keystream(&key, 0, record.len());
        for (byte, mask_byte) in record.iter_mut().zip(mask.iter()) {
            *byte ^= *mask_byte;
        }
        let name = BlindedStore::descriptor_name(&key);
        store
            .write_raw(&store.journal_path(&name), &record)
            .unwrap();

        // The damaged journal must be refused with an ordinary error and
        // not with a panic.
        let error = store
            .load_descriptor(&key)
            .expect_err("the damaged journal must be refused");
        assert!(
            error.to_string().contains("truncated"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_damaged_journal_never_panics() {
        // Every byte of the journal can be anything: the reader has to
        // refuse it with an ordinary error, it must never slice out of it
        // and it must never read the same record twice.  The bytes come
        // from a fixed generator, so a failure is reproducible.
        fn next(state: &mut u32) -> u32 {
            *state ^= *state << 13;
            *state ^= *state >> 17;
            *state ^= *state << 5;
            *state
        }
        let store = temp_store("damaged-journal-fuzz");
        let key = [29u8; 32];
        let descriptor = TorrentDescriptor::from_bytes("Damaged", b"payload", 64);
        store.store_descriptor(&key, &descriptor).unwrap();
        let name = BlindedStore::descriptor_name(&key);
        let path = store.journal_path(&name);
        let mut state = 0x0bad_c0deu32;
        for round in 0..256usize {
            let mut record = Vec::with_capacity(round % 40);
            for _ in 0..(round % 40) {
                record.push((next(&mut state) >> 16) as u8);
            }
            // The journal is masked, the reader unmasks it before it
            // reads the lengths: the bytes on the disk are the ones of the
            // test.
            let mask = metadata_keystream(&key, 0, record.len());
            for (byte, mask_byte) in record.iter_mut().zip(mask.iter()) {
                *byte ^= *mask_byte;
            }
            store.write_raw(&path, &record).unwrap();
            // The journal may be refused, it must never panic.
            let _ = store.load_descriptor(&key);
        }
    }

    #[test]
    fn the_names_of_a_store_are_derived_from_the_key_and_stay_stable() {
        // The name of a chunk file and the name of a descriptor file are
        // derived with the key of the content.  The buffer that is hashed is
        // key material and is held in a guard that zeroes it when the name
        // exists; the guard is not observable from a test, so what is
        // checked here is that the names stay stable and stay apart.  The
        // wipe itself is covered by the regressions of the key derivation,
        // which every storage key goes through.
        let key = crate::storage::storage_key(&[7u8; crate::torrent::SECRET_LEN]);
        let chunk = BlindedStore::chunk_name(&key, 5);
        let descriptor = BlindedStore::descriptor_name(&key);
        // A store that was written by an earlier run is found again: the
        // same key and the same index always give the same name.
        assert_eq!(chunk, BlindedStore::chunk_name(&key, 5));
        assert_eq!(descriptor, BlindedStore::descriptor_name(&key));
        // Two chunks of a content never share a name, and a descriptor is
        // not a chunk.
        assert_ne!(chunk, BlindedStore::chunk_name(&key, 6));
        assert_ne!(chunk, descriptor);
        // Another content gives another name.
        let other = crate::storage::storage_key(&[8u8; crate::torrent::SECRET_LEN]);
        assert_ne!(chunk, BlindedStore::chunk_name(&other, 5));
        // The names are short enough for a path and contain no separator.
        assert_eq!(chunk.len(), 32);
        assert!(chunk.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

//! The storage of the pieces of a torrent.
//!
//! The pieces of a torrent are cut out of the **concatenation** of the
//! files of the content: the first piece starts at the beginning of the
//! first file, a piece that spans two files holds the end of the first
//! one and the beginning of the second one, and the last piece ends at
//! the end of the last file.
//!
//! The files of a standard torrent are **not** blinded and **not**
//! encrypted: another client of the protocol has to be able to read them,
//! and the plan of the content names them.  The blinded store of the
//! private overlay ([`crate::storage`]) is a different thing and serves a
//! different purpose: there the name of the file and the content of every
//! chunk have to be unreadable for the user of the device.  A standard
//! torrent is neither of the two, and the client says so.
//!
//! The store keeps the state of the pieces in a small file next to the
//! content, so that a download that was interrupted continues where it
//! stopped instead of starting again.

use crate::bt::metainfo::{FileEntry, Metainfo};
use crate::bt::piece;
use crate::bt::sha1;
use crate::error::{Error, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The name of the file that holds the state of the pieces.
pub const STATE_FILE: &str = "pieces.state";

/// The name of the file that holds the metainfo of the torrent.
pub const METAINFO_FILE: &str = "torrent.metainfo";

/// The longest name of a part of a path that the store writes.
pub const MAX_NAME_LEN: usize = 255;

/// The state of the pieces of a torrent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceState {
    /// The identifier of the content that the state belongs to.
    ///
    /// The state of the pieces says which pieces are on the disk.  Two
    /// contents can have the same length and the same length of a piece,
    /// so the length alone does not say which content the pieces belong
    /// to.  The identifier of the content is the commitment: a state that
    /// names another content is not the state of this one.
    pub info_hash: Option<String>,
    /// The numbers of the pieces that are stored and verified.
    pub completed: BTreeSet<u64>,
    /// The number of the bytes that the content has.
    pub total_length: u64,
    /// The length of a piece.
    pub piece_length: u32,
}

impl PieceState {
    /// Read the state from its text form.
    ///
    /// The state is written as one line: the identifier of the content,
    /// the length of the content, the length of a piece and the numbers of
    /// the pieces that are there.
    ///
    /// A state that was written without the identifier of the content is
    /// still read: it is a state of an older version of the client and it
    /// cannot be tied to a content, so the caller has to decide what to do
    /// with it.
    pub fn parse(text: &str) -> Result<PieceState> {
        let mut parts = text.split_whitespace();
        let mut info_hash = None;
        let first = parts
            .next()
            .ok_or_else(|| Error::Protocol("the state of the pieces is empty".into()))?;
        // The identifier of the content is forty characters of
        // hexadecimal.  A first word that is not of that shape is the
        // length of the content, and the state is an old one.
        if first.len() == 40 && first.chars().all(|c| c.is_ascii_hexdigit()) {
            info_hash = Some(first.to_string());
        }
        let total_length = if info_hash.is_some() {
            parts
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| Error::Protocol("the state of the pieces has no length".into()))?
        } else {
            first.parse::<u64>().map_err(|_| {
                Error::Protocol("the state of the pieces has no length".into())
            })?
        };
        let piece_length = parts
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| Error::Protocol("the state of the pieces has no piece length".into()))?;
        let mut completed = BTreeSet::new();
        for part in parts {
            let index = part.parse::<u64>().map_err(|_| {
                Error::Protocol("the state of the pieces has a broken number".into())
            })?;
            completed.insert(index);
        }
        Ok(PieceState {
            info_hash,
            completed,
            total_length,
            piece_length,
        })
    }

    /// The text form of the state.
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(80 + self.completed.len() * 8);
        if let Some(hash) = &self.info_hash {
            out.push_str(hash);
            out.push(' ');
        }
        out.push_str(&self.total_length.to_string());
        out.push(' ');
        out.push_str(&self.piece_length.to_string());
        for index in &self.completed {
            out.push(' ');
            out.push_str(&index.to_string());
        }
        out.push('\n');
        out
    }
}

/// The store of the pieces of one torrent.
#[derive(Clone, Debug)]
pub struct PieceStore {
    /// The directory that holds the content.
    root: PathBuf,
    /// The files of the content, in the order of the plan.
    files: Vec<FileEntry>,
    /// The length of a piece.
    piece_length: u32,
    /// The length of the content.
    total_length: u64,
    /// The number of the pieces of the content.
    piece_count: u64,
    /// The hash of every piece.
    piece_hashes: Vec<[u8; 20]>,
    /// The identifier of the content.
    info_hash: [u8; 20],
    /// The pieces that are stored and verified.
    completed: BTreeSet<u64>,
}

impl PieceStore {
    /// Open the store of a torrent.
    ///
    /// The directory of the store is created when it does not exist, and
    /// the state of the pieces is read when it is there.  A state that
    /// describes another torrent is refused: the pieces of another
    /// content would be taken for the pieces of this one.
    ///
    /// The bytes of the info dictionary are kept next to the content: they
    /// are the commitment of the identifier of the content, and a client
    /// that starts again needs them.
    pub fn open(
        root: impl Into<PathBuf>,
        metainfo: &Metainfo,
        info_bytes: &[u8],
    ) -> Result<PieceStore> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        let mut store = PieceStore {
            root,
            files: metainfo.files.clone(),
            piece_length: metainfo.piece_length,
            total_length: metainfo.total_length,
            piece_count: metainfo.piece_count(),
            piece_hashes: metainfo.piece_hashes.clone(),
            info_hash: metainfo.info_hash,
            completed: BTreeSet::new(),
        };
        store.check_names()?;
        let metainfo_path = store.root.join(METAINFO_FILE);
        // The bytes of the plan are only known when the torrent was added
        // with its document or when a peer has sent them.  A client that
        // has no bytes yet writes nothing: the plan that it does not know
        // must not be committed to the disk.
        if !info_bytes.is_empty() {
            let wanted = torrent_file(info_bytes);
            if metainfo_path.exists() {
                // The directory of a torrent holds the bytes of the plan
                // of one content only.  A directory that holds the plan
                // of another content is not the directory of this
                // torrent: the pieces that are in it belong to that other
                // content.
                let stored = std::fs::read(&metainfo_path)?;
                if stored != wanted {
                    return Err(Error::Protocol(
                        "the directory of the content holds another torrent".into(),
                    ));
                }
            } else {
                std::fs::write(&metainfo_path, wanted)?;
            }
        }
        let state_path = store.root.join(STATE_FILE);
        // Whether the state of the disk names the pieces of this
        // content.  A state that names them is the truth: the client
        // does not read the content again, piece by piece, every time
        // that it starts.
        let mut state_named = false;
        if state_path.exists() {
            let text = std::fs::read_to_string(&state_path)?;
            let state = PieceState::parse(&text)?;
            // The state is used only when it names this content.  A state
            // that names another content, or a state of an older version
            // that names no content at all, is not used: the pieces of
            // another content are not the pieces of this one, and the
            // content is fetched again.
            let ours = state
                .info_hash
                .as_deref()
                .map(|hash| hash == hex::encode(&metainfo.info_hash[..]))
                .unwrap_or(false);
            if ours
                && state.total_length == store.total_length
                && state.piece_length == store.piece_length
            {
                store.completed = state.completed;
                state_named = true;
            }
        }
        // The pieces that lie on the disk are taken up as well: a user
        // that has the content already is a seed, and a client that does
        // not see the pieces on the disk downloads them again and writes
        // them over the files of the user.
        if state_named {
            // The state of the disk is only a memory of what the client
            // wrote the last time.  The content may have been changed or
            // removed behind the back of the client, and a client that
            // believes the state would ask for nothing and would hand
            // out pieces that it does not have.  The pieces that the
            // state names are therefore checked against the files.
            store.check_completed()?;
        } else {
            for index in 0..store.piece_count() {
                if store.completed.contains(&index) {
                    continue;
                }
                if store.piece_is_there(index).unwrap_or(false) {
                    store.completed.insert(index);
                }
            }
        }
        Ok(store)
    }

    /// Check the pieces that the state names against the content.
    ///
    /// A piece that cannot be read, or that does not match the hash of
    /// the plan, is removed from the state: the content was changed
    /// behind the back of the client and the piece has to be fetched
    /// again.
    ///
    /// The check reads the whole content that the state names, and it
    /// costs the time that the hashing of the content costs.  A client
    /// that starts with a big content therefore spends a moment on the
    /// check before it asks for the pieces that it misses.
    ///
    /// The number of the pieces that were dropped is given back.
    fn check_completed(&mut self) -> Result<u64> {
        let mut broken = Vec::new();
        for index in self.completed.clone() {
            if !self.piece_is_there(index).unwrap_or(false) {
                broken.push(index);
            }
        }
        let count = broken.len() as u64;
        for index in broken {
            self.completed.remove(&index);
        }
        if count > 0 {
            self.write_state()?;
        }
        Ok(count)
    }

    /// Whether the piece with the given index lies on the disk and is
    /// the one that the plan names.
    ///
    /// The piece is read out of the files of the content and compared
    /// with the hash of the plan: a file that holds other bytes is not
    /// a piece of this content.
    fn piece_is_there(&self, index: u64) -> Result<bool> {
        let data = self.read_piece(index)?;
        let wanted = match self.piece_hashes.get(index as usize) {
            Some(hash) => *hash,
            None => return Ok(false),
        };
        Ok(sha1::digest(&data) == wanted)
    }

    /// The directory that holds the content.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The number of the pieces of the content.
    pub fn piece_count(&self) -> u64 {
        self.piece_count
    }

    /// The number of the pieces that are stored.
    pub fn completed_count(&self) -> u64 {
        self.completed.len() as u64
    }

    /// The number of the bytes of the content.
    pub fn total_length(&self) -> u64 {
        self.total_length
    }

    /// Whether the piece with the given index is stored.
    pub fn has(&self, index: u64) -> bool {
        self.completed.contains(&index)
    }

    /// Whether every piece of the content is stored.
    pub fn is_complete(&self) -> bool {
        self.completed.len() as u64 == self.piece_count
    }

    /// The pieces that are missing.
    pub fn missing(&self) -> Vec<u64> {
        (0..self.piece_count)
            .filter(|index| !self.completed.contains(index))
            .collect()
    }

    /// The bytes of the piece with the given index, read from the files.
    ///
    /// The bytes are read from the files of the content: a piece that
    /// spans two files is read from both.
    pub fn read_piece(&self, index: u64) -> Result<Vec<u8>> {
        let length = piece::piece_length_of(self.piece_length, index, self.total_length)? as usize;
        let mut out = Vec::with_capacity(length);
        for (file, offset, count) in self.layout(index)? {
            let path = self.path_of(file)?;
            use std::io::{Read, Seek, SeekFrom};
            let mut handle = std::fs::File::open(&path)?;
            handle.seek(SeekFrom::Start(offset as u64))?;
            let mut buffer = vec![0u8; count];
            handle.read_exact(&mut buffer)?;
            out.extend_from_slice(&buffer);
        }
        Ok(out)
    }

    /// Write a piece into the files of the content.
    ///
    /// The piece is checked against the hash that the plan of the content
    /// names before it is written: a piece that is not the one that was
    /// asked for is dropped instead of being written into the content.
    pub fn write_piece(&self, index: u64, data: &[u8]) -> Result<bool> {
        let expected = piece::piece_length_of(self.piece_length, index, self.total_length)? as usize;
        if data.len() != expected {
            return Err(Error::Protocol(
                "the piece has the wrong length for the content".into(),
            ));
        }
        let wanted = self
            .piece_hashes
            .get(index as usize)
            .copied()
            .ok_or_else(|| Error::Protocol("the piece is outside of the content".into()))?;
        if sha1::digest(data) != wanted {
            return Ok(false);
        }
        let mut offset = 0usize;
        for (file, start, count) in self.layout(index)? {
            let path = self.path_of(file)?;
            use std::io::{Seek, SeekFrom, Write};
            let mut handle = std::fs::OpenOptions::new().write(true).open(&path)?;
            handle.seek(SeekFrom::Start(start as u64))?;
            handle.write_all(&data[offset..offset + count])?;
            offset += count;
        }
        Ok(true)
    }

    /// Mark a piece as stored and write the state of the pieces.
    pub fn mark_completed(&mut self, index: u64) -> Result<()> {
        if index >= self.piece_count {
            return Err(Error::Protocol("the piece is outside of the content".into()));
        }
        self.completed.insert(index);
        self.write_state()
    }

    /// Write the state of the pieces.
    pub fn write_state(&self) -> Result<()> {
        let state = PieceState {
            info_hash: Some(hex::encode(&self.info_hash[..])),
            completed: self.completed.clone(),
            total_length: self.total_length,
            piece_length: self.piece_length,
        };
        let path = self.root.join(STATE_FILE);
        let temporary = self.root.join(".pieces.state.tmp");
        std::fs::write(&temporary, state.to_text())?;
        // The state is written and then renamed: a client that is killed
        // while it writes finds the old state and not a half written one.
        std::fs::rename(&temporary, &path)?;
        Ok(())
    }

    /// Check the pieces that the state names against the content.
    ///
    /// A piece that does not match its hash is removed from the state:
    /// the content was changed behind the back of the client and the
    /// piece has to be fetched again.
    pub fn verify(&mut self) -> Result<u64> {
        let mut broken = Vec::new();
        for index in self.completed.clone() {
            let data = self.read_piece(index)?;
            let wanted = self
                .piece_hashes
                .get(index as usize)
                .copied()
                .ok_or_else(|| Error::Protocol("the piece is outside of the content".into()))?;
            if sha1::digest(&data) != wanted {
                broken.push(index);
            }
        }
        let count = broken.len() as u64;
        for index in broken {
            self.completed.remove(&index);
        }
        if count > 0 {
            self.write_state()?;
        }
        Ok(count)
    }

    /// The path of the file with the given number.
    fn path_of(&self, file: usize) -> Result<PathBuf> {
        let entry = self
            .files
            .get(file)
            .ok_or_else(|| Error::Invariant("the file is outside of the plan".into()))?;
        let mut path = self.root.clone();
        for part in &entry.path {
            if part.is_empty() || part == "." || part == ".." {
                return Err(Error::Protocol(
                    "the name of a file of the torrent is not usable".into(),
                ));
            }
            if part.len() > MAX_NAME_LEN {
                return Err(Error::Protocol(
                    "the name of a file of the torrent is too long".into(),
                ));
            }
            path.push(part);
        }
        Ok(path)
    }

    /// The parts of the content that the piece with the given index holds.
    ///
    /// The result holds, for every file that the piece touches, the
    /// number of the file, the offset inside the file and the number of
    /// the bytes of the piece that are in it.
    fn layout(&self, index: u64) -> Result<Vec<(usize, usize, usize)>> {
        let piece_length = piece::piece_length_of(self.piece_length, index, self.total_length)? as u64;
        let start = index
            .checked_mul(self.piece_length as u64)
            .ok_or_else(|| Error::Invariant("the piece is outside of the content".into()))?;
        let mut out = Vec::new();
        let mut position = start;
        let mut remaining = piece_length;
        for (number, file) in self.files.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            let length = file.length;
            if position >= length {
                position -= length;
                continue;
            }
            let available = length - position;
            let count = available.min(remaining);
            out.push((number, position as usize, count as usize));
            remaining -= count;
            position = 0;
        }
        if remaining != 0 {
            return Err(Error::Invariant(
                "the piece does not fit in the content".into(),
            ));
        }
        Ok(out)
    }

    /// Check that the names of the files are usable.
    fn check_names(&self) -> Result<()> {
        for file in &self.files {
            if file.path.is_empty() {
                return Err(Error::Protocol("the torrent names no file".into()));
            }
            for part in &file.path {
                if part.is_empty() || part == "." || part == ".." {
                    return Err(Error::Protocol(
                        "the name of a file of the torrent is not usable".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Create the files of the content.
    pub fn create_files(&self) -> Result<()> {
        for number in 0..self.files.len() {
            let path = self.path_of(number)?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if !path.exists() {
                std::fs::File::create(&path)?;
            }
        }
        Ok(())
    }
}

/// The bytes of a torrent file that holds the given info dictionary.
///
/// The document holds nothing but the info dictionary: the trackers of
/// the torrent live in the metainfo of the client and not in the file of
/// the content, and the identifier of the content is the hash of the
/// bytes of the info dictionary and therefore does not change.
fn torrent_file(info_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(info_bytes.len() + 16);
    out.push(b'd');
    out.extend_from_slice(b"4:info");
    out.extend_from_slice(info_bytes);
    out.push(b'e');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of an info dictionary of two files of 100 and 60 bytes
    /// with pieces of 64 bytes.
    fn sample_info() -> Vec<u8> {
        let mut info = Vec::new();
        info.push(b'd');
        info.extend_from_slice(b"5:filesl");
        info.extend_from_slice(b"d6:lengthi100e4:path5:a.bine");
        // The path of the second file is a list of the parts of the
        // path, as the protocol asks for.
        info.extend_from_slice(b"d6:lengthi60e4:pathl3:sub5:b.bine");
        // The dictionary of the file is closed, and then the list of
        // the files, before the keys that follow.
        info.extend_from_slice(b"e");
        info.extend_from_slice(b"e");
        info.extend_from_slice(b"4:name6:sample");
        info.extend_from_slice(b"12:piece lengthi64e");
        // The content of 160 bytes is cut into three pieces of 64 bytes:
        // the plan has to name the hash of every one of them, and the
        // hash of a piece is twenty bytes long.  Three of them are
        // sixty bytes.
        info.extend_from_slice(b"6:pieces60:");
        info.extend_from_slice(&[0u8; 60]);
        info.push(b'e');
        info
    }

    /// A metainfo of two files of 100 and 60 bytes with pieces of 64 bytes.
    fn sample() -> Metainfo {
        let metainfo = crate::bt::metainfo::parse_info(&sample_info()).unwrap();
        metainfo
    }

    #[test]
    fn the_state_of_the_pieces_travels_as_text() {
        let mut state = PieceState::default();
        state.total_length = 160;
        state.piece_length = 64;
        state.completed.insert(0);
        state.completed.insert(2);
        let text = state.to_text();
        assert_eq!(PieceState::parse(&text).unwrap(), state);
        // A state that is broken is refused.
        assert!(PieceState::parse("160").is_err());
        assert!(PieceState::parse("x 64").is_err());
    }

    #[test]
    fn the_state_of_the_pieces_names_the_content() {
        // Two contents can have the same length and the same length of a
        // piece: the state has to say which content the pieces belong to.
        let mut state = PieceState::default();
        state.info_hash = Some("0123456789abcdef0123456789abcdef01234567".into());
        state.total_length = 160;
        state.piece_length = 64;
        state.completed.insert(1);
        let text = state.to_text();
        let parsed = PieceState::parse(&text).unwrap();
        assert_eq!(parsed, state);
        assert_eq!(
            parsed.info_hash.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        // A state of an older client has no identifier: it is read, but
        // the caller sees that it names no content.
        let old = PieceState::parse("160 64 1").unwrap();
        assert_eq!(None, old.info_hash);
        assert_eq!(160, old.total_length);
        assert_eq!(1, old.completed.len());
    }

    #[test]
    fn a_state_of_another_content_is_not_used() {
        let directory = std::env::temp_dir().join("blackbox-store-foreign");
        let _ = std::fs::remove_dir_all(&directory);
        let metainfo = sample();
        // The state of another content is written into the directory.
        let mut foreign = PieceState::default();
        foreign.info_hash = Some("ffffffffffffffffffffffffffffffffffffffff".into());
        foreign.total_length = metainfo.total_length;
        foreign.piece_length = metainfo.piece_length;
        foreign.completed.insert(0);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(STATE_FILE), foreign.to_text()).unwrap();

        let store = PieceStore::open(&directory, &metainfo, &sample_info()).unwrap();
        // The pieces of another content are not the pieces of this one.
        assert_eq!(0, store.completed_count());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_state_of_the_content_is_used() {
        let directory = std::env::temp_dir().join("blackbox-store-own");
        let _ = std::fs::remove_dir_all(&directory);
        let mut info = sample_info();
        // The hash of the first piece is the hash of its bytes.
        let data: Vec<u8> = (0..64u8).collect();
        let hash = sha1::digest(&data);
        let position = info
            .windows(3)
            .position(|window| window == b"60:")
            .unwrap()
            + 3;
        info[position..position + 20].copy_from_slice(&hash);
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        // The piece is on the disk and the state names it.
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &data).unwrap());
        store.mark_completed(0).unwrap();

        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        assert_eq!(1, store.completed_count());
        assert!(store.has(0));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_state_that_names_a_piece_that_is_not_there_anymore_is_not_used() {
        // The state of the disk is a memory of what the client wrote the
        // last time.  The content may have been changed or removed
        // behind the back of the client, and a client that believes the
        // state asks for nothing and hands out pieces that it does not
        // have.
        let directory = std::env::temp_dir().join("blackbox-store-changed");
        let _ = std::fs::remove_dir_all(&directory);
        let mut info = sample_info();
        let data: Vec<u8> = (0..64u8).collect();
        let hash = sha1::digest(&data);
        let position = info
            .windows(3)
            .position(|window| window == b"60:")
            .unwrap()
            + 3;
        info[position..position + 20].copy_from_slice(&hash);
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &data).unwrap());
        store.mark_completed(0).unwrap();

        // The content is changed behind the back of the client.
        std::fs::write(store.root().join("a.bin"), &[9u8; 100]).unwrap();
        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        assert_eq!(
            0,
            store.completed_count(),
            "the client believes a state that names a piece that is not there"
        );
        assert!(!store.has(0));

        // The file of the content is removed behind the back of the
        // client: the piece is gone as well.
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &data).unwrap());
        store.mark_completed(0).unwrap();
        std::fs::remove_file(store.root().join("a.bin")).unwrap();
        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        assert_eq!(
            0,
            store.completed_count(),
            "the client believes a state that names a piece whose file is gone"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_directory_of_another_content_is_refused() {
        let directory = std::env::temp_dir().join("blackbox-store-plan");
        let _ = std::fs::remove_dir_all(&directory);
        let metainfo = sample();
        // The directory holds the plan of another content.
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(METAINFO_FILE), b"d8:announce3:abc").unwrap();
        let opened = PieceStore::open(&directory, &metainfo, &sample_info());
        assert!(opened.is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_pieces_are_cut_out_of_the_files() {
        let directory = std::env::temp_dir().join("blackbox-store-layout");
        let _ = std::fs::remove_dir_all(&directory);
        let store = PieceStore::open(&directory, &sample(), &sample_info()).unwrap();
        // The first piece holds the 64 first bytes of the first file.
        assert_eq!(store.layout(0).unwrap(), vec![(0, 0, 64)]);
        // The second piece holds the rest of the first file and the
        // beginning of the second one.
        assert_eq!(store.layout(1).unwrap(), vec![(0, 64, 36), (1, 0, 28)]);
        // The third piece holds the rest of the second file.
        assert_eq!(store.layout(2).unwrap(), vec![(1, 28, 32)]);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_piece_that_is_written_is_read_back() {
        let directory = std::env::temp_dir().join("blackbox-store-write");
        let _ = std::fs::remove_dir_all(&directory);
        let mut info = sample_info();
        // The hash of the first piece is the hash of its bytes.
        let data: Vec<u8> = (0..64u8).collect();
        let hash = sha1::digest(&data);
        let position = info
            .windows(3)
            .position(|window| window == b"60:")
            .unwrap()
            + 3;
        info[position..position + 20].copy_from_slice(&hash);
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &data).unwrap());
        assert_eq!(store.read_piece(0).unwrap(), data);
        store.mark_completed(0).unwrap();
        assert!(store.has(0));
        assert_eq!(store.completed_count(), 1);
        assert!(!store.is_complete());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_piece_that_is_not_the_one_that_was_asked_for_is_dropped() {
        let directory = std::env::temp_dir().join("blackbox-store-wrong");
        let _ = std::fs::remove_dir_all(&directory);
        let info = sample_info();
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        // The hash of the piece in the plan is the hash of the empty
        // string: the piece that is written is not it.
        assert!(!store.write_piece(0, &[7u8; 64]).unwrap());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_state_of_another_torrent_is_not_used() {
        let directory = std::env::temp_dir().join("blackbox-store-state");
        let _ = std::fs::remove_dir_all(&directory);
        let info = sample_info();
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.mark_completed(0).unwrap();
        assert_eq!(1, store.completed_count());
        // The state of another content is not the state of this
        // directory: the pieces of another content are not the pieces of
        // this one.
        let mut text = std::fs::read_to_string(directory.join(STATE_FILE)).unwrap();
        text.replace_range(0..40, "ffffffffffffffffffffffffffffffffffffffff");
        std::fs::write(directory.join(STATE_FILE), text).unwrap();
        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        assert_eq!(0, store.completed_count());
        // The state of the content itself is used, but the piece that it
        // names is not on the disk: the client does not believe a state
        // that lies about the content.
        let mut own = std::fs::read_to_string(directory.join(STATE_FILE)).unwrap();
        own.replace_range(0..40, &hex::encode(&metainfo.info_hash[..]));
        std::fs::write(directory.join(STATE_FILE), own).unwrap();
        let store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        assert_eq!(0, store.completed_count());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_piece_that_was_changed_is_found_again() {
        let directory = std::env::temp_dir().join("blackbox-store-verify");
        let _ = std::fs::remove_dir_all(&directory);
        let mut info = sample_info();
        let data: Vec<u8> = (0..64u8).collect();
        let hash = sha1::digest(&data);
        let position = info
            .windows(3)
            .position(|window| window == b"60:")
            .unwrap()
            + 3;
        info[position..position + 20].copy_from_slice(&hash);
        let metainfo = crate::bt::metainfo::parse_info(&info).unwrap();
        let mut store = PieceStore::open(&directory, &metainfo, &info).unwrap();
        store.create_files().unwrap();
        store.write_piece(0, &data).unwrap();
        store.mark_completed(0).unwrap();
        // The content is changed behind the back of the client.
        std::fs::write(store.root().join("a.bin"), &[9u8; 100]).unwrap();
        let broken = store.verify().unwrap();
        assert_eq!(broken, 1);
        assert!(!store.has(0));
        let _ = std::fs::remove_dir_all(&directory);
    }
}

//! The standard protocol in the engine.
//!
//! The engine of BlackBox speaks the **private** overlay: the peers of
//! the overlay do not learn the address of the client and the index
//! operator does not learn the keyword that was searched.  The standard
//! protocol of BitTorrent has neither of those properties: a tracker
//! sees the address of the client, a peer of the swarm sees it as well
//! and the content of the swarm is public to everybody who knows its
//! identifier.
//!
//! The two networks are therefore kept apart in the code as well:
//!
//! * the private overlay keeps the promises of the privacy level that
//!   the user chose;
//! * the standard protocol is a **separate mode** that the user has to
//!   ask for, that is labelled as public in the interface and that never
//!   touches the private store.
//!
//! The two modes do not share a content: the identifier of a content of
//! the private overlay is a 64 byte SHA3-512 and the identifier of a
//! standard torrent is a 20 byte SHA-1.  A content that is added in one
//! mode cannot be found in the other one.

use crate::bt::client::{Session, SessionConfig, TorrentProgress, TorrentState};
use crate::bt::metainfo::MagnetLink;
use crate::error::{Error, Result};
use crate::guard;
use std::path::PathBuf;
use std::sync::Mutex;

/// The state of a torrent of the standard protocol, as the interface shows
/// it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StandardTorrentStatus {
    /// The identifier of the content, written as hexadecimal.
    pub info_hash: String,
    /// The name of the content.
    pub name: String,
    /// The state of the transfer.
    pub state: String,
    /// The number of the bytes of the content.
    pub total_length: u64,
    /// The number of the bytes that the client has.
    pub downloaded: u64,
    /// The number of the pieces of the content.
    pub piece_count: u64,
    /// The number of the pieces that the client has.
    pub completed: u64,
    /// The number of the peers that the client talks to.
    pub peers: usize,
    /// The reason of the last failure.
    pub error: Option<String>,
    /// The warning of the trackers, if they gave one.
    ///
    /// The field carries a default: a caller that reads the answer of
    /// an older core is understood.
    #[serde(default)]
    pub warning: Option<String>,
    /// The number of the peers that have the whole content, as the
    /// tracker says it.
    #[serde(default)]
    pub seeders: u64,
    /// The number of the peers that have a part of the content, as the
    /// tracker says it.
    #[serde(default)]
    pub leechers: u64,
}

/// The configuration of the standard mode.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StandardConfig {
    /// The port on which the client listens.
    ///
    /// The port zero lets the system choose one.  A client that has no
    /// port cannot be reached by the peers of the swarm: a peer that
    /// wants to seed has to be reachable.
    pub port: u16,
    /// Whether the client shares the pieces that it has.
    ///
    /// A client that only downloads and never seeds is a client that
    /// the swarm loses when it stops.
    pub seed: bool,
    /// Whether the client asks the table of the distributed hash table.
    ///
    /// The table is a public network: a node of it sees the address of
    /// the client and the identifier of the content that it looks for.
    /// A client that does not want that does not ask the table, and it
    /// finds the peers with the trackers alone.
    #[serde(default = "dht_by_default")]
    pub dht: bool,
}

/// Whether the client asks the table of the peers by default.
///
/// The table is the second way to find the peers, and the client that
/// does not want the public network does not use it.
fn dht_by_default() -> bool {
    true
}

impl Default for StandardConfig {
    /// The configuration that the client uses when the caller names
    /// nothing.
    ///
    /// The client asks the table of the peers: the table is the second
    /// way to find the peers, and the trackers alone are not enough.
    fn default() -> StandardConfig {
        StandardConfig {
            port: 0,
            seed: false,
            dht: dht_by_default(),
        }
    }
}

/// What the engine tells about the session of the standard protocol.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StandardSessionInfo {
    /// Whether the session is running.
    pub running: bool,
    /// The identifier of the client, written as hexadecimal.
    pub peer_id: String,
    /// The port on which the client listens.
    pub port: u16,
    /// The warning that the interface has to show.
    pub warning: String,
}

/// The session of the standard protocol that the engine holds.
///
/// The session is behind a lock: the engine is used from several
/// threads (the worker of the engine and the caller of the interface)
/// and the session of the standard protocol is not thread safe on its
/// own.
pub struct StandardSession {
    session: Mutex<Option<Session>>,
    data_dir: PathBuf,
}

impl StandardSession {
    /// A session that keeps the content in the given directory.
    pub fn new(data_dir: impl Into<PathBuf>) -> StandardSession {
        StandardSession {
            session: Mutex::new(None),
            data_dir: data_dir.into(),
        }
    }

    /// The directory that holds the content of the torrents.
    pub fn data_dir(&self) -> &PathBuf {
        &self.data_dir
    }

    /// The identifier of the client.
    ///
    /// The identifier is `None` while the session is not started: a
    /// client that has no identifier is not a client of the protocol.
    pub fn peer_id(&self) -> Option<[u8; 20]> {
        guard::lock(&self.session)
            .as_ref()
            .map(|session| session.peer_id())
    }

    /// Whether the session was started.
    pub fn is_started(&self) -> bool {
        guard::lock(&self.session).is_some()
    }

    /// Start the session.
    ///
    /// The identifier of the client is drawn from the entropy of the
    /// system: a fixed identifier would tell every tracker that it
    /// talks to the same client.
    pub fn start(&self, port: u16, seed: bool, dht: bool) -> Result<u16> {
        let mut slot = guard::lock(&self.session);
        if let Some(session) = slot.as_ref() {
            return Ok(session.port());
        }
        let entropy = crate::crypto::os_entropy(20)?;
        let mut peer_id = [0u8; 20];
        peer_id.copy_from_slice(&entropy);
        // The identifier of a client of the protocol begins with two
        // characters that name the client.
        peer_id[0] = b'-';
        peer_id[1] = b'B';
        peer_id[2] = b'X';
        let config = SessionConfig {
            peer_id,
            port,
            data_dir: self.data_dir.clone(),
            seed,
            dht,
            // The session has no clock of its own: it counts the rounds
            // of the worker of the engine, and it needs to know how long
            // a round lasts to obey the number of the seconds that a
            // tracker asks for.
            tick_duration: crate::engine::WORKER_PERIOD,
            ..SessionConfig::default()
        };
        let session = Session::new(config);
        let port = session.port();
        *slot = Some(session);
        Ok(port)
    }

    /// The port on which the session waits for the peers.
    ///
    /// The port is `None` while the session is not started.  The port
    /// zero means that the client only downloads: it does not wait for
    /// the peers that want to reach it.
    pub fn port(&self) -> Option<u16> {
        guard::lock(&self.session).as_ref().map(|session| session.port())
    }

    /// Stop the session.
    ///
    /// The trackers are told that the client is gone: a tracker that is
    /// not told keeps the client in the swarm until the peer times out.
    pub fn stop(&self) {
        let mut slot = guard::lock(&self.session);
        if let Some(session) = slot.as_mut() {
            session.stop();
        }
        *slot = None;
    }

    /// Add a torrent that the user gave as a magnet link.
    pub fn add_magnet(&self, uri: &str) -> Result<String> {
        let link = MagnetLink::parse(uri)?;
        let hex = hex::encode(link.info_hash);
        {
            let mut slot = guard::lock(&self.session);
            let session = slot
                .as_mut()
                .ok_or_else(|| Error::NotFound("the standard session is not started".into()))?;
            session.add_magnet(uri)?;
        }
        Ok(hex)
    }

    /// Add a torrent that the user gave as a document.
    pub fn add_metainfo(&self, document: &[u8]) -> Result<String> {
        let metainfo = crate::bt::metainfo::parse(document)?;
        let hex = hex::encode(metainfo.info_hash);
        {
            let mut slot = guard::lock(&self.session);
            let session = slot
                .as_mut()
                .ok_or_else(|| Error::NotFound("the standard session is not started".into()))?;
            session.add_metainfo(document)?;
        }
        Ok(hex)
    }

    /// Pause a torrent of the session.
    pub fn pause(&self, info_hash: &str) -> Result<()> {
        let hash = decode_hash(info_hash)?;
        let mut slot = guard::lock(&self.session);
        let session = slot
            .as_mut()
            .ok_or_else(|| Error::NotFound("the standard session is not started".into()))?;
        session.pause(&hash)
    }

    /// Resume a torrent of the session.
    pub fn resume(&self, info_hash: &str) -> Result<()> {
        let hash = decode_hash(info_hash)?;
        let mut slot = guard::lock(&self.session);
        let session = slot
            .as_mut()
            .ok_or_else(|| Error::NotFound("the standard session is not started".into()))?;
        session.resume(&hash)
    }

    /// Remove a torrent of the session.
    pub fn remove(&self, info_hash: &str) -> Result<()> {
        let hash = decode_hash(info_hash)?;
        let mut slot = guard::lock(&self.session);
        let session = slot
            .as_mut()
            .ok_or_else(|| Error::NotFound("the standard session is not started".into()))?;
        session.remove(&hash)
    }

    /// What the session tells about every torrent.
    pub fn list(&self) -> Vec<StandardTorrentStatus> {
        let slot = guard::lock(&self.session);
        let session = match slot.as_ref() {
            Some(session) => session,
            None => return Vec::new(),
        };
        session
            .progress_all()
            .into_iter()
            .map(|progress| describe(&progress))
            .collect()
    }

    /// Move the session one step forward.
    ///
    /// The step is what makes the connections move: the trackers are
    /// asked, the peers are connected and the blocks are asked for.
    pub fn tick(&self) -> bool {
        let mut slot = guard::lock(&self.session);
        match slot.as_mut() {
            Some(session) => {
                session.tick();
                true
            }
            None => false,
        }
    }
}

/// Describe a torrent of the session.
fn describe(progress: &TorrentProgress) -> StandardTorrentStatus {
    StandardTorrentStatus {
        info_hash: hex::encode(progress.info_hash),
        name: progress.name.clone(),
        state: match progress.state {
            TorrentState::Resolving => "resolving",
            TorrentState::Downloading => "downloading",
            TorrentState::Seeding => "seeding",
            TorrentState::Paused => "paused",
            TorrentState::Failed => "failed",
        }
        .to_string(),
        total_length: progress.total_length,
        downloaded: progress.downloaded,
        piece_count: progress.piece_count,
        completed: progress.completed,
        peers: progress.peers,
        error: progress.error.clone(),
        warning: progress.warning.clone(),
        seeders: progress.seeders,
        leechers: progress.leechers,
    }
}

/// Read the identifier of a content from its hexadecimal form.
fn decode_hash(info_hash: &str) -> Result<[u8; 20]> {
    if info_hash.len() != 40 {
        return Err(Error::InvalidArgument(
            "the identifier of the content has the wrong length".into(),
        ));
    }
    let bytes = hex::decode(info_hash)
        .map_err(|_| Error::InvalidArgument("the identifier of the content is not hexadecimal".into()))?;
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

/// The warning that the interface shows next to the standard mode.
///
/// The standard protocol of BitTorrent is **not** anonymous: the tracker
/// and the peers of the swarm see the address of the client, and the
/// content of the swarm is public to everybody who knows its
/// identifier.  The warning is a constant of the core, so that every
/// interface shows the same words.
pub const STANDARD_MODE_WARNING: &str = "Standard BitTorrent is not anonymous: the tracker and the peers of the swarm see your address, and the content is public to everybody who knows its identifier. The private mode of BlackBox is a different network.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identifier_of_a_content_is_read() {
        let hash = decode_hash("0123456789abcdef0123456789abcdef01234567").unwrap();
        assert_eq!(hash[0], 0x01);
        assert!(decode_hash("0123").is_err());
        assert!(decode_hash("zzzz456789abcdef0123456789abcdef01234567").is_err());
    }

    #[test]
    fn the_session_starts_and_stops() {
        let directory = std::env::temp_dir().join("blackbox-standard-session");
        let _ = std::fs::remove_dir_all(&directory);
        let session = StandardSession::new(&directory);
        assert!(!session.is_started());
        // A torrent cannot be added before the session is started.
        assert!(session
            .add_magnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567")
            .is_err());
        // The port zero lets the system choose one: the session tells
        // the port that it waits on.
        // The table of the peers is a public network: the test does not
        // ask it.
        let port = session.start(0, true, false).unwrap();
        assert!(port > 0);
        assert_eq!(Some(port), session.port());
        assert!(session.is_started());
        let hex = session
            .add_magnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567")
            .unwrap();
        assert_eq!(hex, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(session.list().len(), 1);
        // The session can be started twice without harm.
        assert_eq!(port, session.start(0, true, false).unwrap());
        session.pause(&hex).unwrap();
        session.resume(&hex).unwrap();
        session.remove(&hex).unwrap();
        assert!(session.list().is_empty());
        session.stop();
        assert!(!session.is_started());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_warning_names_what_the_standard_mode_gives_away() {
        assert!(STANDARD_MODE_WARNING.contains("not anonymous"));
        assert!(STANDARD_MODE_WARNING.contains("address"));
    }
}

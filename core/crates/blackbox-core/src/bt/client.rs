//! The session of the standard protocol: the torrents that the client
//! downloads and the peers that it talks to.
//!
//! The session is driven by the caller: [`Session::tick`] moves every
//! torrent one step forward.  The client of the engine calls it from its
//! worker, and the tests call it by hand with a fake network.
//!
//! The steps of a tick are the ones of the protocol:
//!
//! 1. a torrent that has no plan yet asks its trackers for the peers and
//!    asks a peer for the plan (the extension of BEP 9);
//! 2. a torrent that has a plan asks its trackers for the peers and
//!    connects to the ones that it does not know;
//! 3. a connected peer is asked for the blocks that the client misses;
//! 4. a block that arrives is kept, and a piece that is whole is checked
//!    and written into the store.

use crate::bt::metadata::{MetadataCollector, MetadataMessage};
use crate::bt::metainfo::{MagnetLink, Metainfo, TrackerTiers};
use crate::bt::peer::{self, PeerMessage, EXTENDED_HANDSHAKE_ID};
use crate::bt::store::PieceStore;
use crate::bt::swarm::Swarm;
use crate::bt::tracker::{self, TrackerKind};
use crate::bt::transport::{self, ConnectionState, PeerConnection};
use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// The state of a torrent of the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorrentState {
    /// The client looks for the peers and for the plan of the content.
    Resolving,
    /// The client downloads the pieces of the content.
    Downloading,
    /// The client has the whole content and shares it.
    Seeding,
    /// The transfer was paused by the user.
    Paused,
    /// The transfer failed.
    Failed,
}

/// What the session tells about one torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentProgress {
    /// The identifier of the content.
    pub info_hash: [u8; 20],
    /// The name of the content, when the plan is known.
    pub name: String,
    /// The state of the transfer.
    pub state: TorrentState,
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
    pub warning: Option<String>,
    /// The number of the peers that have the whole content, as the
    /// tracker says it.
    pub seeders: u64,
    /// The number of the peers that have a part of the content, as the
    /// tracker says it.
    pub leechers: u64,
}

/// The number of the connections that the client takes in one round.
pub const MAX_ACCEPTED_PEERS: usize = 8;

/// The number of the messages of a peer that the client holds while it
/// waits for the plan of the content.
///
/// The bound keeps a peer that floods the client from filling the
/// memory of the client.
pub const MAX_WAITING_MESSAGES: usize = 64;

/// One torrent of the session.
struct Torrent {
    info_hash: [u8; 20],
    name: String,
    state: TorrentState,
    metainfo: Option<Metainfo>,
    /// The bytes of the info dictionary, when they are known.
    info_bytes: Option<Vec<u8>>,
    swarm: Option<Swarm>,
    store: Option<PieceStore>,
    /// The plan of a magnet link, while it is being collected.
    collector: Option<MetadataCollector>,
    /// The trackers that the torrent knows, in the tiers of the protocol.
    trackers: TrackerTiers,
    /// The tier of the trackers that is in use.
    ///
    /// The client asks the trackers of this tier first.  The next tier
    /// is used only when the trackers of this tier do not answer: a
    /// tracker that is down does not keep the client from asking the
    /// trackers of the next tier.
    tier: usize,
    /// The peers that the trackers announced and that the client does not
    /// know yet.
    known_peers: Vec<tracker::Peer>,
    /// The connections of the client.
    connections: Vec<PeerConnection>,
    /// The identifier of the extension of the metadata of every peer.
    metadata_extension: BTreeMap<String, u8>,
    /// The messages of the peers that arrived before the plan of the
    /// content.
    ///
    /// A client that got a magnet link does not know the pieces of the
    /// peers before the plan of the content arrives.  The messages that
    /// arrive in the meantime are kept: a peer that sends its bitfield
    /// once and whose bitfield is thrown away is a peer whose pieces the
    /// client never learns about.
    waiting: BTreeMap<String, Vec<PeerMessage>>,
    /// Whether the client has announced itself already.
    ///
    /// The first announcement says that the client starts; the ones
    /// that follow say that the client is alive.
    announced: bool,
    /// The number of the ticks that have to pass before the client
    /// announces itself to the trackers again.
    next_announce: u32,
    /// The number of the seconds that the trackers asked the client to
    /// wait before it announces itself again.
    ///
    /// The trackers of the protocol say how often the client has to
    /// come back.  A client that ignores that number asks too often,
    /// and a tracker that is asked too often refuses the client.
    announce_interval: Option<u64>,
    /// The number of the ticks that have to pass before the client tries
    /// a peer again.
    next_connect: u32,
    /// The number of the ticks that have to pass before the client asks
    /// the table of the distributed hash table again.
    next_table: u32,
    /// The reason of the last failure.
    error: Option<String>,
    /// The warning of the trackers, if they gave one.
    ///
    /// A tracker that is not happy with the client says why, and the
    /// user has to know it: the client finds nobody and does not know
    /// why.
    warning: Option<String>,
    /// The number of the peers that have the whole content, as the
    /// tracker says it.
    seeders: u64,
    /// The number of the peers that have a part of the content, as the
    /// tracker says it.
    leechers: u64,
    /// The identifier that each tracker gave to the client.
    ///
    /// The tracker uses the identifier to know that the client that
    /// comes back is the client that was there before, even when the
    /// address of the client has changed.  The client sends it back
    /// with the next announcement.
    tracker_ids: BTreeMap<String, String>,
    /// The smallest number of the seconds between two announcements.
    ///
    /// The tracker says how often the client must **not** come back: a
    /// client that comes back too often is a client that the tracker
    /// refuses.  The number is the largest one that the trackers of
    /// the tier in use asked for.
    min_interval: Option<u64>,
    /// The number of the bytes of the content, when the link says it.
    ///
    /// The link of a magnet names the length of the content sometimes.
    /// The number lets the tracker know that the client still needs
    /// the content before the plan of the content arrives.
    expected_length: Option<u64>,
    /// Whether the trackers have already been told that the client has
    /// the whole content.
    ///
    /// The event `completed` is told once, at the moment that the
    /// content is whole.  A client that tells it again with every
    /// announcement makes the tracker count one completion again and
    /// again, and the statistics of the swarm are wrong.
    completed_announced: bool,
}

impl Torrent {
    /// The number of the bytes that the client still needs.
    ///
    /// The tracker wants to know how many bytes the client still
    /// needs: a client that announces that it needs nothing is a seed,
    /// and a tracker that is told otherwise counts the client as a
    /// leecher that it never becomes.
    ///
    /// A client that does not know the plan of the content yet says
    /// that it needs the whole of it: a tracker that is told that the
    /// client needs nothing counts it as a seed, and a seed is not
    /// given the peers that it needs to ask for the plan of the
    /// content.
    fn bytes_left(&self) -> u64 {
        match self.swarm.as_ref() {
            Some(swarm) => swarm
                .metainfo
                .total_length
                .saturating_sub(swarm.downloaded),
            None => self.expected_length.unwrap_or(UNKNOWN_LENGTH),
        }
    }
}

/// The configuration of a session.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    /// The identifier of the client.
    pub peer_id: [u8; 20],
    /// The port on which the client listens.
    pub port: u16,
    /// The directory that holds the content of the torrents.
    pub data_dir: PathBuf,
    /// The number of the ticks between two announcements to a tracker.
    ///
    /// The number is used when the tracker does not say when the client
    /// has to come back.  A tracker that says it is the one that is
    /// obeyed: a client that announces itself too often is a client
    /// that the tracker refuses.
    pub announce_interval: u32,
    /// The time that one tick of the session lasts.
    ///
    /// The session has no clock of its own: the caller decides how
    /// often it calls [`Session::tick`].  A tracker asks the client to
    /// come back after a number of seconds, and the client turns that
    /// number into ticks with the time of a tick.
    pub tick_duration: Duration,
    /// The number of the ticks between two attempts to a peer.
    pub connect_interval: u32,
    /// The number of the ticks between two questions of the distributed
    /// hash table.
    pub table_interval: u32,
    /// Whether the client shares the pieces that it has.
    ///
    /// A client that only downloads and never seeds is a client that
    /// the swarm loses when it stops.
    pub seed: bool,
    /// Whether the client asks the table of the distributed hash table.
    ///
    /// The table of the peers is a public network: a node of it sees
    /// the address of the client and the identifier of the content that
    /// it looks for.  A client that does not want that does not ask the
    /// table, and it finds the peers with the trackers alone.
    pub dht: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            peer_id: [0u8; 20],
            port: 0,
            data_dir: PathBuf::from("torrents"),
            announce_interval: 1800,
            tick_duration: Duration::from_secs(1),
            connect_interval: 5,
            table_interval: 60,
            seed: true,
            dht: true,
        }
    }
}

/// The session of the standard protocol.
pub struct Session {
    config: SessionConfig,
    torrents: BTreeMap<[u8; 20], Torrent>,
    /// The client of the distributed hash table.
    ///
    /// The table is the second way to find the peers of a content.  It
    /// is **not** anonymous: a node of the table sees the address of the
    /// client and the identifier of the content that it asks for.  A
    /// client whose socket could not be opened works without the table.
    dht: Option<crate::bt::dht::DhtClient>,
    /// The listener that waits for the peers of the swarm.
    ///
    /// A client that only opens connections can download, but it cannot
    /// be reached: the peers that it shares with cannot connect back to
    /// it.  A client whose socket could not be opened works without the
    /// listener and announces the port zero, which says that it only
    /// downloads.
    listener: Option<crate::bt::transport::PeerListener>,
    /// The connections of the peers that are waiting for their place.
    ///
    /// A connection is placed in the swarm of the content that the
    /// handshake of the peer names.  The handshake is read in the round
    /// of the connection, therefore the connection waits here until then.
    incoming: Vec<(std::net::SocketAddr, crate::bt::transport::PeerConnection)>,
}

impl Session {
    /// A session with the given configuration.
    pub fn new(config: SessionConfig) -> Session {
        // The listener is opened first: the port that it chose is the
        // port that the client announces to the trackers and to the
        // table.
        let listener = crate::bt::transport::PeerListener::bind(config.port).ok();
        let mut config = config;
        config.port = listener
            .as_ref()
            .map(|listener| listener.port())
            .unwrap_or(config.port);
        // The table of the peers shares the port of the listener: a node
        // that is asked for the peers wants to reach the client
        // afterwards.  A socket that could not be opened is not a reason
        // to refuse the session: the client works with the trackers
        // alone.
        let dht = if config.dht {
            crate::bt::dht::DhtClient::new(config.port).ok()
        } else {
            None
        };
        Session {
            config,
            torrents: BTreeMap::new(),
            dht,
            listener,
            incoming: Vec::new(),
        }
    }

    /// Whether the client uses the distributed hash table.
    pub fn has_dht(&self) -> bool {
        self.dht.is_some()
    }

    /// The port on which the client waits for the peers.
    ///
    /// The port zero means that the client only downloads: it does not
    /// wait for the peers that want to reach it.
    pub fn port(&self) -> u16 {
        self.config.port
    }

    /// The identifier of the client.
    pub fn peer_id(&self) -> [u8; 20] {
        self.config.peer_id
    }

    /// The number of the torrents of the session.
    pub fn len(&self) -> usize {
        self.torrents.len()
    }

    /// Whether the session holds no torrent at all.
    pub fn is_empty(&self) -> bool {
        self.torrents.is_empty()
    }

    /// Set the identifier of the client.
    pub fn set_peer_id(&mut self, peer_id: [u8; 20]) {
        self.config.peer_id = peer_id;
    }

    /// Add a torrent that the user gave as a magnet link.
    ///
    /// The client does not know the plan of the content yet: it asks a
    /// peer for it, when a peer answers.
    pub fn add_magnet(&mut self, uri: &str) -> Result<[u8; 20]> {
        let link = MagnetLink::parse(uri)?;
        if self.torrents.contains_key(&link.info_hash) {
            return Err(Error::InvalidArgument("the torrent is already known".into()));
        }
        // A magnet link without a tracker is only useful with the
        // distributed hash table.  The table has its own bootstrap
        // nodes: they are not trackers, and the client does not
        // announce itself to them as if they were.
        let trackers = TrackerTiers::from_flat(link.trackers.clone());
        let name = link.name.clone().unwrap_or_default();
        self.torrents.insert(
            link.info_hash,
            Torrent {
                info_hash: link.info_hash,
                name,
                state: TorrentState::Resolving,
                metainfo: None,
                info_bytes: None,
                swarm: None,
                store: None,
                collector: None,
                trackers,
                tier: 0,
                known_peers: Vec::new(),
                connections: Vec::new(),
                metadata_extension: BTreeMap::new(),
                waiting: BTreeMap::new(),
                announced: false,
                next_announce: 0,
                announce_interval: None,
                next_connect: 0,
                next_table: 0,
                error: None,
                warning: None,
                seeders: 0,
                leechers: 0,
                tracker_ids: BTreeMap::new(),
                min_interval: None,
                expected_length: link.length,
                completed_announced: false,
            },
        );
        Ok(link.info_hash)
    }

    /// Add a torrent that the user gave as a document.
    ///
    /// The plan of the content is known already, therefore the client
    /// starts to look for the peers right away.
    pub fn add_metainfo(&mut self, document: &[u8]) -> Result<[u8; 20]> {
        let metainfo = crate::bt::metainfo::parse(document)?;
        if self.torrents.contains_key(&metainfo.info_hash) {
            return Err(Error::InvalidArgument("the torrent is already known".into()));
        }
        let info_hash = metainfo.info_hash;
        self.torrents.insert(
            info_hash,
            Torrent {
                info_hash,
                name: metainfo.name.clone(),
                state: TorrentState::Resolving,
                metainfo: None,
                info_bytes: None,
                swarm: None,
                store: None,
                collector: None,
                trackers: metainfo.trackers.clone(),
                tier: 0,
                known_peers: Vec::new(),
                connections: Vec::new(),
                metadata_extension: BTreeMap::new(),
                waiting: BTreeMap::new(),
                announced: false,
                next_announce: 0,
                announce_interval: None,
                next_connect: 0,
                next_table: 0,
                error: None,
                warning: None,
                seeders: 0,
                leechers: 0,
                tracker_ids: BTreeMap::new(),
                min_interval: None,
                expected_length: None,
                completed_announced: false,
            },
        );
        // The plan of the content is set right away: the torrent is
        // taken out of the map for the length of the call, because the
        // call needs the session and the torrent at the same time.
        let mut torrent = self
            .torrents
            .remove(&info_hash)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        let result = self.set_metainfo(
            &mut torrent,
            info_hash,
            metainfo,
            document_info_bytes(document),
        );
        self.torrents.insert(info_hash, torrent);
        result?;
        Ok(info_hash)
    }

    /// Pause a torrent of the session.
    ///
    /// The trackers are told that the client is gone: a tracker that is
    /// not told keeps the client in the swarm as a peer that never
    /// answers, and the peers that try to reach it wait for a
    /// connection that never comes.
    pub fn pause(&mut self, info_hash: &[u8; 20]) -> Result<()> {
        // The torrent is taken out of the map for the length of the
        // call: the trackers are told that the client is gone, and the
        // call needs the session and the torrent at the same time.
        let mut torrent = self
            .torrents
            .remove(info_hash)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        torrent.state = TorrentState::Paused;
        for connection in &mut torrent.connections {
            connection.close();
        }
        torrent.connections.clear();
        let trackers = torrent.trackers.clone();
        let tracker_ids = torrent.tracker_ids.clone();
        let left = torrent.bytes_left();
        let hash = torrent.info_hash;
        if let Err(error) = self.announce_stopped(&trackers, &tracker_ids, left, hash) {
            torrent.error = Some(error.to_string());
        }
        // The client starts again when the torrent is resumed: the
        // trackers were told that the client is gone, therefore they
        // have to be told that it is back.
        torrent.announced = false;
        torrent.next_announce = 0;
        self.torrents.insert(*info_hash, torrent);
        Ok(())
    }

    /// Resume a torrent of the session.
    pub fn resume(&mut self, info_hash: &[u8; 20]) -> Result<()> {
        let torrent = self
            .torrents
            .get_mut(info_hash)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        torrent.state = match torrent.metainfo.is_some() {
            true => TorrentState::Downloading,
            false => TorrentState::Resolving,
        };
        torrent.error = None;
        torrent.next_announce = 0;
        torrent.next_connect = 0;
        Ok(())
    }

    /// Remove a torrent of the session.
    pub fn remove(&mut self, info_hash: &[u8; 20]) -> Result<()> {
        self.torrents
            .remove(info_hash)
            .map(|_| ())
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))
    }

    /// Tell the trackers that the client is gone.
    ///
    /// A tracker that is not told keeps the client in the swarm until
    /// the peer times out: the swarm of the tracker shows a peer that
    /// is not there, and the peers that try to reach it wait for a
    /// connection that never comes.
    pub fn stop(&mut self) {
        let hashes: Vec<[u8; 20]> = self.torrents.keys().copied().collect();
        for hash in hashes {
            let mut torrent = match self.torrents.remove(&hash) {
                Some(torrent) => torrent,
                None => continue,
            };
            let trackers = torrent.trackers.clone();
            let tracker_ids = torrent.tracker_ids.clone();
            let left = torrent.bytes_left();
            let info_hash = torrent.info_hash;
            if let Err(error) = self.announce_stopped(&trackers, &tracker_ids, left, info_hash) {
                torrent.error = Some(error.to_string());
            }
            self.torrents.insert(hash, torrent);
        }
        // The peers do not wait for a client that is gone.
        for torrent in self.torrents.values_mut() {
            for connection in &mut torrent.connections {
                connection.close();
            }
            torrent.connections.clear();
        }
    }

    /// Tell the trackers of a torrent that the client is gone.
    ///
    /// Every tracker of every tier is told: the client does not know
    /// which of them saw it, and a tracker that is not told keeps the
    /// client in the swarm until the peer times out.
    ///
    /// A tracker that does not answer does not keep the client from
    /// telling the other trackers: the reason of the first failure is
    /// given at the end, and the trackers that come after it are still
    /// told.
    fn announce_stopped(
        &mut self,
        trackers: &TrackerTiers,
        tracker_ids: &BTreeMap<String, String>,
        left: u64,
        info_hash: [u8; 20],
    ) -> Result<()> {
        let mut failure: Option<Error> = None;
        for url in trackers.iter() {
            let result = match tracker::kind_of(url) {
                Ok(TrackerKind::Http) => {
                    // The identifier of the tracker is sent back with
                    // the last announcement: the tracker knows that the
                    // client that is leaving is the client that was
                    // there.
                    let announce = tracker::Announce {
                        uploaded: 0,
                        downloaded: 0,
                        left,
                        event: tracker::AnnounceEvent::Stopped,
                        tracker_id: tracker_ids.get(url).cloned(),
                    };
                    self.announce_stopped_http(url, info_hash, &announce)
                }
                Ok(TrackerKind::Udp) => {
                    // The tracker of the protocol without connection is
                    // told the same way.
                    self.announce_udp(
                        url,
                        info_hash,
                        &tracker::Announce {
                            uploaded: 0,
                            downloaded: 0,
                            left,
                            event: tracker::AnnounceEvent::Stopped,
                            tracker_id: None,
                        },
                    )
                    .map(|_| ())
                }
                _ => continue,
            };
            if let Err(error) = result {
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Tell one HTTP tracker that the client is gone.
    fn announce_stopped_http(
        &mut self,
        url: &str,
        info_hash: [u8; 20],
        announce: &tracker::Announce,
    ) -> Result<()> {
        let (kind, host, port, path) = transport::tracker_address(url)?;
        if kind != TrackerKind::Http {
            return Ok(());
        }
        let query = tracker::http_announce_query_stopped(
            &info_hash,
            &self.config.peer_id,
            self.config.port,
            announce,
        );
        let request = transport::http_request(&host, &path, &query);
        use std::io::Write;
        let mut stream = transport::connect_timeout(&host, port, transport::CONNECT_TIMEOUT)?;
        // The client is on its way out: a tracker that does not answer
        // must not hold the client for long.
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(&request)?;
        stream.flush()?;
        let answer = transport::read_to_end(&mut stream, transport::MAX_HTTP_ANSWER)?;
        let (status, _) = transport::parse_http_answer(&answer)?;
        if status != 200 {
            return Err(Error::Protocol(format!(
                "the tracker answered with the status {status}"
            )));
        }
        Ok(())
    }

    /// What the session tells about a torrent.
    pub fn progress(&self, info_hash: &[u8; 20]) -> Option<TorrentProgress> {
        let torrent = self.torrents.get(info_hash)?;
        Some(TorrentProgress {
            info_hash: torrent.info_hash,
            name: torrent.name.clone(),
            state: torrent.state,
            total_length: torrent.metainfo.as_ref().map(|m| m.total_length).unwrap_or(0),
            downloaded: torrent.swarm.as_ref().map(|s| s.downloaded).unwrap_or(0),
            piece_count: torrent
                .metainfo
                .as_ref()
                .map(|m| m.piece_count())
                .unwrap_or(0),
            completed: torrent
                .swarm
                .as_ref()
                .map(|s| s.completed_count())
                .unwrap_or(0),
            peers: torrent.connections.len(),
            error: torrent.error.clone(),
            warning: torrent.warning.clone(),
            seeders: torrent.seeders,
            leechers: torrent.leechers,
        })
    }

    /// What the session tells about every torrent.
    pub fn progress_all(&self) -> Vec<TorrentProgress> {
        self.torrents
            .values()
            .map(|torrent| TorrentProgress {
                info_hash: torrent.info_hash,
                name: torrent.name.clone(),
                state: torrent.state,
                total_length: torrent.metainfo.as_ref().map(|m| m.total_length).unwrap_or(0),
                downloaded: torrent.swarm.as_ref().map(|s| s.downloaded).unwrap_or(0),
                piece_count: torrent
                    .metainfo
                    .as_ref()
                    .map(|m| m.piece_count())
                    .unwrap_or(0),
                completed: torrent
                    .swarm
                    .as_ref()
                    .map(|s| s.completed_count())
                    .unwrap_or(0),
                peers: torrent.connections.len(),
                error: torrent.error.clone(),
                warning: torrent.warning.clone(),
                seeders: torrent.seeders,
                leechers: torrent.leechers,
            })
            .collect()
    }

    /// The reason of the last failure of a torrent.
    pub fn error(&self, info_hash: &[u8; 20]) -> Option<String> {
        self.torrents.get(info_hash).and_then(|t| t.error.clone())
    }

    /// Move every torrent of the session one step forward.
    pub fn tick(&mut self) {
        // The peers that opened a connection are taken first: the
        // handshake of the peer names the content that it wants, and the
        // connection belongs to that content.
        self.accept_peers();
        let hashes: Vec<[u8; 20]> = self.torrents.keys().copied().collect();
        for hash in hashes {
            if let Err(error) = self.tick_one(hash) {
                if let Some(torrent) = self.torrents.get_mut(&hash) {
                    torrent.error = Some(error.to_string());
                    if torrent.state != TorrentState::Paused {
                        torrent.state = TorrentState::Failed;
                    }
                }
            }
        }
    }

    /// Take the connections that the peers opened.
    ///
    /// The handshake of the peer names the content that it wants.  A
    /// connection whose handshake names a content that the client does
    /// not know is dropped: the peer wants something that the client
    /// does not have.
    fn accept_peers(&mut self) {
        let listener = match self.listener.as_ref() {
            Some(listener) => listener,
            None => return,
        };
        // The number of the connections that are taken in one round is
        // bounded: a flood of connections must not fill the memory of
        // the client.
        for _ in 0..MAX_ACCEPTED_PEERS {
            let accepted = match listener.accept() {
                Ok(Some(accepted)) => accepted,
                // There is no peer at the door: the round goes on with
                // the connections that are already waiting.
                Ok(None) => break,
                Err(_) => break,
            };
            let (address, stream) = accepted;
            let connection = match crate::bt::transport::PeerConnection::accept(
                stream,
                address,
                self.config.peer_id,
            ) {
                Ok(connection) => connection,
                Err(_) => continue,
            };
            self.incoming.push((address, connection));
        }
        // The connections whose handshake was read are placed in the
        // swarm of the content that the peer named.
        let mut waiting = Vec::new();
        for (address, mut connection) in std::mem::take(&mut self.incoming) {
            if connection.poll().is_err() {
                continue;
            }
            match connection.remote_info_hash() {
                Some(hash) => {
                    // A peer that wants a content that the client does
                    // not know is dropped: it wants something that the
                    // client does not have.
                    if let Some(torrent) = self.torrents.get_mut(&hash) {
                        if torrent.connections.len() < crate::bt::swarm::MAX_PEERS {
                            if let Some(swarm) = torrent.swarm.as_mut() {
                                // The handshake was read: the peer has an
                                // identifier, and the swarm keeps it.
                                swarm.add_peer(address.to_string(), connection.peer_id);
                            }
                            torrent.connections.push(connection);
                        }
                    }
                }
                None => {
                    if connection.state != crate::bt::transport::ConnectionState::Closed {
                        waiting.push((address, connection));
                    }
                }
            }
        }
        self.incoming = waiting;
    }

    /// Move one torrent of the session one step forward.
    fn tick_one(&mut self, info_hash: [u8; 20]) -> Result<()> {
        let config = self.config.clone();
        // The torrent is taken out of the map for the length of the step:
        // the step calls the methods of the session, and a torrent that
        // is in the map while it is called would be borrowed twice.
        let mut torrent = match self.torrents.remove(&info_hash) {
            Some(torrent) => torrent,
            None => return Err(Error::NotFound("unknown torrent".into())),
        };
        let result = self.step(&mut torrent, info_hash, &config);
        self.torrents.insert(info_hash, torrent);
        result
    }

    /// The step of one torrent.
    fn step(
        &mut self,
        torrent: &mut Torrent,
        info_hash: [u8; 20],
        config: &SessionConfig,
    ) -> Result<()> {
        if torrent.state == TorrentState::Paused {
            return Ok(());
        }
        // The peers that are already connected are read first: their
        // answers are what moves the download forward.
        let mut gone: Vec<String> = Vec::new();
        torrent.connections.retain_mut(|connection| {
            match connection.poll() {
                Ok(_) => {
                    if connection.state != ConnectionState::Closed {
                        return true;
                    }
                    gone.push(connection.address.to_string());
                    false
                }
                Err(_) => {
                    gone.push(connection.address.to_string());
                    false
                }
            }
        });
        // The swarm learns the identifier of the peers when their
        // handshake was read: the tracker does not always name them.
        if torrent.swarm.is_some() {
            let learned: Vec<(String, [u8; 20])> = torrent
                .connections
                .iter()
                .filter_map(|connection| {
                    connection
                        .peer_id
                        .map(|peer_id| (connection.address.to_string(), peer_id))
                })
                .collect();
            if let Some(swarm) = torrent.swarm.as_mut() {
                for (address, peer_id) in learned {
                    swarm.set_peer_id(&address, peer_id);
                }
            }
        }
        // The peer that opens the connection and the peer that the
        // client connected to are often the same one, and the client
        // keeps both connections: the two clients do not know which of
        // the two connections the other one keeps, and a client that
        // closes the wrong one talks to nobody.
        // A peer that is gone leaves the swarm: a peer that is not there
        // cannot answer the requests of the client, and the blocks that
        // wait for it keep the client from asking anybody else.
        if !gone.is_empty() {
            if let Some(swarm) = torrent.swarm.as_mut() {
                for address in &gone {
                    swarm.remove_peer(address);
                }
            }
        }
        let mut answers: Vec<(String, PeerMessage)> = Vec::new();
        for connection in &mut torrent.connections {
            let address = connection.address.to_string();
            for message in connection.take_messages() {
                answers.push((address.clone(), message));
            }
        }
        let mut requests: Vec<(String, PeerMessage)> = Vec::new();
        // The client sends its extended handshake to the peers that
        // speak the extension protocol: a peer that does not read it
        // does not know that the client speaks it, and a peer that does
        // not know it does not send the plan of a magnet link.  The
        // extended handshake is the first message of the peer that
        // speaks the extension protocol (BEP 10).
        let metadata_size = torrent.info_bytes.as_ref().map(|bytes| bytes.len() as u64);
        for connection in &mut torrent.connections {
            if connection.needs_extended_handshake() {
                let payload = peer::encode_extended_handshake(metadata_size, peer::CLIENT_VERSION);
                connection.send(&PeerMessage::Extended {
                    id: peer::EXTENDED_HANDSHAKE_ID,
                    payload,
                })?;
            }
        }
        // The client tells every peer which pieces it has: a peer that
        // does not know them does not know which of them it should ask
        // for, and it asks for none of them.  The bitfield stands
        // behind the extended handshake: the peer protocol wants the
        // extended handshake to be the first message that follows the
        // handshake.
        for connection in &mut torrent.connections {
            if !connection.needs_bitfield() {
                continue;
            }
            if connection.state != ConnectionState::Ready {
                // The handshake is not done yet: the peer does not read
                // a message before the handshake.
                continue;
            }
            if connection.needs_extended_handshake() {
                // The extended handshake of the client is still to be
                // written: it stands before the bitfield.
                continue;
            }
            let bits = match torrent.swarm.as_ref() {
                Some(swarm) => swarm.bitfield(),
                None => continue,
            };
            connection.send(&PeerMessage::Bitfield { bits })?;
        }
        // The extended handshake names the extensions of the peer, and
        // the extension of the metadata carries the plan of a magnet
        // link.
        for (address, message) in &answers {
            let (id, payload) = match message {
                PeerMessage::Extended { id, payload } => (*id, payload.clone()),
                _ => continue,
            };
            if id == EXTENDED_HANDSHAKE_ID {
                let handshake = peer::parse_extended_handshake(&payload)?;
                if let Some(extension) =
                    handshake.extension(crate::bt::metadata::EXTENSION_NAME)
                {
                    torrent.metadata_extension.insert(address.clone(), extension);
                }
                if let Some(size) = handshake.metadata_size {
                    if size <= u32::MAX as u64 {
                        if torrent.collector.is_none() {
                            torrent.collector = Some(MetadataCollector::new(size as u32));
                        }
                    }
                }
                continue;
            }
            let extension = torrent.metadata_extension.get(address).copied();
            if extension != Some(id) {
                continue;
            }
            let message = crate::bt::metadata::parse_message(&payload)?;
            match message {
                MetadataMessage::Data {
                    piece,
                    total_size,
                    data,
                } => {
                    let collector = torrent
                        .collector
                        .get_or_insert_with(|| MetadataCollector::new(total_size));
                    collector.accept(piece, total_size, &data)?;
                    if collector.is_complete() && torrent.metainfo.is_none() {
                        let bytes = collector.assemble().unwrap_or_default();
                        let metainfo = crate::bt::metainfo::parse_info(&bytes)?;
                        // The plan that a peer sends must be the plan of
                        // the content that was asked for: the identifier
                        // of the content is the commitment of the plan,
                        // and a peer that sends another plan is refused.
                        if metainfo.info_hash != info_hash {
                            torrent.error = Some(
                                "the peer sent the plan of another content".into(),
                            );
                            continue;
                        }
                        // The plan of the torrent is put aside for the
                        // moment: the store is opened with it, and the
                        // store borrows the session.
                        let mut plan = Some((metainfo, Some(bytes)));
                        if let Some((metainfo, bytes)) = plan.take() {
                            self.set_metainfo(torrent, info_hash, metainfo, bytes)?;
                        }
                    }
                }
                MetadataMessage::Reject { .. } => {
                    torrent.error =
                        Some("the peer refused to send the plan of the content".into());
                }
                MetadataMessage::Request { piece } => {
                    // The peer asks for a piece of the plan of the
                    // content.  The client answers it when it has the
                    // plan, and it tells the peer that it cannot answer
                    // when it does not have it.
                    let answer = match torrent.info_bytes.as_ref() {
                        Some(bytes) => {
                            let total_size = bytes.len() as u32;
                            let count = crate::bt::metadata::piece_count(total_size);
                            if piece >= count {
                                // The peer asks for a piece that does
                                // not exist: the client refuses it.
                                Some(crate::bt::metadata::encode_reject(piece))
                            } else {
                                let begin =
                                    piece as usize * crate::bt::metadata::METADATA_PIECE_SIZE;
                                let end = (begin
                                    + crate::bt::metadata::METADATA_PIECE_SIZE)
                                    .min(bytes.len());
                                Some(crate::bt::metadata::encode_data(
                                    piece,
                                    total_size,
                                    &bytes[begin..end],
                                ))
                            }
                        }
                        None => Some(crate::bt::metadata::encode_reject(piece)),
                    };
                    if let Some(payload) = answer {
                        requests.push((
                            address.clone(),
                            PeerMessage::Extended { id, payload },
                        ));
                    }
                }
            }
        }
        // The swarm reads the messages of the peers.
        let mut finished: Vec<(u64, Vec<u8>)> = Vec::new();
        if torrent.swarm.is_some() {
            // The messages that arrived before the plan of the content
            // are read first: they carry the pieces that the peer has.
            let mut waiting = std::mem::take(&mut torrent.waiting);
            if let Some(swarm) = torrent.swarm.as_mut() {
                for (address, messages) in &mut waiting {
                    for message in messages.drain(..) {
                        if let Ok(replies) = swarm.apply(address, &message) {
                            requests
                                .extend(replies.into_iter().map(|reply| (address.clone(), reply)));
                        }
                    }
                }
                for (address, message) in &answers {
                    if matches!(message, PeerMessage::Extended { .. }) {
                        continue;
                    }
                    if let Ok(replies) = swarm.apply(address, message) {
                        requests
                            .extend(replies.into_iter().map(|reply| (address.clone(), reply)));
                    }
                }
                finished = swarm.take_finished_pieces();
            }
        } else {
            // The plan of the content is not known yet: the messages of
            // the peers are kept until it is.
            for (address, message) in &answers {
                if matches!(message, PeerMessage::Extended { .. }) {
                    continue;
                }
                let held = torrent
                    .waiting
                    .entry(address.clone())
                    .or_default();
                if held.len() < MAX_WAITING_MESSAGES {
                    held.push(message.clone());
                }
            }
        }
        // The pieces that are whole are written into the store.
        if !finished.is_empty() {
            let mut store = match torrent.store.as_ref() {
                Some(store) => store.clone(),
                None => return Ok(()),
            };
            for (index, data) in &finished {
                if store.write_piece(*index, data)? {
                    store.mark_completed(*index)?;
                }
            }
            // The content may be whole now: the tracker has to be told
            // that the client has it, and the tracker counts every
            // event `completed` as a new download.
            let mut whole = false;
            if let Some(swarm) = torrent.swarm.as_mut() {
                for (index, _) in &finished {
                    swarm.completed.insert(*index);
                }
                whole = swarm.is_complete();
            }
            if whole && !torrent.completed_announced {
                // The tracker is asked at the next round: the client
                // does not wait for the time that the tracker asked for,
                // because the tracker has to know that the client is a
                // seed.
                torrent.next_announce = 0;
            }
            torrent.store = Some(store);
            // The client tells the peers that it got the piece: a peer
            // that does not know it does not know that it may ask for it
            // from the client.
            for (index, _) in &finished {
                for connection in &mut torrent.connections {
                    connection.send(&PeerMessage::Have {
                        index: *index as u32,
                    })?;
                }
            }
        }
        // The client answers the requests of the peers: a client that
        // never shares its pieces is a client that the swarm loses.
        if config.seed {
            let wanted = match torrent.swarm.as_mut() {
                Some(swarm) => swarm.take_requests(),
                None => Vec::new(),
            };
            for (address, index, begin, length) in wanted {
                let block = match torrent.store.as_ref() {
                    Some(store) => match store.read_piece(index as u64) {
                        Ok(data) => {
                            let end = begin as usize + length as usize;
                            if end > data.len() {
                                continue;
                            }
                            data[begin as usize..end].to_vec()
                        }
                        Err(_) => continue,
                    },
                    None => continue,
                };
                // The client counts the bytes that it sends: the tracker
                // wants to know how much of the swarm the client carries.
                if let Some(swarm) = torrent.swarm.as_mut() {
                    swarm.uploaded += block.len() as u64;
                }
                requests.push((
                    address,
                    PeerMessage::Piece {
                        index,
                        begin,
                        block,
                    },
                ));
            }
        }
        // The client asks the peers for the blocks that it misses.
        if let Some(swarm) = torrent.swarm.as_mut() {
            let wanted = swarm.next_requests();
            for (address, index, begin, length) in wanted {
                requests.push((
                    address,
                    PeerMessage::Request {
                        index,
                        begin,
                        length,
                    },
                ));
            }
        }
        // The messages go to the peers.
        for (address, message) in requests {
            if let Some(connection) = torrent
                .connections
                .iter_mut()
                .find(|connection| connection.address.to_string() == address)
            {
                connection.send(&message)?;
            }
        }
        // The client asks a peer for the plan of a magnet link.  The
        // message carries the identifier that the client announced in
        // its extended handshake: the peer reads the identifier of the
        // client in the handshake of the client, and not the one that
        // the client reads in the handshake of the peer.
        if torrent.metainfo.is_none() {
            for connection in &mut torrent.connections {
                let address = connection.address.to_string();
                // The peer has to speak the extension protocol, and the
                // client has to have told it that it does.
                let known = torrent.metadata_extension.contains_key(&address);
                if known && connection.remote_supports_extensions() {
                    let next = torrent.collector.as_ref().and_then(|c| c.next_piece());
                    if let Some(piece) = next {
                        let payload = crate::bt::metadata::encode_request(piece);
                        connection.send(&PeerMessage::Extended {
                            id: peer::METADATA_EXTENSION_ID,
                            payload,
                        })?;
                    }
                }
            }
        }
        // The client looks for the peers.  The tracker is asked every
        // few ticks: a tracker that is asked too often refuses the
        // client, and a client that asks too rarely finds nobody.
        if torrent.next_announce > 0 {
            torrent.next_announce -= 1;
        } else {
            let trackers = torrent.trackers.clone();
            // The tracker wants to know how many bytes the client still
            // needs: a client that announces that it needs nothing is a
            // seed, and a tracker that is told otherwise counts the
            // client as a leecher that it never becomes.
            let (uploaded, downloaded) = match torrent.swarm.as_ref() {
                Some(swarm) => (swarm.uploaded, swarm.downloaded),
                None => (0, 0),
            };
            let numbers = tracker::Announce {
                uploaded,
                downloaded,
                left: torrent.bytes_left(),
                // The event and the identifier of the tracker are
                // chosen when the announcement is built: the event
                // depends on what the client knows, and the identifier
                // belongs to one tracker alone.
                event: tracker::AnnounceEvent::None,
                tracker_id: None,
            };
            // Whether the client has the whole content: the tracker is
            // told about it in the event of the announcement.
            let complete = torrent
                .swarm
                .as_ref()
                .map(|swarm| swarm.is_complete())
                .unwrap_or(false);
            let peers = self.announce(torrent, &trackers, info_hash, &numbers, complete);
            // The trackers say how often the client has to come back.
            // The client obeys the smallest number of seconds that they
            // asked for, and falls back on the number of the ticks of
            // the configuration when no tracker answered.
            //
            // The trackers also say how often the client must **not**
            // come back: a client that comes back too often is a client
            // that the tracker refuses, and a tracker that refuses the
            // client does not name any peer.  The client waits the
            // largest of the two numbers.
            let mut ticks = match torrent.announce_interval {
                Some(seconds) => ticks_of(seconds, config.tick_duration),
                None => config.announce_interval,
            };
            if let Some(seconds) = torrent.min_interval {
                ticks = ticks.max(ticks_of(seconds, config.tick_duration));
            }
            torrent.next_announce = ticks;
            // A tracker names the peers that it knows with every
            // announcement.  The client keeps every peer once: a list
            // that grows with every announcement is a list that no
            // client can hold for long.
            for peer in peers {
                if !torrent
                    .known_peers
                    .iter()
                    .any(|known| known.address == peer.address)
                {
                    torrent.known_peers.push(peer);
                }
            }
        }
        // The client connects to the peers that it does not know yet.
        if torrent.next_connect > 0 {
            torrent.next_connect -= 1;
        } else {
            torrent.next_connect = config.connect_interval;
            self.connect_peers(torrent, info_hash)?;
        }
        // The table of the distributed hash table is asked as well: a
        // torrent whose tracker is down is still found by the nodes that
        // announced the content.
        self.ask_the_table(info_hash, torrent)?;
        // The state of the torrent follows what happened.
        if torrent.metainfo.is_some() {
            let complete = torrent
                .swarm
                .as_ref()
                .map(|swarm| swarm.is_complete())
                .unwrap_or(false);
            torrent.state = if complete {
                TorrentState::Seeding
            } else {
                TorrentState::Downloading
            };
        }
        Ok(())
    }

    /// Ask the table of the distributed hash table for the peers.
    ///
    /// The answers of the table are read in every round, and the table
    /// is asked every few ticks: a client that asks too often is a
    /// client that nobody wants to answer.
    fn ask_the_table(&mut self, info_hash: [u8; 20], torrent: &mut Torrent) -> Result<()> {
        // A private torrent does not go to the table of the peers.
        if !uses_the_table(torrent) {
            return Ok(());
        }
        let config = self.config.clone();
        // The client of the table is taken out of the session for the
        // round: a socket that does not work is not put back.
        let mut dht = match self.dht.take() {
            Some(dht) => dht,
            None => return Ok(()),
        };
        // The answers that are there are read first.
        if let Err(error) = dht.poll() {
            // A socket of the table that does not work is not a reason
            // to stop the session: the client goes on with the trackers.
            torrent.error = Some(format!("the table of the peers is not reachable: {error}"));
            return Ok(());
        }
        if torrent.next_table > 0 {
            torrent.next_table -= 1;
        } else {
            torrent.next_table = config.table_interval;
            if let Err(error) = dht.get_peers(info_hash) {
                torrent.error = Some(format!("the table of the peers did not answer: {error}"));
            } else {
                // The client announces itself to the nodes that gave it
                // a token: a node that does not know the client cannot
                // send it to the other peers.
                let _ = dht.announce(info_hash);
            }
        }
        let peers = dht.take_peers(&info_hash);
        for peer in peers {
            // The peers of the table are the peers that the trackers
            // named as well: the client keeps every peer once.
            if !torrent
                .known_peers
                .iter()
                .any(|known| known.address == peer)
            {
                torrent.known_peers.push(tracker::Peer::new(peer));
            }
        }
        self.dht = Some(dht);
        Ok(())
    }

    /// Set the plan of a torrent and open its store.
    ///
    /// The torrent is given and not looked up: the torrent is out of the
    /// map of the session while the step runs, and a method that looks
    /// for it there does not find it.
    fn set_metainfo(
        &mut self,
        torrent: &mut Torrent,
        info_hash: [u8; 20],
        metainfo: Metainfo,
        info_bytes: Option<Vec<u8>>,
    ) -> Result<()> {
        let directory = self
            .config
            .data_dir
            .join(hex::encode(&info_hash[..]));
        let bytes = info_bytes.clone().unwrap_or_default();
        let store = PieceStore::open(&directory, &metainfo, &bytes)?;
        // The files of the content are there: a piece that is written
        // needs a file to be written into, and a file that is not there
        // makes the piece fail.
        store.create_files()?;
        let mut swarm = Swarm::new(metainfo.clone());
        // A client that does not share does not let a peer download from
        // it.
        swarm.set_sharing(self.config.seed);
        // The pieces that the store already has are not asked again.
        for index in 0..metainfo.piece_count() {
            if store.has(index) {
                swarm.completed.insert(index);
            }
        }
        // The content that is already whole was never downloaded by
        // this client: the event `completed` is not told for it.
        if swarm.is_complete() {
            torrent.completed_announced = true;
        }
        torrent.name = metainfo.name.clone();
        torrent.metainfo = Some(metainfo);
        torrent.info_bytes = info_bytes;
        torrent.store = Some(store);
        // The peers that are already connected are the peers of the
        // swarm: a client that loses them when the plan of a magnet
        // link arrives talks to nobody.
        for connection in &torrent.connections {
            swarm.add_peer(connection.address.to_string(), connection.peer_id);
        }
        torrent.swarm = Some(swarm);
        torrent.state = TorrentState::Downloading;
        Ok(())
    }

    /// Ask the trackers of a torrent for the peers.
    ///
    /// The trackers are used in the tiers of the protocol: the trackers
    /// of the tier that is in use are asked one after the other, and the
    /// next tier is used only when the trackers of the tier that is in
    /// use do not answer.  A tracker that answers with no peer is a
    /// tracker that works: the client stays in its tier.
    ///
    /// The trackers are given and not looked up: the torrent is out of
    /// the map of the session while the step runs, and a method that
    /// looks for it there does not find it.
    ///
    /// The number of seconds that the client has to wait before it
    /// announces itself again is the one that the trackers asked for.
    ///
    /// The event of the announcement is chosen here and not by the
    /// caller: a tier that does not know the client yet is told that
    /// the client starts, and the client says that it has the whole
    /// content only when it has it.
    fn announce(
        &mut self,
        torrent: &mut Torrent,
        trackers: &TrackerTiers,
        info_hash: [u8; 20],
        numbers: &tracker::Announce,
        complete: bool,
    ) -> Vec<tracker::Peer> {
        let tiers = trackers.tiers();
        if tiers.is_empty() {
            return Vec::new();
        }
        let mut peers = Vec::new();
        // The number of seconds that the trackers asked for: the
        // smallest one of them is the one that the client obeys.
        let mut interval: Option<u64> = None;
        let mut failure: Option<String> = None;
        // The size of the swarm and the warning of the trackers.
        let mut seeders = 0u64;
        let mut leechers = 0u64;
        let mut warning: Option<String> = None;
        // The smallest number of the seconds between two announcements:
        // the tracker says how often the client must not come back, and
        // the largest of those numbers is the one that the client
        // obeys.
        let mut min_interval: Option<u64> = None;
        let start = torrent.tier.min(tiers.len() - 1);
        for step in 0..tiers.len() {
            let index = (start + step) % tiers.len();
            // The first announcement says that the client starts; the
            // ones that follow say that the client is alive.  A tracker
            // that is told that the client starts again and again does
            // not know whether the client is a new one.  A tier that
            // does not know the client yet is told that it starts.
            //
            // The event `completed` is told once, at the moment that
            // the content becomes whole: a tracker counts every event
            // `completed` as a new download, and the statistics of the
            // swarm are wrong when the client tells it again.
            let event = if !torrent.announced || torrent.tier != index {
                tracker::AnnounceEvent::Started
            } else if complete && !torrent.completed_announced {
                tracker::AnnounceEvent::Completed
            } else {
                tracker::AnnounceEvent::None
            };
            let mut answered = false;
            for url in &tiers[index] {
                // The identifier that this tracker gave is sent back:
                // the tracker uses it to know that the client that
                // comes back is the client that was there before.
                let announce = tracker::Announce {
                    event,
                    tracker_id: torrent.tracker_ids.get(url).cloned(),
                    ..numbers.clone()
                };
                match self.announce_one(url, info_hash, &announce) {
                    Ok(answer) => {
                        answered = true;
                        peers.extend(answer.peers);
                        // A tracker that does not say when the client
                        // has to come back says nothing: the number of
                        // the configuration is used instead.
                        if answer.interval > 0 {
                            interval = Some(match interval {
                                Some(current) => current.min(answer.interval),
                                None => answer.interval,
                            });
                        }
                        // The smallest number of the seconds between
                        // two announcements: the largest of the numbers
                        // that the trackers asked for is the one that
                        // the client obeys.
                        if let Some(seconds) = answer.min_interval {
                            min_interval = Some(match min_interval {
                                Some(current) => current.max(seconds),
                                None => seconds,
                            });
                        }
                        // The identifier that the tracker gives is
                        // remembered: the client sends it back with the
                        // next announcement.
                        if let Some(id) = answer.tracker_id {
                            torrent.tracker_ids.insert(url.clone(), id);
                        }
                        // The trackers of the swarm all know how big it
                        // is: the numbers of the last one of them are
                        // the numbers that the user is shown.
                        seeders = answer.seeders;
                        leechers = answer.leechers;
                        // The warning of the tracker is shown to the
                        // user: a tracker that is not happy with the
                        // client says why.  The first warning is the
                        // one that is kept.
                        if warning.is_none() {
                            warning = answer.warning;
                        }
                    }
                    Err(reason) => {
                        // A tracker that does not answer does not keep
                        // the client from asking the other trackers.
                        // The reason of the first failure is the one
                        // that the user is shown.
                        if failure.is_none() {
                            failure = Some(reason.to_string());
                        }
                    }
                }
            }
            if answered {
                // The tier that answered is the tier that is in use, and
                // the client has announced itself to it.
                torrent.announced = true;
                torrent.tier = index;
                // The trackers know now that the client has the whole
                // content: the event is not told again.
                if event == tracker::AnnounceEvent::Completed {
                    torrent.completed_announced = true;
                }
                break;
            }
        }
        if let Some(reason) = failure {
            torrent.error = Some(reason);
        }
        // The smallest number of the seconds between two announcements
        // is kept with the torrent: the client does not come back
        // before the tracker says that it may.
        if let Some(seconds) = min_interval {
            torrent.min_interval = Some(seconds);
        }
        // The size of the swarm and the warning of the trackers are
        // shown to the user.
        torrent.seeders = seeders;
        torrent.leechers = leechers;
        torrent.warning = warning;
        // The number of the seconds that the client waits is kept with
        // the torrent: the client asks the trackers again when it is
        // time, and not before.
        if let Some(seconds) = interval {
            torrent.announce_interval = Some(seconds);
        }
        peers
    }

    /// Ask one tracker for the peers.
    ///
    /// The answer of the tracker carries the number of the seconds that
    /// the client has to wait before it announces itself again.
    fn announce_one(
        &mut self,
        url: &str,
        info_hash: [u8; 20],
        announce: &tracker::Announce,
    ) -> Result<Answer> {
        match tracker::kind_of(url) {
            Ok(TrackerKind::Udp) => self.announce_udp(url, info_hash, announce),
            Ok(TrackerKind::Http) => self.announce_http(url, info_hash, announce),
            Ok(TrackerKind::Https) => {
                // The client speaks plain HTTP.  A tracker that asks for
                // TLS is not asked with a plaintext that it cannot read:
                // the torrent carries the reason, so that the user
                // knows why this tracker is quiet.
                Err(Error::Protocol(format!(
                    "the tracker {url} asks for TLS, which the client does not speak yet"
                )))
            }
            Err(error) => Err(error),
        }
    }

    /// Ask an HTTP tracker for the peers.
    fn announce_http(
        &mut self,
        url: &str,
        info_hash: [u8; 20],
        announce: &tracker::Announce,
    ) -> Result<Answer> {
        let (kind, host, port, path) = transport::tracker_address(url)?;
        if kind != TrackerKind::Http {
            return Ok(Answer::empty());
        }
        let query = tracker::http_announce_query(
            &info_hash,
            &self.config.peer_id,
            self.config.port,
            true,
            announce,
        );
        let request = transport::http_request(&host, &path, &query);
        use std::io::Write;
        let mut stream = transport::connect_timeout(&host, port, transport::CONNECT_TIMEOUT)?;
        stream.set_read_timeout(Some(transport::READ_TIMEOUT))?;
        stream.write_all(&request)?;
        stream.flush()?;
        let answer = transport::read_to_end(&mut stream, transport::MAX_HTTP_ANSWER)?;
        let (status, body) = transport::parse_http_answer(&answer)?;
        if status != 200 {
            return Err(Error::Protocol(format!(
                "the tracker answered with the status {status}"
            )));
        }
        let answer = tracker::parse_http_answer(&body)?;
        Ok(Answer {
            peers: answer.peers,
            interval: answer.interval,
            seeders: answer.complete,
            leechers: answer.incomplete,
            warning: answer.warning,
            min_interval: answer.min_interval,
            tracker_id: answer.tracker_id,
        })
    }

    /// Ask a UDP tracker for the peers.
    fn announce_udp(
        &mut self,
        url: &str,
        info_hash: [u8; 20],
        announce: &tracker::Announce,
    ) -> Result<Answer> {
        use std::net::UdpSocket;
        let (kind, host, port, _) = transport::tracker_address(url)?;
        if kind != TrackerKind::Udp {
            return Ok(Answer::empty());
        }
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let address = transport::resolve_with_port(&host, port)?;
        socket.connect(address)?;
        let transaction = 0x5eed_0000u32;
        socket.send(&tracker::udp_connect_request(transaction))?;
        let mut buffer = [0u8; 2048];
        let read = socket.recv(&mut buffer)?;
        let connection_id = tracker::parse_udp_connect(&buffer[..read], transaction)?;
        let request = tracker::UdpRequest {
            connection_id,
            transaction_id: transaction,
            info_hash,
            peer_id: self.config.peer_id,
            uploaded: announce.uploaded,
            downloaded: announce.downloaded,
            left: announce.left,
            event: announce.event.into(),
            address: None,
            num_want: tracker::NUM_WANT,
            port: self.config.port,
        };
        socket.send(&tracker::udp_announce_request(&request))?;
        let read = socket.recv(&mut buffer)?;
        let answer = tracker::parse_udp_announce(&buffer[..read], transaction)?;
        Ok(Answer {
            peers: answer.peers,
            interval: u64::from(answer.interval),
            seeders: u64::from(answer.seeders),
            leechers: u64::from(answer.leechers),
            warning: None,
            // The tracker of the protocol without connection says
            // neither the smallest interval nor an identifier.
            min_interval: None,
            tracker_id: None,
        })
    }

    /// Open the connections to the peers that the client does not know.
    ///
    /// The torrent is given and not looked up: the torrent is out of the
    /// map of the session while the step runs, and a method that looks
    /// for it there does not find it.
    fn connect_peers(&mut self, torrent: &mut Torrent, info_hash: [u8; 20]) -> Result<()> {
        // The peers and the connections are taken out of the torrent
        // first: the connection borrows the session, and the torrent
        // cannot be borrowed at the same time.
        let peers = torrent.known_peers.clone();
        let mut known: Vec<String> = torrent
            .connections
            .iter()
            .map(|connection| connection.address.to_string())
            .collect();
        let mut opened = 0usize;
        for peer in peers {
            if known.iter().any(|address| *address == peer.address.to_string()) {
                continue;
            }
            // The client talks to a bounded number of peers: a client
            // that talks to every peer of a swarm of ten thousand peers
            // would spend all of its time on the handshakes.
            let connected = torrent.connections.len();
            if connected + opened >= crate::bt::swarm::MAX_PEERS {
                break;
            }
            let connection = match PeerConnection::open(
                peer.address,
                info_hash,
                self.config.peer_id,
            ) {
                Ok(connection) => connection,
                Err(_) => continue,
            };
            // The address of the peer is remembered right away: two
            // trackers that name the same peer must not open two
            // connections to it.
            known.push(peer.address.to_string());
            torrent.connections.push(connection);
            if let Some(swarm) = torrent.swarm.as_mut() {
                swarm.add_peer(peer.address.to_string(), peer.peer_id);
            }
            opened += 1;
        }
        Ok(())
    }
}

/// What one tracker answered.
///
/// The tracker names the peers of the swarm, it says how often the
/// client has to come back, it says how big the swarm is, and it may
/// warn the client about something.  The client keeps all of it: the
/// warning of the tracker is the only reason that the user gets when
/// the tracker is not happy with the client.
struct Answer {
    /// The peers that the tracker named.
    peers: Vec<tracker::Peer>,
    /// The number of the seconds that the client has to wait before it
    /// announces itself again.
    interval: u64,
    /// The number of the peers that have the whole content.
    seeders: u64,
    /// The number of the peers that have a part of the content.
    leechers: u64,
    /// The warning of the tracker, if it gave one.
    warning: Option<String>,
    /// The smallest number of the seconds between two announcements.
    min_interval: Option<u64>,
    /// The identifier that the tracker gave to the client.
    tracker_id: Option<String>,
}

impl Answer {
    /// The answer of a tracker that said nothing.
    fn empty() -> Answer {
        Answer {
            peers: Vec::new(),
            interval: 0,
            seeders: 0,
            leechers: 0,
            warning: None,
            min_interval: None,
            tracker_id: None,
        }
    }
}

/// The number of the bytes that a client announces when it does not
/// know the length of the content.
///
/// The client that asks for a magnet link does not know the length of
/// the content until the plan of the content arrives.  It tells the
/// tracker that it needs a byte of the content: a tracker that is told
/// that the client needs nothing counts it as a seed, and a seed is
/// not given the peers that it needs.
pub const UNKNOWN_LENGTH: u64 = 1;

/// Whether the client asks the table of the peers for this torrent.
///
/// A private torrent does not go to the table of the peers: the table
/// is a public network, and the identifier of a private torrent is not
/// for everybody (BEP 27).  A magnet link does go to the table: the
/// client does not know yet whether the content that it looks for is
/// private, and it stops when the plan of the content says that it is.
fn uses_the_table(torrent: &Torrent) -> bool {
    !torrent
        .metainfo
        .as_ref()
        .map(|metainfo| metainfo.is_private)
        .unwrap_or(false)
}

/// The number of the ticks that the client waits before it announces
/// itself again.
///
/// The trackers of the protocol ask the client to come back after a
/// number of seconds.  The session has no clock of its own: the caller
/// decides how often it calls [`Session::tick`], and the number of the
/// seconds is turned into a number of ticks with the time of a tick.
///
/// The number is never zero: a client that announces itself in the very
/// same tick asks the tracker as often as it ticks.
fn ticks_of(seconds: u64, tick: Duration) -> u32 {
    let millis = tick.as_millis().max(1) as u64;
    let wanted = seconds.saturating_mul(1000);
    let ticks = wanted.div_ceil(millis);
    ticks.clamp(1, u64::from(u32::MAX)) as u32
}

/// The bytes of the info dictionary of a document.
///
/// The identifier of the content is the hash of these bytes, and the
/// plan of the content is written again with them.
pub fn document_info_bytes(document: &[u8]) -> Option<Vec<u8>> {
    let value = crate::bt::bencode::decode(document).ok()?;
    let entries = value.as_dict()?;
    let info = entries
        .iter()
        .find(|entry| entry.has_key(b"info"))?;
    document.get(info.span.clone()).map(|bytes| bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bt::bencode::Value;
    use crate::bt::testkit::{document_with, Tracker};
    use std::io::{Read, Write};


    /// The bytes of the info dictionary of the sample.
    fn info_bytes() -> Vec<u8> {
        let mut info = Vec::new();
        info.push(b'd');
        info.extend_from_slice(b"6:lengthi64e");
        info.extend_from_slice(b"4:name1:a");
        info.extend_from_slice(b"12:piece lengthi64e");
        info.extend_from_slice(b"6:pieces20:");
        info.extend_from_slice(&[0u8; 20]);
        info.push(b'e');
        info
    }

    /// A document of a torrent of one file of 64 bytes.
    fn sample() -> Vec<u8> {
        let mut info = Vec::new();
        info.push(b'd');
        info.extend_from_slice(b"6:lengthi64e");
        info.extend_from_slice(b"4:name1:a");
        info.extend_from_slice(b"12:piece lengthi64e");
        info.extend_from_slice(b"6:pieces20:");
        info.extend_from_slice(&[0u8; 20]);
        info.push(b'e');
        let mut document = Vec::new();
        document.push(b'd');
        document.extend_from_slice(b"4:info");
        document.extend_from_slice(&info);
        document.push(b'e');
        document
    }


    #[test]
    fn two_clients_exchange_the_pieces_of_a_content() {
        // The content is two pieces of sixteen kilobytes.
        let piece_length = 16 * 1024u32;
        let first: Vec<u8> = (0..piece_length).map(|byte| byte as u8).collect();
        let second: Vec<u8> = (0..piece_length).map(|byte| (byte as u8).wrapping_add(7)).collect();
        // The tracker asks the clients to come back after two seconds:
        // the tests do not wait for half an hour.
        let tracker = Tracker::start_with_interval(2);
        let document = document_with(&tracker.announce(), &[first.clone(), second.clone()], piece_length);
        let hash = crate::bt::metainfo::parse(&document).unwrap().info_hash;

        // The seed has the content already: its files lie in its own
        // directory, and the client finds the pieces that are there.
        let seed_directory = std::env::temp_dir().join("blackbox-loopback-seed");
        let _ = std::fs::remove_dir_all(&seed_directory);
        let metainfo = crate::bt::metainfo::parse(&document).unwrap();
        let plan = document_info_bytes(&document).unwrap();
        let root = seed_directory.join(hex::encode(&hash[..]));
        let store = crate::bt::store::PieceStore::open(&root, &metainfo, &plan).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &first).unwrap());
        assert!(store.write_piece(1, &second).unwrap());

        let seed_config = SessionConfig {
            data_dir: seed_directory.clone(),
            seed: true,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut seed = Session::new(seed_config);
        seed.add_metainfo(&document).unwrap();

        // The client that downloads has nothing: it asks the tracker for
        // the peers and takes the pieces from the seed.
        let download_directory = std::env::temp_dir().join("blackbox-loopback-download");
        let _ = std::fs::remove_dir_all(&download_directory);
        let download_config = SessionConfig {
            data_dir: download_directory.clone(),
            seed: false,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut download = Session::new(download_config);
        download.add_metainfo(&document).unwrap();

        // The two clients talk to each other.
        let total = (first.len() + second.len()) as u64;
        for _ in 0..4000 {
            seed.tick();
            download.tick();
            let progress = download.progress(&hash).unwrap();
            if progress.downloaded >= total {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // The client has the whole content, and the file on the disk
        // holds exactly the bytes of the content.
        let progress = download.progress(&hash).unwrap();
        assert_eq!(
            progress.downloaded, total,
            "the client did not download the whole content: {:?}",
            progress
        );
        let path = download_directory
            .join(hex::encode(&hash[..]))
            .join("content.bin");
        let mut content = Vec::new();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        let mut wanted = first.clone();
        wanted.extend_from_slice(&second);
        assert_eq!(content, wanted, "the file on the disk is not the content");

        let _ = std::fs::remove_dir_all(&seed_directory);
        let _ = std::fs::remove_dir_all(&download_directory);
    }

    #[test]
    fn a_client_that_gets_a_magnet_link_takes_the_content_from_the_peer() {
        // The content is two pieces of sixteen kilobytes.
        let piece_length = 16 * 1024u32;
        let first: Vec<u8> = (0..piece_length).map(|byte| byte as u8).collect();
        let second: Vec<u8> = (0..piece_length).map(|byte| (byte as u8).wrapping_add(7)).collect();
        // The tracker asks the clients to come back after two seconds:
        // the tests do not wait for half an hour.
        let tracker = Tracker::start_with_interval(2);
        let document = document_with(&tracker.announce(), &[first.clone(), second.clone()], piece_length);
        let hash = crate::bt::metainfo::parse(&document).unwrap().info_hash;

        // The seed has the content and the plan of the content.
        let seed_directory = std::env::temp_dir().join("blackbox-magnet-seed");
        let _ = std::fs::remove_dir_all(&seed_directory);
        let metainfo = crate::bt::metainfo::parse(&document).unwrap();
        let plan = document_info_bytes(&document).unwrap();
        let root = seed_directory.join(hex::encode(&hash[..]));
        let store = crate::bt::store::PieceStore::open(&root, &metainfo, &plan).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &first).unwrap());
        assert!(store.write_piece(1, &second).unwrap());

        let seed_config = SessionConfig {
            data_dir: seed_directory.clone(),
            seed: true,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut seed = Session::new(seed_config);
        seed.add_metainfo(&document).unwrap();

        // The client that gets the magnet link knows the identifier of
        // the content and the tracker, and nothing else: the plan of the
        // content comes from the peer.
        let magnet = format!(
            "magnet:?xt=urn:btih:{}&tr={}",
            hex::encode(&hash[..]),
            tracker.announce()
        );
        let client_directory = std::env::temp_dir().join("blackbox-magnet-client");
        let _ = std::fs::remove_dir_all(&client_directory);
        let client_config = SessionConfig {
            data_dir: client_directory.clone(),
            seed: false,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut client = Session::new(client_config);
        client.add_magnet(&magnet).unwrap();

        // The client asks the tracker for the peers, asks the peer for
        // the plan of the content and takes the pieces from it.
        let total = (first.len() + second.len()) as u64;
        for _ in 0..4000 {
            seed.tick();
            client.tick();
            let progress = client.progress(&hash).unwrap();
            if progress.downloaded >= total {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // The client has the whole content, and the file on the disk
        // holds exactly the bytes of the content.
        let progress = client.progress(&hash).unwrap();
        let mut state = String::new();
        if let Some(torrent) = client.torrents.get(&hash) {
            if let Some(swarm) = torrent.swarm.as_ref() {
                for peer in swarm.peers() {
                    state.push_str(&format!(
                        "\n  peer {} has={:?} choking={} choked_by_peer={} interested={}",
                        peer.address,
                        peer.available.to_bytes(),
                        peer.choking,
                        peer.peer_choking,
                        peer.interested,
                    ));
                }
            }
        }
        assert_eq!(
            progress.downloaded, total,
            "the client did not download the whole content: {:?}{}",
            progress,
            state
        );
        let path = client_directory
            .join(hex::encode(&hash[..]))
            .join("content.bin");
        let mut content = Vec::new();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        let mut wanted = first.clone();
        wanted.extend_from_slice(&second);
        assert_eq!(content, wanted, "the file on the disk is not the content");

        let _ = std::fs::remove_dir_all(&seed_directory);
        let _ = std::fs::remove_dir_all(&client_directory);
    }

    #[test]
    fn a_magnet_link_is_added() {
        let mut session = Session::new(SessionConfig::default());
        let hash = session
            .add_magnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=udp://tracker.example:1337/announce")
            .unwrap();
        assert_eq!(session.len(), 1);
        let progress = session.progress(&hash).unwrap();
        assert_eq!(progress.state, TorrentState::Resolving);
        assert_eq!(progress.total_length, 0);
        // The same torrent is not added twice.
        assert!(session
            .add_magnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567")
            .is_err());
    }

    #[test]
    fn a_torrent_that_is_stepped_is_still_known() {
        // The step of a torrent takes it out of the map of the session:
        // a method that looks for it there does not find it, and the
        // tracker is never asked and the plan of a magnet link never
        // arrives.
        let mut session = Session::new(SessionConfig::default());
        let hash = session
            .add_magnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567")
            .unwrap();
        session.tick();
        // The torrent is still there after the step.
        assert_eq!(session.len(), 1);
        assert_eq!(session.progress(&hash).unwrap().state, TorrentState::Resolving);
    }

    #[test]
    fn the_plan_of_a_magnet_link_is_taken_over() {
        let bytes = info_bytes();
        let metainfo = crate::bt::metainfo::parse_info(&bytes).unwrap();
        let hash = hex::encode(&metainfo.info_hash[..]);
        let directory = std::env::temp_dir().join("blackbox-client-plan");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        let mut session = Session::new(config);
        let hash = session
            .add_magnet(&format!("magnet:?xt=urn:btih:{hash}"))
            .unwrap();
        // The plan of the content arrives from a peer.
        let mut torrent = session.torrents.remove(&hash).unwrap();
        session
            .set_metainfo(&mut torrent, hash, metainfo, Some(bytes))
            .unwrap();
        session.torrents.insert(hash, torrent);
        assert!(session.torrents.get(&hash).unwrap().metainfo.is_some());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_peer_that_opens_a_connection_keeps_its_identifier_and_is_told_about_the_extensions() {
        // The peer that opens the connection sends its handshake first:
        // the client answers it, puts the peer into the swarm of the
        // content that the peer named and tells it that the client
        // speaks the extension protocol.
        let directory = std::env::temp_dir().join("blackbox-client-accepted");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&sample()).unwrap();
        let port = session.port();
        let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        socket
            .write_all(
                &peer::Handshake::new(hash, [5u8; 20])
                    .with_extensions()
                    .encode(),
            )
            .unwrap();
        // The client reads the handshake of the peer in its rounds.
        for _ in 0..200 {
            session.tick();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // The peer is in the swarm of the content, with the identifier
        // of its own handshake.
        let torrent = session.torrents.get(&hash).unwrap();
        let swarm = torrent
            .swarm
            .as_ref()
            .expect("the torrent has a swarm");
        let peers: Vec<&crate::bt::swarm::SwarmPeer> = swarm.peers().collect();
        assert_eq!(
            peers.len(),
            1,
            "the peer that opened the connection is not in the swarm"
        );
        assert_eq!(
            peers[0].peer_id,
            Some([5u8; 20]),
            "the swarm does not hold the identifier of the peer"
        );
        // The client answered the handshake of the peer.
        let mut answer = [0u8; peer::HANDSHAKE_LEN];
        socket.read_exact(&mut answer).unwrap();
        let answer = peer::Handshake::decode(&answer).unwrap();
        assert_eq!(answer.info_hash, hash, "the client answered another content");
        // The client told the peer that it speaks the extension
        // protocol: the message is the length, the identifier of the
        // message of the extension protocol and the body of the
        // handshake.
        let mut header = [0u8; 4];
        socket.read_exact(&mut header).unwrap();
        let length = u32::from_be_bytes(header) as usize;
        assert!(length > 1);
        let mut frame = header.to_vec();
        let mut body = vec![0u8; length];
        socket.read_exact(&mut body).unwrap();
        frame.extend_from_slice(&body);
        // The message is read by the reader of the protocol: the client
        // has to send a message that the reader understands.
        let (message, _) = peer::decode(&frame)
            .expect("the message of the client is broken")
            .expect("the message of the client is not whole");
        match message {
            peer::PeerMessage::Extended { id, payload } => {
                assert_eq!(
                    id,
                    peer::EXTENDED_HANDSHAKE_ID,
                    "the client sent another message of the extension protocol"
                );
                let handshake = peer::parse_extended_handshake(&payload)
                    .expect("the extended handshake of the client is broken");
                assert_eq!(
                    handshake.extension("ut_metadata"),
                    Some(peer::METADATA_EXTENSION_ID),
                    "the client does not name the extension of the metadata"
                );
            }
            other => panic!("the client did not send the extended handshake: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_private_torrent_does_not_go_to_the_table_of_the_peers() {
        // The table of the peers is a public network: the identifier of
        // a private torrent does not go there (BEP 27).
        let mut session = Session::new(SessionConfig::default());
        let hash = session.add_metainfo(&sample()).unwrap();
        let torrent = session.torrents.get(&hash).unwrap();
        assert!(uses_the_table(torrent));
        // A torrent that says that it is private stays out of the table.
        let mut private = sample();
        // The key that says that the torrent is private stands before
        // the end of the plan of the content.
        let end = private.len() - 2;
        private.truncate(end);
        private.extend_from_slice(b"7:privatei1eee");
        let hash = session.add_metainfo(&private).unwrap();
        let torrent = session.torrents.get(&hash).unwrap();
        assert!(!uses_the_table(torrent));
    }

    #[test]
    fn a_document_is_added_and_its_plan_is_known() {
        let mut session = Session::new(SessionConfig::default());
        let hash = session.add_metainfo(&sample()).unwrap();
        let progress = session.progress(&hash).unwrap();
        assert_eq!(progress.name, "a");
        assert_eq!(progress.total_length, 64);
        assert_eq!(progress.piece_count, 1);
        assert_eq!(progress.state, TorrentState::Downloading);
    }

    #[test]
    fn a_torrent_is_paused_and_resumed() {
        let mut session = Session::new(SessionConfig::default());
        let hash = session.add_metainfo(&sample()).unwrap();
        session.pause(&hash).unwrap();
        assert_eq!(
            session.progress(&hash).unwrap().state,
            TorrentState::Paused
        );
        session.resume(&hash).unwrap();
        assert_eq!(
            session.progress(&hash).unwrap().state,
            TorrentState::Downloading
        );
        // A torrent that the session does not know is refused.
        assert!(session.pause(&[9u8; 20]).is_err());
    }

    #[test]
    fn a_torrent_is_removed() {
        let mut session = Session::new(SessionConfig::default());
        let hash = session.add_metainfo(&sample()).unwrap();
        session.remove(&hash).unwrap();
        assert!(session.is_empty());
        assert!(session.remove(&hash).is_err());
    }

    #[test]
    fn a_tracker_that_does_not_answer_lets_the_client_ask_the_next_tier() {
        // The trackers of a torrent are in tiers: the client asks the
        // trackers of the tier that is in use, and it asks the next tier
        // only when the trackers of that tier do not answer.  A client
        // that asks every tracker of every tier at once never fails
        // over, and a tracker that is down holds it back.
        let (first, second) = crate::bt::testkit::sample_content();
        let piece_length = crate::bt::testkit::SAMPLE_PIECE_LENGTH;
        let broken = Tracker::refusing();
        let working = Tracker::start_with_interval(2);
        let tiers = vec![vec![broken.announce()], vec![working.announce()]];
        let document = crate::bt::testkit::document_with_tiers(
            &tiers,
            &[first.clone(), second.clone()],
            piece_length,
        );
        let hash = crate::bt::metainfo::parse(&document).unwrap().info_hash;

        // The seed has the content already.
        let seed_directory = std::env::temp_dir().join("blackbox-tier-seed");
        crate::bt::testkit::seed_with_content(&seed_directory, &document, &first, &second);
        let seed_config = SessionConfig {
            data_dir: seed_directory.clone(),
            seed: true,
            dht: false,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut seed = Session::new(seed_config);
        seed.add_metainfo(&document).unwrap();

        // The client that downloads asks the tracker of the first tier,
        // and the tracker of the second tier after it.
        let download_directory = std::env::temp_dir().join("blackbox-tier-download");
        let _ = std::fs::remove_dir_all(&download_directory);
        let download_config = SessionConfig {
            data_dir: download_directory.clone(),
            seed: false,
            dht: false,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut download = Session::new(download_config);
        download.add_metainfo(&document).unwrap();

        let total = (first.len() + second.len()) as u64;
        for _ in 0..4000 {
            seed.tick();
            download.tick();
            let progress = download.progress(&hash).unwrap();
            if progress.downloaded >= total {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let progress = download.progress(&hash).unwrap();
        assert_eq!(
            progress.downloaded, total,
            "the client did not find the peer in the second tier: {:?}",
            progress
        );
        assert!(
            broken.announcements() > 0,
            "the tracker of the first tier was not asked"
        );
        assert!(
            working.announcements() > 0,
            "the tracker of the second tier was not asked"
        );
        let _ = std::fs::remove_dir_all(&seed_directory);
        let _ = std::fs::remove_dir_all(&download_directory);
    }

    #[test]
    fn a_paused_torrent_tells_the_trackers_that_the_client_is_gone() {
        // A tracker that is not told keeps the client in the swarm as a
        // peer that never answers: the peers that try to reach it wait
        // for a connection that never comes.
        let tracker = Tracker::start_with_interval(2);
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-paused-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        assert!(
            tracker.events().iter().any(|event| event == "started"),
            "the client did not announce itself: {:?}",
            tracker.events()
        );
        session.pause(&hash).unwrap();
        assert!(
            tracker.events().iter().any(|event| event == "stopped"),
            "the tracker was not told that the client is gone: {:?}",
            tracker.events()
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_tracker_that_does_not_answer_does_not_keep_the_others_from_being_told() {
        // The client tells every tracker that it is gone.  A tracker
        // that refuses the client does not keep the client from telling
        // the trackers that come after it.
        let broken = Tracker::refusing();
        let working = Tracker::start_with_interval(2);
        let tiers = vec![vec![broken.announce()], vec![working.announce()]];
        let (first, second) = crate::bt::testkit::sample_content();
        let document = crate::bt::testkit::document_with_tiers(
            &tiers,
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-stopped-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        session.pause(&hash).unwrap();
        assert!(
            working.events().iter().any(|event| event == "stopped"),
            "the tracker of the second tier was not told: {:?}",
            working.events()
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_client_comes_back_when_the_tracker_says_so() {
        // The tracker asks the client to come back after a number of
        // seconds.  A client that asks too often is a client that the
        // tracker refuses.
        let tracker = Tracker::start_with_interval(900);
        assert_eq!(tracker.interval(), 900);
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-interval-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        // One tick of the session lasts a second, therefore the nine
        // hundred seconds of the tracker are nine hundred ticks.
        config.tick_duration = Duration::from_secs(1);
        let mut session = Session::new(config);
        let _ = session.add_metainfo(&document).unwrap();
        session.tick();
        let announced = tracker.announcements();
        assert!(announced > 0, "the client did not announce itself");
        // The client does not come back before the tracker says so.
        for _ in 0..100 {
            session.tick();
        }
        assert_eq!(
            tracker.announcements(),
            announced,
            "the client announced itself too early"
        );
        // The client comes back when the interval has passed.
        for _ in 0..950 {
            session.tick();
        }
        assert!(
            tracker.announcements() > announced,
            "the client did not come back when the tracker said so"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_resumed_torrent_announces_itself_again() {
        // The tracker was told that the client is gone: the client has
        // to say that it starts again when the torrent is resumed.
        let tracker = Tracker::start_with_interval(2);
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-resumed-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        session.pause(&hash).unwrap();
        session.resume(&hash).unwrap();
        session.tick();
        let events = tracker.events();
        assert_eq!(
            events.iter().filter(|event| *event == "started").count(),
            2,
            "the client did not announce itself again: {events:?}"
        );
        assert_eq!(
            events.iter().filter(|event| *event == "stopped").count(),
            1,
            "the client did not tell the tracker that it is gone: {events:?}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_identifier_of_the_tracker_is_sent_back() {
        // The tracker gives the client an identifier, and the client
        // sends it back with the next announcement: the tracker uses it
        // to know that the client that comes back is the client that
        // was there before.
        let tracker = Tracker::with_tracker_id("abc-123");
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-tracker-id");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        // The first announcement carries no identifier: the client does
        // not know it before the tracker gives it.
        assert!(
            tracker.tracker_ids().is_empty(),
            "the client sent an identifier that it did not have"
        );
        // The client comes back, and the identifier travels with the
        // announcement.
        // The client comes back to the tracker right away: the test
        // does not wait for the time that the tracker asked for.
        session.torrents.get_mut(&hash).unwrap().next_announce = 0;
        session.tick();
        let ids = tracker.tracker_ids();
        assert_eq!(
            ids,
            vec!["abc-123".to_string()],
            "the identifier of the tracker was not sent back"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_client_does_not_come_back_before_the_tracker_says_it_may() {
        // The tracker says how often the client has to come back, and
        // it says how often the client must **not** come back: a client
        // that comes back too often is a client that the tracker
        // refuses.
        let tracker = Tracker::with_min_interval(60, 900);
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-min-interval");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        // One tick of the session lasts a second, therefore the nine
        // hundred seconds of the tracker are nine hundred ticks.
        config.tick_duration = Duration::from_secs(1);
        let mut session = Session::new(config);
        session.add_metainfo(&document).unwrap();
        session.tick();
        let announced = tracker.announcements();
        assert!(announced > 0, "the client did not announce itself");
        // The client does not come back before the tracker says that it
        // may, even though the interval alone would allow it sooner.
        for _ in 0..100 {
            session.tick();
        }
        assert_eq!(
            tracker.announcements(),
            announced,
            "the client came back before the tracker allowed it"
        );
        // The client comes back when the smallest interval has passed.
        for _ in 0..850 {
            session.tick();
        }
        assert!(
            tracker.announcements() > announced,
            "the client did not come back when the tracker allowed it"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_client_that_does_not_know_the_length_of_the_content_is_not_a_seed() {
        // A client that asks for a magnet link does not know the
        // length of the content until the plan of the content arrives.
        // A tracker that is told that the client needs nothing counts
        // it as a seed, and a seed is not given the peers that it needs
        // to ask for the plan of the content.
        let tracker = Tracker::start();
        let directory = std::env::temp_dir().join("blackbox-magnet-left");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let magnet = format!(
            "magnet:?xt=urn:btih:{}&tr={}&xl=1048576",
            "0123456789abcdef0123456789abcdef01234567",
            tracker.announce()
        );
        session.add_magnet(&magnet).unwrap();
        session.tick();
        // The client says that it needs the content: the tracker must
        // not count it as a seed.
        let left = tracker.lefts().first().copied().unwrap_or(0);
        assert!(
            left > 0,
            "the client told the tracker that it needs nothing: {left}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_event_of_the_completion_is_told_once() {
        // The tracker counts every event `completed` as a new download.
        // A client that tells it again with every announcement makes
        // the statistics of the swarm wrong.
        let piece_length = 16 * 1024u32;
        let first: Vec<u8> = (0..piece_length).map(|byte| byte as u8).collect();
        let second: Vec<u8> = (0..piece_length).map(|byte| (byte as u8).wrapping_add(7)).collect();
        // The tracker asks the clients to come back after two seconds:
        // the tests do not wait for half an hour.
        let tracker = Tracker::start_with_interval(2);
        let document = document_with(&tracker.announce(), &[first.clone(), second.clone()], piece_length);
        let hash = crate::bt::metainfo::parse(&document).unwrap().info_hash;

        // The seed has the content already.
        let seed_directory = std::env::temp_dir().join("blackbox-completed-seed");
        let _ = std::fs::remove_dir_all(&seed_directory);
        let metainfo = crate::bt::metainfo::parse(&document).unwrap();
        let plan = document_info_bytes(&document).unwrap();
        let root = seed_directory.join(hex::encode(&hash[..]));
        let store = crate::bt::store::PieceStore::open(&root, &metainfo, &plan).unwrap();
        store.create_files().unwrap();
        assert!(store.write_piece(0, &first).unwrap());
        assert!(store.write_piece(1, &second).unwrap());
        let seed_config = SessionConfig {
            data_dir: seed_directory.clone(),
            seed: true,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut seed = Session::new(seed_config);
        seed.add_metainfo(&document).unwrap();

        // The client that downloads has nothing.
        let download_directory = std::env::temp_dir().join("blackbox-completed-download");
        let _ = std::fs::remove_dir_all(&download_directory);
        let download_config = SessionConfig {
            data_dir: download_directory.clone(),
            seed: false,
            dht: false,
            announce_interval: 2,
            connect_interval: 1,
            ..SessionConfig::default()
        };
        let mut download = Session::new(download_config);
        download.add_metainfo(&document).unwrap();

        // The two clients talk to each other.
        let total = (first.len() + second.len()) as u64;
        for _ in 0..4000 {
            seed.tick();
            download.tick();
            let progress = download.progress(&hash).unwrap();
            if progress.downloaded >= total {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let progress = download.progress(&hash).unwrap();
        assert_eq!(
            progress.downloaded, total,
            "the client did not download the whole content: {progress:?}"
        );

        // The client tells the tracker that it has the content, and it
        // tells it once: the tracker counts every event `completed` as
        // a new download.
        let events = tracker.events();
        let completions = events
            .iter()
            .filter(|event| *event == "completed")
            .count();
        assert_eq!(
            completions, 1,
            "the event of the completion was not told once: {events:?}"
        );

        // The client comes back many times, and the event is not told
        // again.
        for _ in 0..40 {
            seed.tick();
            download.tick();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let events = tracker.events();
        let completions = events
            .iter()
            .filter(|event| *event == "completed")
            .count();
        assert_eq!(
            completions, 1,
            "the event of the completion was told again: {events:?}"
        );

        let _ = std::fs::remove_dir_all(&seed_directory);
        let _ = std::fs::remove_dir_all(&download_directory);
    }

    #[test]
    fn the_warning_of_the_tracker_and_the_size_of_the_swarm_are_kept() {
        // A tracker that is not happy with the client says why, and the
        // client has to show it to the user: the client finds nobody
        // and does not know why.
        let tracker = Tracker::warning("the swarm is closing", 7, 5);
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-warning-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        let progress = session.progress(&hash).unwrap();
        assert_eq!(
            progress.warning.as_deref(),
            Some("the swarm is closing"),
            "the warning of the tracker was lost"
        );
        // The size of the swarm is what the tracker says about it.
        assert_eq!(progress.seeders, 7, "the number of the seeders was lost");
        assert_eq!(progress.leechers, 5, "the number of the leechers was lost");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_tracker_that_says_nothing_leaves_the_swarm_empty() {
        // A tracker that names no size of the swarm leaves the numbers
        // at zero: the client does not make them up.
        let tracker = Tracker::start();
        let (first, second) = crate::bt::testkit::sample_content();
        let document = document_with(
            &tracker.announce(),
            &[first, second],
            crate::bt::testkit::SAMPLE_PIECE_LENGTH,
        );
        let directory = std::env::temp_dir().join("blackbox-quiet-tracker");
        let _ = std::fs::remove_dir_all(&directory);
        let mut config = SessionConfig::default();
        config.data_dir = directory.clone();
        config.dht = false;
        let mut session = Session::new(config);
        let hash = session.add_metainfo(&document).unwrap();
        session.tick();
        let progress = session.progress(&hash).unwrap();
        assert!(progress.warning.is_none(), "the tracker gave no warning");
        assert_eq!(progress.seeders, 0);
        assert_eq!(progress.leechers, 0);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_bytes_of_the_info_dictionary_are_found() {
        let document = sample();
        let bytes = document_info_bytes(&document).unwrap();
        assert_eq!(bytes, b"d6:lengthi64e4:name1:a12:piece lengthi64e6:pieces20:\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00e");
        // A document without an info dictionary has none.
        assert!(document_info_bytes(b"d1:xe").is_none());
        let _ = Value::Int(0);
    }
}

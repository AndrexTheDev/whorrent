//! The engine ties the four layers together.
//!
//! * layer 1 - [`crate::discovery`] resolves a keyword into a content id
//!   without telling the index operator what was searched,
//! * layer 2 - [`crate::node`] delivers the descriptor and the chunks over a
//!   compiled private route,
//! * layer 3 - [`crate::storage`] keeps every received byte XOR blinded,
//! * layer 4 - the transport pads all frames and adds mid latency jitter.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::discovery::{
    DiscoveryClient, DiscoveryMode, IndexSlot, OverlayShard, SearchHit, ShardDb, ShardHandler,
};
use crate::error::{Error, Result};
use crate::net::{Net, SimNetwork};
use crate::node::{Message, Node, NodeConfig, RequestHandler, RequestPayload, ResponsePayload};
use crate::storage::{BlindedStore, ChunkEntry, ForensicsReport, StoreStats, StoredTorrent};
use crate::torrent::{Magnet, TorrentDescriptor};
use crate::transport::{
    CompiledRoute, LatencyPolicy, NodeId, NodeInfo, PaddingPolicy, PrivateRoute,
};

/// Privacy level of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyLevel {
    /// Fast: no padding, no jitter, one hop.
    ///
    /// This is the weakest level of the privacy of the overlay.  The
    /// name says what it costs: the client is fast and the first hop of
    /// the route sees more than it does with the other levels.
    Fast,
    /// Balanced: padding, jitter and three hops.
    Balanced,
    /// Paranoid: padding, jitter and five hops.
    Paranoid,
}

impl PrivacyLevel {
    /// Parse a level from its textual representation.
    pub fn parse(text: &str) -> PrivacyLevel {
        match text.trim().to_lowercase().as_str() {
            "fast" => PrivacyLevel::Fast,
            "paranoid" => PrivacyLevel::Paranoid,
            _ => PrivacyLevel::Balanced,
        }
    }

    /// Textual representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            PrivacyLevel::Fast => "fast",
            PrivacyLevel::Balanced => "balanced",
            PrivacyLevel::Paranoid => "paranoid",
        }
    }

    /// Number of safety hops.
    pub fn safety_hops(&self) -> usize {
        match self {
            PrivacyLevel::Fast => 1,
            PrivacyLevel::Balanced => 2,
            PrivacyLevel::Paranoid => 3,
        }
    }

    /// Number of private hops.
    pub fn private_hops(&self) -> usize {
        match self {
            PrivacyLevel::Fast => 1,
            PrivacyLevel::Balanced => 1,
            PrivacyLevel::Paranoid => 2,
        }
    }

    /// Whether frames are padded.
    pub fn padding(&self) -> bool {
        !matches!(self, PrivacyLevel::Fast)
    }

    /// Whether mid latency shaping is active.
    pub fn mid_latency(&self) -> bool {
        !matches!(self, PrivacyLevel::Fast)
    }
}

/// Configuration of the engine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Directory of the blinded store.
    pub data_dir: String,
    /// Privacy level.
    pub privacy: PrivacyLevel,
    /// Frame size used for padding.
    pub frame_size: usize,
    /// Messages per second of the mid latency shaping.
    pub jitter_rate: f64,
    /// Discovery mode.
    ///
    /// There is one mode: the split PIR over two independent shards.  The
    /// field is not a setting of the client, it names the protocol that
    /// the client speaks.  A configuration that asks for another mode is
    /// refused, because a single operator would learn the hash of the
    /// keyword that is searched for.
    pub discovery_mode: DiscoveryMode,
    /// Number of index shards (at least two for the split PIR).
    pub index_shards: usize,
    /// Seed of the deterministic generator.
    pub seed: u64,
    /// Whether the in process overlay (directory + seeder) is started.
    ///
    /// The engine needs its overlay: the directory answers the blind
    /// queries and the seeder serves the chunks.  A client that connects
    /// to a directory that runs somewhere else is not implemented yet, so
    /// a configuration that asks for an engine without an overlay is
    /// refused with a reason instead of starting an engine that cannot
    /// work.
    pub overlay: bool,
    /// Number of nodes in the overlay.
    pub overlay_nodes: usize,
    /// The number of frames that one session of cover traffic carries.
    ///
    /// The frames of a tunnel are padded to a fixed size, but their
    /// *number* still described a transfer: every batch of chunks was one
    /// message.  A session of cover traffic is a level of frames: the client
    /// fills the session up to this number after the transfer that it wants
    /// to hide, so the frames of one session say how much traffic the client
    /// chose to look like, not how many chunks it moved.
    ///
    /// Zero is the default of this version: a node that was not asked for
    /// cover traffic sends none, and the count of its frames follows its
    /// transfer.  A value of one is refused: it would make every message a
    /// session of its own, and the count would follow the transfer again.
    /// The level is capped as well - at most [`MAX_COVER_FRAMES`] are
    /// allowed - because every cover frame is a real packet over a real
    /// route.  A configuration document that does not name the field gets
    /// the default, so an older document still starts.
    #[serde(default)]
    pub cover_frames: usize,
    /// Whether the engine runs its own background workers.
    ///
    /// The browser build of the core (`wasm32-unknown-unknown`) cannot spawn
    /// threads, there the caller drives the engine with [`Engine::tick`].
    pub background_threads: bool,
    /// The overlay of another engine that this engine joins.
    ///
    /// An engine normally builds its own overlay: a directory, the nodes of
    /// the index shards and a seeder of the demonstration.  Two engines that
    /// were built that way share nothing - each of them has its own
    /// directory and its own shards - so a client of the second one cannot
    /// reach an announcement that the first one took.
    ///
    /// A client that joins the overlay of another engine is a node of *that*
    /// overlay: it gets the directory, the routes of the shards and a client
    /// node of its own, and it reaches the contents that the overlay serves
    /// the way every other client does - over the private route of the
    /// provider.  This is the shape of the demonstration, where the client
    /// and the seeder of the catalogue are two nodes of one overlay.
    ///
    /// The field is not serialised: an overlay is a handle of the process
    /// and not a setting of a file.  A document therefore never names an
    /// overlay, and a caller that wants a second client builds it with
    /// [`Engine::join`].
    #[serde(skip)]
    pub join: Option<OverlayHandle>,
}

impl From<&OverlayFacts> for OverlayHandle {
    fn from(facts: &OverlayFacts) -> Self {
        OverlayHandle {
            network: facts.network.clone(),
            directory: facts.directory.clone(),
            shards: facts.shards.clone(),
            shard_routes: facts.shard_routes.clone(),
            known_nodes: facts.known_nodes.clone(),
            nodes: facts.nodes.clone(),
            joined: facts.joined.clone(),
        }
    }
}

/// The handle of an overlay, for an engine that joins it.
///
/// The engine that builds an overlay owns its directory, its index shards and
/// the routes over which they are reached.  A second engine that wants to
/// download what the first one serves has to be a node of the same overlay
/// with the same shape; [`Engine::overlay_handle`] hands that out and
/// [`Engine::join`] takes it.  It carries the network of the overlay, the
/// identity of the directory, the shards with their identities and the ids
/// of their private routes; it holds no store, no key and no content.  The
/// handle names the overlay of a running process and it is not a setting,
/// it is skipped when a configuration is written or read as a document.
#[derive(Clone)]
pub struct OverlayHandle {
    /// The network that carries the packets of the overlay.
    network: crate::net::SimNetwork,
    /// The directory of the overlay.
    directory: crate::transport::NodeInfo,
    /// The nodes of the index shards.
    shards: Vec<crate::transport::NodeInfo>,
    /// The route of every shard, in the order of [`OverlayHandle::shards`].
    shard_routes: Vec<[u8; 32]>,
    /// Every node a joining client has to know: the directory, the shards
    /// and the nodes that relay for them.
    known_nodes: Vec<crate::transport::NodeInfo>,
    /// The nodes of the overlay, for the pump of a client without threads.
    ///
    /// The simulated network is a queue per node, and a packet leaves the
    /// queue only when somebody polls the node.  A joining client without a
    /// thread of its own has nobody else to move those packets, so its pump
    /// moves them; with a thread the engine that built the overlay does.
    nodes: Vec<Arc<Node>>,
    /// The clients that joined the overlay after it was built.
    ///
    /// The list is the one of the overlay itself and not the one of this
    /// handle: a client that joined is moved by the engine that built the
    /// overlay as well, so that it answers the peers of the overlay and not
    /// only the peers of its own engine.
    joined: Arc<Mutex<Vec<Arc<Node>>>>,
}

/// What an engine knows about the overlay it lives in.
///
/// The facts are read when the engine is built and never change: the
/// directory, the shards and their routes are the shape of the overlay.
struct OverlayFacts {
    network: crate::net::SimNetwork,
    /// The nodes of the overlay (the ones that its engine built).
    nodes: Vec<Arc<Node>>,
    /// The nodes of the clients that joined the overlay.
    ///
    /// The simulated network is a queue per node, and a packet leaves a
    /// queue only when somebody polls the node.  A client that joined has
    /// nobody else to move it, so the engine that built the overlay moves it
    /// as well: a client answers another client, and the answer of a peer
    /// that nobody polls never arrives.
    joined: Arc<Mutex<Vec<Arc<Node>>>>,
    directory: crate::transport::NodeInfo,
    shards: Vec<crate::transport::NodeInfo>,
    shard_routes: Vec<[u8; 32]>,
    known_nodes: Vec<crate::transport::NodeInfo>,
}

impl std::fmt::Debug for OverlayHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OverlayHandle")
            .field("directory", &self.directory.node_id)
            .field("shards", &self.shards.len())
            .field("known_nodes", &self.known_nodes.len())
            .finish()
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            data_dir: "blackbox-data".to_string(),
            privacy: PrivacyLevel::Balanced,
            frame_size: crate::transport::DEFAULT_FRAME_SIZE,
            jitter_rate: 6.0,
            discovery_mode: DiscoveryMode::SplitPir,
            index_shards: 2,
            seed: 0xC0FFEE,
            overlay: true,
            // The overlay needs one node more than the route uses: the
            // directory is never a relay, so a reply path needs a spare
            // node to be sent over.
            overlay_nodes: 8,
            // The demonstration does not ask for cover traffic: the self
            // test measures the mechanism, and a device pays for every
            // cover frame in traffic and in battery.  An operator who wants
            // it sets it.
            cover_frames: 0,
            background_threads: true,
            join: None,
        }
    }
}

/// Smallest frame size the engine accepts.
///
/// A frame carries a header of eight bytes and a fragment header of
/// sixteen bytes, so a frame that is smaller than that cannot hold a
/// fragment at all.
pub const MIN_FRAME_SIZE: usize = 64;
/// Smallest frame size the engine accepts for the way that it asks.
///
/// A request of this client carries a reply box, and a box travels as a
/// JSON document: the compact format has no room for one.  A frame that is
/// smaller than that document cannot carry a request at all, so the
/// configuration is refused with the reason instead of starting an engine
/// whose every request fails at the first frame.
///
/// The bound is a little above the 1 KiB that the first configuration of
/// the demonstration used, which is also the frame size of the tests: the
/// point is that a client which cannot ask is told so.
pub const MIN_CONCEALED_FRAME_SIZE: usize = 1024;
/// Largest frame size the engine accepts.
///
/// Every frame of a tunnel is padded to this size, so a large frame size
/// costs one allocation of that size per frame.
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;
/// Largest number of nodes the in process overlay may have.
pub const MAX_OVERLAY_NODES: usize = 64;
/// Largest number of cover frames that one session may carry.
///
/// The level of a session is a trade: every cover frame is a real packet
/// over a real route, and a session that is much wider than a transfer hides
/// nothing that the traffic did not already show.  The cap keeps a
/// configuration from turning the client into a packet generator.
pub const MAX_COVER_FRAMES: usize = 512;

/// The level of cover traffic that the engine recommends to an operator.
///
/// A round of the transfer asks for one batch of at most
/// [`crate::node::MAX_CHUNK_BATCH`] chunks plus its answer, and a request
/// has a frame of its own.  A session that is that wide therefore covers a
/// whole round of any size: the count of the frames of a session says how
/// much traffic the client chose to look like, and not how many chunks the
/// round moved.
///
/// The number is a recommendation and not the default.  Cover traffic costs
/// traffic and battery on a device, the operator makes that trade - but an
/// operator who wants the trade should not have to derive the number from
/// the protocol, and a surface that offers the setting shows this one.
pub const RECOMMENDED_COVER_FRAMES: usize =
    crate::node::MAX_CHUNK_BATCH + crate::node::CHUNK_ROUND_MARGIN;
/// Largest number of index shards a configuration may ask for.
pub const MAX_INDEX_SHARDS: usize = 32;
/// The time that the offer of a seed waits for the directory during a start.
///
/// The nodes of the overlay are moved by the caller: in the build of an
/// engine and in the browser the caller is the one that is waiting for the
/// answer, so a request of the start cannot use the timeout of a request of
/// an ordinary round.  An offer that is not answered in this time is
/// repeated by the first round of the transfer.
pub const OFFER_TIMEOUT: Duration = Duration::from_millis(500);
/// The number of attempts that fail in a row before a transfer is failed.
///
/// Every attempt waits for the timeout of the request, so three of them
/// are already more than half a minute of a transfer that makes no
/// progress at all.
pub const MAX_TRANSFER_FAILURES: u32 = 3;
/// Number of the search results that the engine keeps.
///
/// The cache holds the provider of every content that was found, so that
/// a magnet link without a provider can be resolved.  The number of the
/// entries is bounded: a client that searches a million keywords must not
/// fill the memory of the process with the answers.
pub const MAX_SEARCH_CACHE: usize = 256;
/// The time that the worker of the engine waits between two rounds.
///
/// The worker moves the transfers of the private overlay.  It has no
/// clock of its own: it counts its rounds, and it needs to know how
/// long a round lasts to turn the number of the seconds that a peer
/// asked for into a number of rounds.
pub const WORKER_PERIOD: Duration = Duration::from_millis(25);

impl EngineConfig {
    /// A configuration with a random seed.
    ///
    /// The seed drives the blind queries of the discovery plane and the
    /// choice of the reply paths.  A **fixed** seed is a privacy problem: an
    /// operator that knows it can recognise a query and link it to the
    /// queries before it, and the operator of a relay can place itself on
    /// the reply path of the client and thereby learn who talks to whom.
    /// The default configuration of a real client therefore uses a random
    /// seed; the deterministic one stays available for the tests and for
    /// reproducible demonstrations.
    ///
    /// The seed is drawn from the entropy of the system.  A system that
    /// cannot give it refuses the configuration: a fixed seed is a seed
    /// that everybody knows, and a client that cannot be private has to
    /// say so instead of pretending that it is.
    pub fn randomised() -> Result<Self> {
        Ok(EngineConfig {
            seed: random_seed()?,
            ..EngineConfig::default()
        })
    }

    /// Check the configuration.
    ///
    /// The numbers of the configuration decide how much memory the engine
    /// reserves: every frame is padded to the frame size and every node of
    /// the overlay carries its own keys and its own queues.  A
    /// configuration that asks for more than the engine can honour is
    /// refused with a reason instead of emptying the memory of the process.
    pub fn validate(&self) -> Result<()> {
        if self.frame_size < MIN_FRAME_SIZE {
            return Err(Error::InvalidArgument(format!(
                "the frame size is {}, at least {MIN_FRAME_SIZE} bytes are needed",
                self.frame_size
            )));
        }
        // The frames of this client carry a request with a reply box, and a
        // box travels as a JSON document: the compact format has no room for
        // one.  A frame that is smaller than that document cannot carry a
        // request at all, and a client whose every request dies in the first
        // frame is not a client.  The configuration is refused with the
        // reason, not at the first transfer.
        if self.frame_size < MIN_CONCEALED_FRAME_SIZE {
            return Err(Error::InvalidArgument(format!(
                "the frame size is {}, at least {MIN_CONCEALED_FRAME_SIZE} bytes are needed for a request that carries a reply box",
                self.frame_size
            )));
        }
        if self.frame_size > MAX_FRAME_SIZE {
            return Err(Error::InvalidArgument(format!(
                "the frame size is {}, at most {MAX_FRAME_SIZE} bytes are allowed",
                self.frame_size
            )));
        }
        if self.overlay_nodes > MAX_OVERLAY_NODES {
            return Err(Error::InvalidArgument(format!(
                "the overlay has {} nodes, at most {MAX_OVERLAY_NODES} are allowed",
                self.overlay_nodes
            )));
        }
        if self.index_shards > MAX_INDEX_SHARDS {
            return Err(Error::InvalidArgument(format!(
                "the configuration asks for {} index shards, at most {MAX_INDEX_SHARDS} are allowed",
                self.index_shards
            )));
        }
        // The split PIR is only private with two independent operators: one
        // operator sees the whole query.  A configuration that asks for
        // fewer shards is refused with a reason instead of being raised
        // in silence, so that a client does not believe it has the
        // privacy it configured.
        if self.index_shards < 2 {
            return Err(Error::InvalidArgument(format!(
                "the configuration asks for {} index shards, the split PIR needs two independent \
                 operators",
                self.index_shards
            )));
        }
        // Every index shard needs a node of the overlay of its own: the
        // blind query travels through the overlay, so a shard that was
        // reached directly would see the address of the client.  The
        // directory, the seeder and the client are nodes of the overlay
        // as well.
        if self.cover_frames == 1 {
            return Err(Error::InvalidArgument(
                "a session of one cover frame makes every message a session of its own, \
                 the count would follow the transfer: leave it at zero or ask for at least two"
                    .into(),
            ));
        }
        if self.cover_frames > MAX_COVER_FRAMES {
            return Err(Error::InvalidArgument(format!(
                "the configuration asks for {} cover frames per session, at most \
                 {MAX_COVER_FRAMES} are allowed",
                self.cover_frames
            )));
        }
        if self.overlay_nodes < self.index_shards + 3 {
            return Err(Error::InvalidArgument(format!(
                "the overlay has {} nodes, the {} index shards need {} nodes of their own",
                self.overlay_nodes,
                self.index_shards,
                self.index_shards + 3
            )));
        }
        if !self.jitter_rate.is_finite() || self.jitter_rate < 0.0 {
            return Err(Error::InvalidArgument(
                "the number of messages per second has to be a finite number".into(),
            ));
        }
        if !self.overlay {
            return Err(Error::InvalidArgument(
                "the engine needs its in process overlay: a client that connects to an external \
                 directory is not implemented yet"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// The answer of a provider, read for what it means to a transfer.
///
/// The wire format allows a peer to answer with a message that the client
/// did not ask for.  Such an answer is not progress: a transfer that
/// counted it would wait for the provider for the whole lifetime of the
/// client without ever telling anybody that it is stuck.
#[derive(Debug)]
enum ProviderAnswer {
    /// The chunks that the provider sent.
    Chunks(Vec<(u64, Zeroizing<Vec<u8>>)>),
    /// The provider refused and said why.
    Refused(String),
    /// The provider answered something the client did not ask for.
    Unexpected,
}

impl ProviderAnswer {
    /// Read the answer of a provider.
    fn read(message: Message) -> Self {
        match message {
            // The answer of a batch carries every chunk that the provider
            // was able to serve.  A provider of the first protocol version
            // answers with the single chunk that was asked for.
            Message::Response {
                payload: ResponsePayload::Chunk { index, data },
                ..
            } => ProviderAnswer::Chunks(vec![(index, Zeroizing::new(data))]),
            Message::Response {
                payload: ResponsePayload::Chunks { chunks },
                ..
            } => ProviderAnswer::Chunks(
                chunks
                    .into_iter()
                    .map(|chunk| (chunk.index, Zeroizing::new(chunk.data)))
                    .collect(),
            ),
            Message::Error { message, .. } => ProviderAnswer::Refused(message),
            // Everything else is an answer that the client did not ask
            // for: a request, a route, a node list, a descriptor or an
            // acknowledgement.  None of them is a chunk.
            Message::Request { .. } => ProviderAnswer::Unexpected,
            Message::Response { .. } => ProviderAnswer::Unexpected,
            // A letter is written by a peer and left in a box, never
            // received as the answer of a request of this client.
            Message::Letter { .. } => ProviderAnswer::Unexpected,
        }
    }
}

/// A random seed for the engine.
///
/// The seed drives the blind queries of the discovery plane and the choice
/// of the reply paths.  A seed that is known would let an operator link the
/// queries of two runs to each other.
///
/// The seed comes from the entropy of the system and there is **no
/// fallback**: a fixed seed is a seed that everybody knows.  A client that
/// cannot draw a random one is not private, and it is told so instead of
/// running with a seed that an operator could recognise.
pub fn random_seed() -> Result<u64> {
    random_seed_from(crate::crypto::fill_random)
}

/// Draw a seed from a source of entropy.
///
/// The source is a parameter so that the behaviour of the engine without
/// entropy can be tested: a client that cannot draw a seed has to refuse
/// to start, and it must not fall back to a fixed one.
fn random_seed_from(source: impl Fn(&mut [u8]) -> Result<()>) -> Result<u64> {
    let mut bytes = [0u8; 8];
    source(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// State of a torrent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentStateKind {
    /// Metadata is being fetched.
    Resolving,
    /// Chunks are being transferred.
    Downloading,
    /// All chunks are available.
    Seeding,
    /// The transfer was paused by the user.
    Paused,
    /// The transfer failed.
    Failed,
}

/// What a publication produced.
///
/// The magnet link is the answer: it carries the content id, the secret
/// that opens the plan, the route of the provider and the identifier of the
/// descriptor, so it is everything a client needs to download the content.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishOutcome {
    /// The magnet link of the published content.
    pub magnet_uri: String,
    /// The content id of the plan.
    #[serde(with = "crate::crypto::digest")]
    pub content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    /// The identifier of the sealed descriptor.  It is 16 bytes, so it is
    /// not a SHA3-512 digest and it is serialised as a plain array.
    pub descriptor_id: [u8; 16],
    /// The size of the content in bytes.
    pub size: u64,
    /// The number of chunks of the content.
    pub chunk_count: u64,
    /// The keywords that the content is indexed by.
    pub keywords: Vec<String>,
    /// The route of the publisher, which is the first source of the content.
    ///
    /// The link of a publication names the route as well; the field is here
    /// so that a caller who kept only the content id can build a link that
    /// resolves, and so that a test can name the source of the content
    /// without parsing the link.
    pub provider_route: [u8; 32],
}

/// One content that this node serves.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServedSummary {
    /// The magnet link of the content.
    pub magnet_uri: String,
    /// The title of the plan.
    pub name: String,
    /// The content id of the plan.
    ///
    /// The id is what a withdrawal names: a caller that shows the served
    /// contents has to be able to take one of them back without asking
    /// another surface for the id.  The id travels as a list of bytes, the
    /// way it travels in `PublishOutcome`; the surface spells it in
    /// hexadecimal, like the id of a publication.
    #[serde(with = "crate::crypto::digest")]
    pub content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    /// The size in bytes.
    pub size: u64,
    /// The number of chunks.
    pub chunk_count: u64,
    /// Whether the secret is handed out with the plan.
    pub discoverable: bool,
}

/// A torrent known to the engine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TorrentStatus {
    /// Stable identifier.
    pub id: String,
    /// Magnet link of the content.
    pub magnet: String,
    /// Display name (empty until the descriptor was fetched).
    pub name: String,
    /// Total size in bytes.
    pub size: u64,
    /// Number of chunks.
    pub chunk_count: u64,
    /// Number of chunks that are already stored.
    pub completed: u64,
    /// State of the transfer.
    pub state: TorrentStateKind,
    /// Last error message.
    pub error: Option<String>,
}

/// The traffic of the whole overlay of an engine.
///
/// The counters of the overlay describe the traffic of a transfer: the
/// requests of the client, the answers of the provider and the packets of
/// the relays.  They are what the throughput of a transfer is measured
/// with.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OverlayStats {
    /// Number of messages that the overlay sent.
    pub messages: u64,
    /// Number of packets that the overlay sent.
    ///
    /// A packet that a relay forwarded is counted by the relay, so the
    /// packets of a transfer are counted once per hop.
    pub packets: u64,
    /// Number of bytes that the overlay put on the wire.
    ///
    /// Every byte that a node sends is counted, a forwarded packet
    /// included: the payload of a message is copied once per hop.
    pub bytes: u64,
    /// Number of onion layers that the overlay created.
    pub layers: u64,
    /// Number of packets that the overlay relayed.
    pub relayed: u64,
}

/// Aggregated diagnostics of the running engine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Diagnostics {
    /// Privacy level.
    pub privacy: String,
    /// Number of hops of a compiled route.
    pub hops: usize,
    /// Padded frame size in bytes (0 when padding is disabled).
    pub frame_size: usize,
    /// Whether mid latency shaping is active.
    pub mid_latency: bool,
    /// The level of one session of cover traffic, in frames.
    ///
    /// Zero means that the client sends no cover frames and the count of
    /// the frames of a transfer follows the transfer.  The number is shown
    /// so that an operator sees the state that the transmission actually
    /// has, and not the setting that was once written down.
    pub cover_frames: usize,
    /// The level of cover traffic that the engine recommends.
    ///
    /// A session of this width covers a whole round of a transfer of any
    /// size.  The number travels with the diagnostics so that a surface
    /// offers the value that belongs to this protocol version, and not a
    /// constant that a release makes stale.
    pub recommended_cover_frames: usize,
    /// Discovery mode.
    pub discovery_mode: String,
    /// Number of index shards.
    pub index_shards: usize,
    /// Number of indexed keywords.
    pub indexed_keywords: usize,
    /// Size of the local routing table.
    pub routing_table: usize,
    /// Packets sent by this node.
    pub packets_sent: u64,
    /// Packets relayed by this node.
    pub packets_relayed: u64,
    /// Packets delivered to the application.
    pub packets_delivered: u64,
    /// Packets that were dropped because they could not be understood.
    ///
    /// A malformed packet is never answered, but it is counted: a packet
    /// that disappears without a trace is a failure nobody can see.  The
    /// packets that the transport could not hand over are counted as
    /// well.
    pub packets_dropped: u64,
    /// Statistics of the blinded store.
    pub store: StoreStats,
    /// Why the store could not be read (empty when it could).
    ///
    /// A store that cannot be read is not an empty store: the numbers of
    /// `store` describe a store that could not be looked at, and the user
    /// has to know that instead of reading "zero bytes on the disk" as
    /// "there is nothing on the disk".
    pub store_error: Option<String>,
    /// Result of the last forensic audit.
    pub audit: ForensicsReport,
}

/// The plaintext of a content that this node serves.
///
/// The payload of a seeded content is the whole of a content in the clear, and
/// it lives as long as the content is served: a process dump of a seeding node
/// holds it, and that cannot be helped while the node seeds.  What *can* be
/// helped is what happens when the payload is copied or dropped.  The copies
/// are the ones a serving request makes of it, and the ones a withdrawal, a
/// cancellation or the end of the process leaves behind; a `Vec<u8>` would walk
/// out of scope and leave its bytes in a freed allocation, and a drop of the
/// engine would leave the whole content there.  This type wipes its bytes on
/// drop and gives them up on a pass (roadmap item 1.5).
#[derive(Clone)]
pub struct SeedPayload(Vec<u8>);

impl SeedPayload {
    /// Take the payload of a content under the guard.
    pub fn new(data: Vec<u8>) -> Self {
        SeedPayload(data)
    }

    /// The bytes, for the reading side of a serve.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The length of the payload.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the payload holds no byte at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A range of the payload, as a copy that keeps its own guard.
    ///
    /// The copy that a serving request makes is the one that a crash leaves
    /// behind, so it is guarded as well and it is not the caller's buffer.
    pub fn slice(&self, start: usize, end: usize) -> Self {
        SeedPayload(self.0[start..end].to_vec())
    }

    /// The bytes, taken: the caller becomes responsible for them.
    ///
    /// A pass is for the one path that has to hold the payload without a copy
    /// (the key derived from the whole content), and for nothing else.  The
    /// guard is disarmed by taking the bytes out, which is the only way the
    /// type hands out an unguarded buffer.
    pub fn take(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SeedPayload {
    fn drop(&mut self) {
        // The bytes are zeroed in place, as the wipes of the crate do it:
        // `Vec::zeroize` of the crate clears the vector, which would free the
        // bytes without the zeroing ever reaching them.
        self.0.as_mut_slice().zeroize();
        // A test may look at the allocation after the wipe and before it is
        // freed; the recording is the same thread-local hook that the wipes
        // of `crate::node` use.
        #[cfg(test)]
        crate::node::WIPED_SEED_PAYLOADS.with(|observed| {
            if let Some(buffers) = observed.borrow_mut().as_mut() {
                buffers.push(self.0.clone());
            }
        });
    }
}

impl std::fmt::Debug for SeedPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The payload is the cleartext of a content: it is never printed, not
        // even in a panic message.
        write!(formatter, "SeedPayload({} bytes)", self.0.len())
    }
}

/// Content that this node serves to other peers.
#[derive(Clone)]
pub struct ProviderContent {
    /// Magnet of the content.
    pub magnet: Magnet,
    /// Descriptor of the content.
    pub descriptor: TorrentDescriptor,
    /// The plaintext payload (only present on a seeding node).
    ///
    /// Guarded: the bytes are wiped when the last copy of the content is
    /// dropped, and a copy that a serve makes is wiped with it.
    pub data: SeedPayload,
    /// Whether the content may be downloaded without the magnet link.
    ///
    /// A *discoverable* content hands out its secret together with the
    /// descriptor, so a client that found it with a blind search can
    /// download it.  A content that is **not** discoverable keeps its
    /// secret: only a holder of the magnet link may ask for the chunks.
    /// The route of a content is not a secret — the directory stores it and
    /// the index knows its identifier — so this is what keeps the content
    /// out of the hands of the directory and the index operators.
    pub discoverable: bool,
}

/// A content that this node downloaded and can hand out again.
///
/// The seed is the peer of item 3.1: a client that finished a transfer holds
/// every chunk of a content, and the bytes it holds are the bytes that the
/// publisher published - checked against the plan of the announcement when
/// they arrived.  Without this every transfer ended at the one seeder, and a
/// content whose publisher went offline was unreachable for everybody who
/// did not have it already.
///
/// The record is kept apart from the store of the publications: what it adds
/// is the secret of the magnet, and the store of the blinded data already
/// has the bytes, keyed by that secret.  A seed is therefore not a second
/// copy on the disk.
pub struct Seed {
    /// The content id of the plan: the identifier of the content.
    ///
    /// The plan itself is not kept here.  A seed answers the plan out of the
    /// list of the transfers of the client - the client is the one that
    /// checked it - and the chunks out of the blinded store (item 3.1).  The
    /// record is what the directory was told about: a content and a route.
    pub content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    /// The identity of the seed in the list: the identifier of the plan.
    ///
    /// The plan itself is not kept here.  A seed that was offered to the
    /// directory answers the plan out of the announcement and the chunks out
    /// of the blinded store, and the plan of a content is the plan of the
    /// publisher (item 3.1).  The node that holds the bytes keeps the plan in
    /// its list of the transfers, and the two records stay the same size: a
    /// test that offers a seed without a plan cannot make the handler of the
    /// node answer a plan of its own under the name of the content.
    pub descriptor_id: [u8; 16],
    /// The secret of the magnet, which is the key of the blinded store.
    pub secret: [u8; crate::torrent::SECRET_LEN],
    /// The route of this node that a peer may use to reach the seed.
    ///
    /// A seed stands on the same footing as a publisher: a peer reaches it
    /// over a route of the overlay and learns an entry relay of it, not the
    /// address of the seed.  `None` is a seed that the directory was never
    /// told about - an engine without a directory, or a content whose
    /// publisher announced nothing - and it is served to the holders of the
    /// link alone.
    pub route: Option<[u8; 32]>,
}



/// Internal state of a torrent.
struct TorrentEntry {
    status: TorrentStatus,
    magnet: Magnet,
    /// Key of the blinded store, derived from the magnet secret.
    ///
    /// The secret arrives with the encrypted descriptor, so the key is only
    /// known once the metadata has been resolved.  Nothing is stored before
    /// that.
    storage_key: Option<[u8; 32]>,
    descriptor: Option<TorrentDescriptor>,
    completed: BTreeSet<u64>,
    chunks: Vec<ChunkEntry>,
    route: Option<CompiledRoute>,
    /// The number of attempts that failed in a row.
    ///
    /// A provider that does not answer is counted: a transfer that waits
    /// for a provider that is gone would never show a reason, and it would
    /// hold up every other transfer while it waits.
    failures: u32,
    /// The further sources of the content, next to the route of the
    /// provider.
    ///
    /// A content is served by the peers that downloaded it as well as by
    /// its publisher (item 3.1).  The providers are learned from the
    /// directory once the route of the magnet stops answering, and every
    /// one of them is a route of the overlay: what a client learns about a
    /// peer of a content is the entry relay of a route, not an address.
    alternates: Vec<CompiledRoute>,
    /// The source that the next round asks.
    ///
    /// The rounds rotate over the sources, so the chunks of a content come
    /// from several peers and no single peer sees the whole transfer.
    source: usize,
    /// The routes that did not answer this transfer.
    ///
    /// A source that failed is not asked again by this transfer: the client
    /// cannot tell a peer that is gone from a peer that does not want to
    /// answer, and asking it again would be the timeout again.  The list
    /// keeps a later question for the sources from handing the same dead
    /// route back.
    dropped: Vec<[u8; 32]>,
    /// Whether this client offered the content to the directory as a seed.
    ///
    /// The offer is made once, when the transfer is complete.  A node that
    /// downloaded a content is a source of it from then on (item 3.1), and
    /// an offer that failed is made again in the next round: the bytes are
    /// here, only the announcement is missing.
    seeded: bool,
    /// Whether the further sources of the content were already asked for.
    ///
    /// The directory is asked when a source is missing, and not on every
    /// failed round: the question names the content id, and a client that
    /// asked it in a loop would let the directory count how long a transfer
    /// is stuck.  A learn that brings no source is not repeated until the
    /// transfer fails and is resumed.
    sources_asked: bool,
}

/// The engine.
pub struct Engine {
    /// Configuration.
    pub config: EngineConfig,
    /// The directory of the overlay and the nodes of its shards.
    ///
    /// The engine keeps them, so that another engine can join the overlay
    /// with [`Engine::overlay_handle`].
    overlay: Arc<OverlayFacts>,
    /// The node of this client when it joined the overlay of another engine.
    ///
    /// It is empty for an engine that built its own overlay.
    joined: Vec<Arc<Node>>,
    /// The private routing node of this client.
    pub node: Arc<Node>,
    /// Discovery client.
    pub discovery: Arc<DiscoveryClient>,
    /// The blinded store.
    pub store: Arc<BlindedStore>,
    /// The contents that this node serves, by content id.
    ///
    /// The catalogue of the demonstration is one entry and everything a
    /// user publishes is another one: a node that published a content keeps
    /// serving it, and the catalogue does not disappear when it does.  The
    /// store is what the seeder reads, so the two cannot disagree.
    provider: Arc<Mutex<ServedContent>>,
    /// The contents that this node downloaded and hands out again.
    ///
    /// Item 3.1: a client that finished a transfer is a second source of
    /// the content.  The record names the plan and the secret; the chunks
    /// are read out of the blinded store, which already holds them under
    /// the key of that secret.  The list is shared with the handler of the
    /// node, which answers the peers out of it.
    seeds: Arc<Mutex<Vec<Seed>>>,
    /// Known torrents.
    torrents: Arc<Mutex<Vec<TorrentEntry>>>,
    /// Cache of search results (content id -> slot).
    search_cache: Mutex<HashMap<[u8; crate::torrent::CONTENT_ID_LEN], IndexSlot>>,
    /// The nodes of the overlay (used by [`Engine::tick`]).
    overlay_nodes: Vec<Arc<Node>>,
    /// The contents that this node is a seed of and that the directory was
    /// not told about yet.
    ///
    /// The build of an engine and the round of a transfer cannot wait for a
    /// request of the network: the nodes of the overlay are moved by the
    /// caller, so the request would wait for the caller itself.  An offer is
    /// queued instead and made at the beginning of the next round
    /// (`make_pending_offers`).
    pending_offers: Mutex<Vec<[u8; crate::torrent::CONTENT_ID_LEN]>>,
    /// Stop flag.
    stop: Arc<AtomicBool>,
    /// The last forensic audit of the store.
    audit: Mutex<Option<AuditCache>>,
    /// The number of the forensic audits that were executed.
    audit_runs: AtomicU64,
    /// The number of the rounds of the worker of the transfers.
    ///
    /// The counter says that the worker of the engine is alive: a
    /// worker that is held back by a peer that does not answer does not
    /// move this counter, and the worker of the transfers does.
    transfer_rounds: AtomicU64,
}

/// The forensic audit of the store and the state it describes.
///
/// The audit reads every file of the store, so it is only worth doing
/// again when the store or the known contents have changed.  The cache
/// holds the inputs of the last audit: the version of the store and the
/// hashes and the names that the audit looked for.
struct AuditCache {
    /// The version of the store the report belongs to.
    version: u64,
    /// The hashes the report was computed with.
    hashes: Vec<[u8; crate::torrent::CONTENT_ID_LEN]>,
    /// The names the report was computed with.
    names: Vec<String>,
    /// The report itself.
    report: ForensicsReport,
}

/// The reason of the last start that failed.
///
/// A start that is refused answers with nothing but the refusal, and the
/// caller needs to know *why* the engine did not start: a configuration
/// that the core cannot honour has to be named, otherwise the user does
/// not know what to change.
///
/// The reason is kept by the core itself, so that every boundary (the C
/// ABI, the JNI bridge and the WebAssembly binding) carries it without
/// having to remember to do so.  Only a start that failed writes it: a
/// start that worked says nothing about a refusal that is over.
static LAST_START_FAILURE: Mutex<Option<String>> = Mutex::new(None);

/// The reason of the last start that failed.
///
/// The reason is `None` when no start failed yet.
pub fn last_start_failure() -> Option<String> {
    match LAST_START_FAILURE.lock() {
        Ok(slot) => slot.clone(),
        // A poisoned lock holds the reason of the last failure anyway.
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Remember the reason of a start that failed.
pub fn remember_start_failure(error: &Error) {
    match LAST_START_FAILURE.lock() {
        Ok(mut slot) => *slot = Some(error.to_string()),
        Err(poisoned) => *poisoned.into_inner() = Some(error.to_string()),
    }
}

impl Engine {
    /// Create an engine with the in process overlay (directory, seeder and the
    /// client itself).
    pub fn new(config: EngineConfig) -> Result<Arc<Engine>> {
        // The reason of a refusal is kept: the caller has to be able to
        // name it, and every boundary of the core (the C ABI, the JNI
        // bridge and the WebAssembly binding) carries it without having to
        // remember to do so.
        match Self::build(config) {
            Ok(engine) => Ok(engine),
            Err(error) => {
                remember_start_failure(&error);
                Err(error)
            }
        }
    }

    /// Build the engine.
    ///
    /// Every failure of the build is a failure of the start.
    fn build(config: EngineConfig) -> Result<Arc<Engine>> {
        // The configuration decides how much memory the engine reserves, a
        // configuration that asks for more than the engine can honour is
        // refused before anything is allocated.
        config.validate()?;
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&config.seed.to_be_bytes());
        let seed_bytes = {
            let digest = crate::crypto::sha3_512(&seed_bytes);
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&digest[..32]);
            seed
        };

        // The network of this engine: its own, or the one that the engine
        // it joins has built.
        let joining = config.join.clone();
        let network = match &joining {
            Some(overlay) => overlay.network.clone(),
            None => SimNetwork::new(seed_bytes),
        };
        let node_config = NodeConfig {
            padding: if config.privacy.padding() {
                PaddingPolicy::Fixed(config.frame_size)
            } else {
                PaddingPolicy::None
            },
            latency: if config.privacy.mid_latency() {
                LatencyPolicy::MidLatency {
                    rate: config.jitter_rate,
                }
            } else {
                LatencyPolicy::Immediate
            },
            safety_hops: config.privacy.safety_hops(),
            private_hops: config.privacy.private_hops(),
            request_timeout: Duration::from_secs(8),
            // The engine asks the way the promise of the project reads: a
            // request carries a reply box, and the peer that answers reads a
            // rendezvous of relays instead of the node id and the address of
            // this client (item 1.10).  The revealing path is not enabled:
            // a client whose box fails gets an error it can read, not a
            // request that quietly hands its identity to the peer.
            allow_sender_disclosure: false,
            // The simulated overlay only works because its nodes relay for
            // each other and answer requests. This is not permission or
            // protection for a real network deployment.
            allow_relaying: true,
            allow_answering: true,
            // The level of a session of cover traffic, from the
            // configuration: without it the count of the frames of a
            // transfer still describes the transfer (item 2.4).
            cover_frames: config.cover_frames,
            concealed_reply: true,
        };

        // The stop flag is shared with the background workers.
        let stop = Arc::new(AtomicBool::new(false));

        // The nodes of this engine inside the overlay.  An engine that joins
        // the overlay of another one brings a single node: its client.  The
        // directory, the shards and the seeder belong to the engine that
        // built the overlay, and this engine reaches them over their routes
        // like any other client.
        let mut nodes: Vec<Arc<Node>> = Vec::new();
        let (directory_info, shard_infos, shard_routes, built): (
            crate::transport::NodeInfo,
            Vec<crate::transport::NodeInfo>,
            Vec<[u8; 32]>,
            Option<(Arc<Node>, Option<ProviderContent>)>,
        ) = match &joining {
            Some(overlay) => {
                let handle = network.create_node("127.0.0.1");
                let addr = handle.my_addr();
                let mut node_seed = seed_bytes;
                node_seed[0] ^= 0xF0;
                let node = Arc::new(Node::new(
                    Arc::new(handle) as Arc<dyn Net>,
                    addr,
                    node_config.clone(),
                    node_seed,
                )?);
                // A node that joins an overlay is a client of its directory
                // and has to be known: the answer of a request travels back
                // over a blind reply path, and a relay that does not know
                // the new node cannot hand the answer over.  The directory
                // takes the registration, the way the builder registers its
                // own nodes, and the nodes of the overlay take the new node
                // into their routing tables.
                let directory_node = overlay
                    .nodes
                    .iter()
                    .find(|other| other.identity.node_id == overlay.directory.node_id)
                    .ok_or_else(|| {
                        Error::Invariant(
                            "the handle names a directory that it does not carry".into(),
                        )
                    })?;
                directory_node.register_node(node.identity.info.clone());
                for other in &overlay.nodes {
                    other.add_node(node.identity.info.clone());
                }
                nodes.push(node);
                // The node has to be moved while the requests below wait
                // for their answer, and it shares the overlay with the
                // engine that built it: without threads, the pump of this
                // client moves the nodes of that engine as well.
                start_network(
                    &nodes,
                    &overlay.nodes,
                    &stop,
                    config.background_threads,
                    &overlay.joined,
                );
                (
                    overlay.directory.clone(),
                    overlay.shards.clone(),
                    overlay.shard_routes.clone(),
                    None,
                )
            }
            None => {
                let overlay_nodes = config.overlay_nodes.max(3);
                for index in 0..overlay_nodes {
                    let handle = network.create_node("127.0.0.1");
                    let addr = handle.my_addr();
                    let mut node_seed = seed_bytes;
                    node_seed[0] ^= index as u8;
                    let node = Arc::new(Node::new(
                        Arc::new(handle) as Arc<dyn Net>,
                        addr,
                        node_config.clone(),
                        node_seed,
                    )?);
                    nodes.push(node);
                }
                let directory = nodes[0].clone();
                let provider = nodes[1].clone();
                let shard_nodes: Vec<Arc<Node>> = nodes[2..2 + config.index_shards].to_vec();

                // Everybody knows the directory and the other overlay nodes.
                for node in &nodes {
                    node.set_directory(directory.identity.info.clone());
                    for other in &nodes {
                        node.add_node(other.identity.info.clone());
                    }
                }
                for node in &nodes {
                    directory.register_node(node.identity.info.clone());
                }
                // The nodes answer the requests of the builder below, and
                // the packets of a node that nobody moves never leave.
                start_network(
                    &nodes,
                    &[],
                    &stop,
                    config.background_threads,
                    &Arc::new(Mutex::new(Vec::new())),
                );

                // The seeder publishes its private route.
                let provider_route = provider
                    .publish_private_route(node_config.private_hops)
                    .map_err(|error| {
                        crate::Error::Protocol(format!(
                            "the start did not publish the route of the provider ({error}). counted: {}",
                            overlay_summary(&nodes)
                        ))
                    })?;

                // Index shards: two independent operators that hold the same
                // copy of the index.  The configuration was checked already,
                // so the number of shards is at least two and every one of
                // them has a node of the overlay of its own.
                let (db, catalogue) = build_demo_catalogue(
                    &seed_bytes,
                    provider.identity.node_id,
                    provider_route.route_id,
                );
                let mut shard_handlers: Vec<Arc<ShardHandler>> =
                    Vec::with_capacity(shard_nodes.len());
                for shard_node in &shard_nodes {
                    let handler = Arc::new(ShardHandler::new(db.clone()));
                    // The node of an index shard answers the questions of the
                    // client that ask where a content can be had and where
                    // the route of a source is.  The directory of this
                    // overlay runs the index, so the two roles are one
                    // deployment: the questions are answered by the
                    // directory itself (see `DirectoryHandlers`).  The blind
                    // queries stay with the shard.
                    shard_node.set_handler(Arc::new(DirectoryHandlers {
                        directory: directory.clone(),
                        local: handler.clone(),
                    }));
                    shard_handlers.push(handler);
                }
                // Every shard publishes a private route.  A blind query that
                // went straight to the shard would tell its operator the
                // address of the client, and the route is what hides it.
                let mut shard_routes: Vec<[u8; 32]> = Vec::with_capacity(shard_nodes.len());
                for shard_node in &shard_nodes {
                    // Only the id of the route is kept: the client of an
                    // engine, or of another engine that joined, fetches the
                    // route itself from the directory.
                    let route = shard_node
                        .publish_private_route(node_config.private_hops)
                        .map_err(|error| {
                            crate::Error::Protocol(format!(
                                "the start did not publish the route of a shard ({error}). counted: {}",
                                overlay_summary(&nodes)
                            ))
                        })?;
                    shard_routes.push(route.route_id);
                }
                // The seeder announces the plan of its content to the
                // directory before a client of the discovery plane is built:
                // the count of the slots of the index is read when the
                // client is built, and an announcement after that would
                // append a slot that the blind query of the client does not
                // address.
                if let Some(content) = &catalogue {
                    // The provider announces the plan of its content to the
                    // directory before it serves it: the client checks the
                    // plan that the seeder hands out against this
                    // announcement, so a seeder cannot serve a plan of its
                    // own under the name of a content.  The keywords of the
                    // announcement are the ones a blind search uses: the
                    // title, its words and the file name of the content.
                    let keywords =
                        DiscoveryClient::announce_keywords(&content.descriptor.name, None);
                    provider.publish_descriptor(
                        &content.magnet.descriptor_secret,
                        &content.descriptor,
                        &keywords,
                        Some(provider_route.route_id),
                    )?;
                }
                // The directory hands the slot of every announcement that it
                // takes to the shards of the index.  Without this list an
                // announced content is a descriptor that a client can fetch
                // when it already knows the content id, and not a content
                // that a lookup finds.
                //
                // The shards are written **locally**: the handler of each
                // shard is the index of the operator, and the directory of
                // this overlay is the operator that runs it.  A deployment
                // whose shards are at another operator reaches them over the
                // private route of that operator; the list of the directory
                // is the same either way.
                let shard_backends: Vec<Arc<dyn crate::discovery::PirBackend>> = shard_handlers
                    .iter()
                    .map(|handler| handler.clone() as Arc<dyn crate::discovery::PirBackend>)
                    .collect();
                directory.set_index_shards(shard_backends);
                (
                    directory.identity.info.clone(),
                    shard_nodes
                        .iter()
                        .map(|node| node.identity.info.clone())
                        .collect(),
                    shard_routes,
                    Some((provider.clone(), catalogue)),
                )
            }
        };
        // The client is the last node of this engine.
        let client = nodes
            .last()
            .cloned()
            .ok_or_else(|| Error::Invariant("the engine built no node".into()))?;

        // The directory, the shards and the nodes of the overlay are known
        // to this client.  A joining client has never seen them: it adds the
        // directory and every node that the handle names to its routing
        // table, and from then on it works like every other client.
        client.set_directory(directory_info.clone());
        for node in &nodes {
            node.set_directory(directory_info.clone());
        }
        if let Some(overlay) = &joining {
            for info in &overlay.known_nodes {
                client.add_node(info.clone());
            }
            // The directory is a well known server and the client has to be
            // able to ask it: the address of the directory is in the handle.
            client.add_node(directory_info.clone());
            for info in &shard_infos {
                client.add_node(info.clone());
            }
            // The routing table of the client is refreshed from the
            // directory, so that the nodes of the overlay are known.
            node_list(&client, &nodes)?;
        } else {
            node_list(&client, &nodes)?;
        }

        // The shards are reached over their private routes: the route is
        // what hides the address of the client from the operator of a shard.
        let mut backend: Vec<Arc<dyn crate::discovery::PirBackend>> =
            Vec::with_capacity(shard_infos.len());
        for (shard_info, route_id) in shard_infos.iter().zip(shard_routes.iter()) {
            let private = client.fetch_private_route(*route_id).map_err(|error| {
                // A client that cannot reach the route of a shard cannot
                // query the index at all: the reason of the start names the
                // step and not only the failure of a request.
                crate::Error::Protocol(format!(
                    "the start did not get the route of a shard of the index: {error}"
                ))
            })?;
            let shard = Arc::new(OverlayShard::new(client.clone(), shard_info.clone()));
            shard.set_route(private);
            backend.push(shard);
        }
        let discovery = Arc::new(DiscoveryClient::new(
            config.discovery_mode,
            backend,
            seed_bytes,
        )?);
        // The index is the next thing the start asks: the parameters of the
        // shards and their commitments.  A start that fails there used to
        // report a box that was never filled, so the step is named.
        probe_index(&client, &discovery)?;

        // The browser build has no file system, there the blinded store keeps
        // its bytes in memory.
        let store = Arc::new(if cfg!(target_arch = "wasm32") {
            BlindedStore::in_memory()?
        } else {
            BlindedStore::open(std::path::Path::new(&config.data_dir).join("store"))?
        });

        let background_threads = config.background_threads;
        let mut known_nodes: Vec<crate::transport::NodeInfo> = nodes
            .iter()
            .map(|node| node.identity.info.clone())
            .collect();
        if let Some(overlay) = &joining {
            // An engine that joined an overlay knows the nodes of that
            // overlay as well, and it hands them on with its own handle.
            known_nodes.extend(overlay.known_nodes.iter().cloned());
        }
        let overlay_joined = match &joining {
            Some(overlay) => overlay.joined.clone(),
            None => Arc::new(Mutex::new(Vec::new())),
        };
        let engine = Arc::new(Engine {
            config,
            joined: if joining.is_some() {
                nodes.clone()
            } else {
                Vec::new()
            },
            overlay: Arc::new(OverlayFacts {
                network: network.clone(),
                nodes: match &joining {
                    // The nodes of the overlay belong to the engine that
                    // was handed the handle, and are moved there.
                    Some(overlay) => overlay.nodes.clone(),
                    None => nodes.clone(),
                },
                // The list of the clients that joined is the one of the
                // overlay itself: the engine that built the overlay moves
                // them, so a client answers the peers of the overlay and not
                // only the peers of its own engine.
                joined: overlay_joined.clone(),
                directory: directory_info.clone(),
                shards: shard_infos.clone(),
                shard_routes: shard_routes.clone(),
                known_nodes,
            }),
            node: client.clone(),
            discovery,
            store,
            provider: Arc::new(Mutex::new(ServedContent::default())),
            seeds: Arc::new(Mutex::new(Vec::new())),
            torrents: Arc::new(Mutex::new(Vec::new())),
            search_cache: Mutex::new(HashMap::new()),
            overlay_nodes: nodes.clone(),
            pending_offers: Mutex::new(Vec::new()),
            stop,
            audit: Mutex::new(None),
            audit_runs: AtomicU64::new(0),
            transfer_rounds: AtomicU64::new(0),
        });

        // The client is a node of the overlay from now on, and the engine
        // that built the overlay moves it: a packet that *another* client
        // addresses to this one is answered only when somebody polls it, and
        // the overlay polls every client that joined it.  Without this a
        // client that answered another client went quiet the moment its own
        // loop stopped asking for chunks.
        if joining.is_some() {
            crate::guard::lock(&engine.overlay.joined).push(engine.node.clone());
            // Without threads the pump of this client moves the nodes of the
            // overlay that answers it.  A request that waits for an answer
            // moves them, so the client does not wait for a timeout that
            // nobody's fault is.
            if !background_threads {
                let mut polled = engine.overlay.nodes.clone();
                {
                    let joined = crate::guard::lock(&engine.overlay.joined);
                    polled.extend(joined.iter().cloned());
                }
                let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    for node in &polled {
                        node.poll_once();
                    }
                });
                for node in &engine.joined {
                    node.set_pump(pump.clone());
                }
            }
        }

        // The seeder of the demonstration serves the catalogue.  The handler
        // shares the content with the engine, so there is only one state: a
        // change of the served descriptor is seen by both the seeder and the
        // client.
        if let Some((provider, catalogue)) = built {
            if let Some(content) = catalogue {
                // The catalogue of the demonstration is an engine content
                // like every other one: the node that holds it is a source of
                // it, and it is offered to the directory as a seed (item
                // 3.1).  The offer is not made here, because this body is the
                // start that would have to move the nodes that answer it: it
                // is remembered, and the first round of the engine makes it
                // (`Engine::tick`).
                crate::guard::lock(&engine.pending_offers)
                    .push(content.descriptor.info_hash);
                // The plan was announced above, before the client of the
                // discovery plane read the shape of the index.
                crate::guard::lock(&*engine.provider).insert(content);
                provider.set_handler(Arc::new(SeederHandler {
                    content: engine.provider.clone(),
                    seeds: engine.seeds.clone(),
                    plans: None,
                    store: engine.store.clone(),
                }));
            }
        }

        // The client answers requests as well (it is a normal node): the
        // plan of what it published or downloaded, and the chunks of the
        // contents it holds as a seed (item 3.1).  The seed is answered by
        // the handler of the seeder: the plan of a seed is the plan of the
        // content, and it is the same code that serves a publication.
        client.set_handler(Arc::new(EngineHandler {
            engine: engine.clone(),
            serve: SeederHandler {
                content: engine.provider.clone(),
                seeds: engine.seeds.clone(),
                plans: Some(engine.torrents.clone()),
                store: engine.store.clone(),
            },
        }));


        // The transfer worker requests the missing chunks.  The browser build
        // has no threads, there the caller drives the transfers with
        // [`Engine::tick`].
        if background_threads {
            let transfers = engine.clone();
            std::thread::spawn(move || {
                while !transfers.stop.load(Ordering::Relaxed) {
                    // The worker survives a panic: the transfers carry on
                    // and the reason is shown to the user.
                    let survived = worker_step(|| {
                        transfers.pump();
                    });
                    if !survived {
                        transfers.note_failure(
                            "the transfer worker stopped unexpectedly, resume the transfer",
                        );
                    }
                    transfers.transfer_rounds.fetch_add(1, Ordering::Relaxed);
                    crate::net::sleep(WORKER_PERIOD);
                }
            });
        }
        Ok(engine)
    }

    /// The overlay of this engine, as another engine can join it.
    ///
    /// An engine builds its own overlay, and two engines that were built
    /// that way share nothing.  A client that should download a content of
    /// *this* overlay is built with [`Engine::join`] and the handle below:
    /// it is a node of this overlay and reaches the directory, the shards
    /// and the seeder over their routes, like any other client.
    pub fn overlay_handle(&self) -> OverlayHandle {
        OverlayHandle::from(&*self.overlay)
    }

    /// Build a client that joins the overlay of `overlay`.
    ///
    /// The configuration is the configuration of the client: its own store,
    /// its own privacy level, its own seed.  The overlay is not built again:
    /// the directory, the shards and the seeder belong to the engine that
    /// was handed the handle, and the client of this engine reaches them
    /// over their private routes.
    ///
    /// The client is a normal node of the overlay: it answers requests, it
    /// seeds what it downloaded and its transfers run like every other
    /// transfer of the overlay.
    pub fn join(config: EngineConfig, overlay: OverlayHandle) -> Result<Arc<Engine>> {
        let mut config = config;
        config.join = Some(overlay);
        Self::new(config)
    }

    /// The nodes of this client inside the overlay.
    ///
    /// An engine that built the overlay returns every node of it: its own
    /// `tick` moves them.  A client that joined an overlay returns the one
    /// node it brought, and the caller that drives the client moves it -
    /// the other nodes of the overlay belong to the engine that built it
    /// and are moved by that engine.
    pub fn overlay_nodes(&self) -> Vec<Arc<Node>> {
        self.joined.clone()
    }

    /// Stop all background workers.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.node.stop();
    }

    /// Drive the engine manually.
    ///
    /// The browser build has no threads, there the caller pumps the engine
    /// from its event loop.  Returns `true` when something happened.
    pub fn tick(&self) -> bool {
        self.make_pending_offers();
        let mut progressed = false;
        for node in &self.overlay_nodes {
            progressed |= node.poll_once();
        }
        self.pump();
        progressed
    }

    /// Record a seed of this node in the list the handler answers from.
    ///
    /// The list is what the node serves a peer out of, and a seed is in it
    /// before the directory is told about the seed: a peer that asks for a
    /// route that the directory just handed out is answered by this node.
    fn record_seed(
        &self,
        descriptor: &TorrentDescriptor,
        secret: &[u8; crate::torrent::SECRET_LEN],
        route: [u8; 32],
    ) {
        let descriptor_id = crate::torrent::descriptor_id(descriptor);
        let mut seeds = crate::guard::lock(&self.seeds);
        seeds.retain(|seed| seed.descriptor_id != descriptor_id);
        seeds.push(Seed {
            content_id: descriptor.info_hash,
            descriptor_id,
            secret: *secret,
            route: Some(route),
        });
    }

    /// Offer the seeds that the start of the engine could not offer.
    ///
    /// The build of an engine announces the catalogue of the demonstration,
    /// and it cannot wait for the answer of the directory: the nodes of the
    /// overlay are moved by the caller, and the caller is the build.  The
    /// offers are remembered and made here, in the first round of the
    /// engine, which is where every other node of the overlay is moved.
    fn make_pending_offers(&self) {
        let pending: Vec<[u8; crate::torrent::CONTENT_ID_LEN]> =
            crate::guard::lock(&self.pending_offers).drain(..).collect();
        for content_id in pending {
            // The plan and the secret are the ones of the transfer: a seed
            // is a content that this node holds, and the transfer is where
            // the client keeps what it checked.
            let held = {
                let torrents = crate::guard::lock(&self.torrents);
                let from_transfer = torrents
                    .iter()
                    .find(|item| item.magnet.info_hash == content_id)
                    .and_then(|item| {
                        item.descriptor.clone().map(|descriptor| (descriptor, item.magnet.secret))
                    });
                from_transfer.or_else(|| {
                    // A content that this node published is a seed of it as
                    // well, and a publication is not a transfer of the
                    // client: the plan and the secret are the ones of the
                    // served content.
                    let served = crate::guard::lock(&*self.provider);
                    served.get(&content_id).map(|content| {
                        (content.descriptor.clone(), content.magnet.secret)
                    })
                })
            };
            let (descriptor, secret) = match held {
                Some(held) => held,
                None => continue,
            };
            // The route of the seed: the node of this engine publishes one,
            // the way a publisher does, and a peer reaches the seed over it.
            // A node that already has a route is named as a source under it -
            // the route of a node is what its own publications travel with,
            // and a second route of the same node would only make the
            // directory hold two.
            let route = match self.node.private_route() {
                Some(route) => route,
                None => match self
                    .node
                    .publish_private_route(self.config.privacy.private_hops())
                {
                    Ok(route) => route,
                    Err(_) => continue,
                },
            };
            // The seed answers before the directory names it.
            self.record_seed(&descriptor, &secret, route.route_id);
            // An offer that the directory refuses is not queued again: a
            // content that the directory does not hold is not offered by its
            // seed, and the next round of the transfer asks again if the
            // content becomes one.
            let _ = self.node.offer_seed(content_id, route.route_id);
        }
    }

    /// Move the transfers of the private overlay.
    ///
    /// The step is what makes the connections move: the peers are
    /// connected and the blocks are asked for.  The worker of the engine
    /// calls it, and the browser calls it from its own loop.
    fn pump(&self) {
        self.pump_transfers();
    }

    /// Search the index for a keyword.
    pub fn search(&self, query: &str) -> Result<Vec<SearchHit>> {
        let keyword = crate::discovery::normalise_keyword(query);
        if keyword.is_empty() {
            return Err(Error::InvalidArgument("empty search query".into()));
        }
        // A word names every content that carries it.  The result is the
        // list of them, in the order of the index, and not the first one
        // that was found: a search that hid the rest of the index behind
        // its first hit would be useless the moment the overlay holds more
        // than one content per word.
        let slots = match self.discovery.resolve_keyword_all(&keyword) {
            Ok(slots) => slots,
            Err(Error::NotFound(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut hits = Vec::with_capacity(slots.len());
        for slot in slots {
            self.remember_slot(slot);
            let magnet = Magnet {
                info_hash: slot.magnet,
                secret: [0u8; 20],
                name: None,
                seeds: Vec::new(),
                provider_node: Some(slot.provider_node),
                provider_route: Some(slot.provider_route),
                descriptor_id: Some(slot.descriptor_id),
                // The announcement of the content is opened with the secret
                // that its content id derives, not with the secret of the
                // magnet: a search result carries no magnet secret.
                descriptor_secret: crate::torrent::announcement_secret(&slot.magnet),
            };
            hits.push(SearchHit {
                magnet: hex::encode(slot.magnet),
                magnet_uri: magnet.to_uri(),
                descriptor_id: hex::encode(slot.descriptor_id),
                size: slot.size,
                source: self.discovery.mode().label().to_string(),
            });
        }
        Ok(hits)
    }

    /// Remember the provider of a content that was found.
    ///
    /// The cache holds the provider of every content that was found, so
    /// that a magnet link without a provider can be resolved.  The number
    /// of the entries is bounded: a client that searches a million keywords
    /// must not fill the memory of the process with the answers.  An entry
    /// is dropped when the cache is full, so that a content that is added
    /// twice is not lost.
    fn remember_slot(&self, slot: crate::discovery::IndexSlot) {
        let mut cache = crate::guard::lock(&self.search_cache);
        if cache.len() >= MAX_SEARCH_CACHE && !cache.contains_key(&slot.magnet) {
            if let Some(dropped) = cache.keys().next().copied() {
                cache.remove(&dropped);
            }
        }
        cache.insert(slot.magnet, slot);
    }

    /// Look a content id up in the discovery plane.
    ///
    /// A deployment that cannot answer the lookup is not an error here:
    /// the transfer fails later with the reason that the magnet carries no
    /// provider, which names the actual state of the link.  Only a shard
    /// that is configured and broken is reported, and it is reported as a
    /// missing provider as well, so that one unusable shard does not turn
    /// a valid link into a hard error.
    fn resolve_content_slot(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<crate::discovery::IndexSlot> {
        match self.discovery.resolve_content(content) {
            Ok(slot) => slot,
            Err(_) => None,
        }
    }

    /// Whether the index withdrew a content.
    ///
    /// A withdrawn content is not an unknown one: the link names a content
    /// that somebody published and took back, and a client that waited for a
    /// provider would wait for nobody.  The question is only asked when the
    /// lookup found nothing, so a live content costs no second query.
    fn content_withdrawn(&self, content: &[u8; crate::torrent::CONTENT_ID_LEN]) -> bool {
        self.discovery.content_withdrawn(content).unwrap_or(false)
    }

    /// Add a torrent by magnet link and start the transfer.
    pub fn add_torrent(&self, magnet_uri: &str) -> Result<TorrentStatus> {
        let magnet = Magnet::parse(magnet_uri)?;
        // The key of the blinded store is derived from the magnet secret, it
        // is not known before the descriptor arrives.
        let id = hex::encode(&magnet.info_hash[..8]);

        // Provider information: either carried by the magnet, found in the
        // cache of the last search, or looked up in the discovery plane.
        //
        // The lookup is the way a link that the client never searched for
        // is resolved: the content id travels in the link, so asking the
        // index for it reveals nothing that the client did not bring.  A
        // deployment whose shards do not answer the lookup falls back to
        // the cache and fails later with a reason the user can see.
        // A link that carries a provider is used as it is.  A link without
        // one needs the index.
        let (provider_node, provider_route, descriptor_id) = match magnet_provider(&magnet) {
            Some(info) => info,
            None => {
                let cached = crate::guard::lock(&self.search_cache)
                    .get(&magnet.info_hash)
                    .copied();
                let slot = match cached {
                    Some(slot) => Some(slot),
                    None => self.resolve_content_slot(&magnet.info_hash),
                };
                match slot {
                    Some(slot) => {
                        // A content that the index knows is worth
                        // remembering: the next attempt of the same link
                        // does not have to ask again.
                        self.remember_slot(slot);
                        (
                            Some(slot.provider_node),
                            Some(slot.provider_route),
                            Some(slot.descriptor_id),
                        )
                    }
                    None => {
                        // Nothing to resolve: either the index never held
                        // the content or the publisher took it back.  The
                        // two are different answers, and only one of them
                        // tells the user to wait for a provider.
                        if self.content_withdrawn(&magnet.info_hash) {
                            return Err(crate::discovery::withdrawn_error(None));
                        }
                        (None, None, None)
                    }
                }
            }
        };

        {
            let mut torrents = crate::guard::lock(&self.torrents);
            if torrents.iter().any(|item| item.status.id == id) {
                return Err(Error::InvalidArgument("torrent is already known".into()));
            }
            torrents.push(TorrentEntry {
                status: TorrentStatus {
                    id: id.clone(),
                    magnet: magnet.to_uri(),
                    name: magnet.name.clone().unwrap_or_default(),
                    size: 0,
                    chunk_count: 0,
                    completed: 0,
                    state: TorrentStateKind::Resolving,
                    error: None,
                },
                magnet: magnet.clone(),
                storage_key: None,
                descriptor: None,
                completed: BTreeSet::new(),
                chunks: Vec::new(),
                route: None,
                failures: 0,
                alternates: Vec::new(),
                source: 0,
                dropped: Vec::new(),
                seeded: false,
                sources_asked: false,
            });
        }
        // The provider information is stored inside the magnet of the entry.
        {
            let mut torrents = crate::guard::lock(&self.torrents);
            if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                entry.magnet.provider_node = provider_node;
                entry.magnet.provider_route = provider_route;
                entry.magnet.descriptor_id = descriptor_id;
            }
        }
        // The entry stays in the list when the descriptor cannot be fetched:
        // the reason is shown and the transfer can be resumed.
        self.resolve_descriptor(&id)
    }

    /// Publish a content of this node and serve it.
    ///
    /// This is the publishing path that item 2.3 named: the node builds the
    /// plan of `data`, announces it to the directory - which hands the slot
    /// to the shards of the index - and serves the chunks of it to any peer
    /// that holds the returned magnet link.
    ///
    /// The order is the order of the protocol and it is not negotiable:
    /// the node publishes its private route first, because the announcement
    /// carries the identifier of the route that serves the content; then it
    /// announces the plan, because the directory hands the slot to the index
    /// and a slot that named a route nobody published would be a content
    /// that cannot be reached; then it takes the content into its own store,
    /// because a seeder that announced a plan before it could serve it would
    /// answer the first client with a failure.
    ///
    /// The content is **not** discoverable unless `discoverable` is asked
    /// for: a blind search finds it, and a client that holds the magnet link
    /// downloads it, but the secret of the content is not handed out, so the
    /// content is not downloadable by everybody who finds the title.
    ///
    /// The keywords are what a blind search finds the content by.  They are
    /// the words of the title and the name of the file, and the caller may
    /// add its own.
    pub fn publish(
        &self,
        name: &str,
        data: Vec<u8>,
        keywords: &[String],
        discoverable: bool,
    ) -> Result<PublishOutcome> {
        if data.is_empty() {
            return Err(Error::InvalidArgument(
                "a content without bytes cannot be published".into(),
            ));
        }
        // The buffer that the caller handed over is the cleartext of a whole
        // content.  It is guarded here, so that the path that fails - an
        // announcement that the directory refuses, a plan that does not fit -
        // does not leave it in a freed allocation either; the copy that the
        // store keeps is guarded as well (roadmap item 1.5).
        let data = Zeroizing::new(data);
        // The chunk of a publication is the block of the blinded store: a
        // chunk of the default size of a transfer would not fit into a block
        // pool page, and the store refuses it by name.  A publication is
        // therefore cut in the blocks that the store keeps, which is also
        // what the seeder of the demonstration does.
        let chunk_size =
            crate::torrent::DEFAULT_CHUNK_SIZE.min(crate::storage::POOL_BLOCK_SIZE as u32);
        if data.len() as u64 > chunk_size as u64 * (crate::discovery::MAX_SLOTS as u64) {
            return Err(Error::InvalidArgument(format!(
                "the content is too large: at most {} chunks of {chunk_size} bytes",
                crate::discovery::MAX_SLOTS
            )));
        }
        let descriptor = TorrentDescriptor::from_bytes(name, data.as_slice(), chunk_size);
        descriptor.validate()?;
        // The secret of the content: it travels in the magnet link and in
        // the proof of a chunk request, and it seals the plan.  It is drawn
        // from the random source of the node, so two contents with the same
        // bytes under two names do not share it.
        let mut secret = [0u8; crate::torrent::SECRET_LEN];
        crate::crypto::fill_random(&mut secret)?;
        let mut magnet = Magnet::new(descriptor.info_hash, secret, Some(name.to_string()));
        // The route first: the announcement carries its identifier.
        let route = match self.node.private_route() {
            Some(route) => route,
            None => self
                .node
                .publish_private_route(self.config.privacy.private_hops())?,
        };
        magnet.provider_node = Some(self.node.identity.node_id);
        magnet.provider_route = Some(route.route_id);
        magnet.descriptor_id = Some(crate::torrent::descriptor_id(&descriptor));
        // The keywords of the search: the words of the title, the name of
        // the content and whatever the caller added.  The file name of a
        // published content is its title, so the two do not differ here.
        let mut announced = DiscoveryClient::announce_keywords(name, None);
        for keyword in keywords {
            let normalised = crate::discovery::normalise_keyword(keyword);
            if !normalised.is_empty() && !announced.contains(&normalised) {
                announced.push(normalised);
            }
        }
        // The plan goes to the directory, and the directory hands the slot
        // to the shards.  The secret of the announcement is derived from the
        // content id, so a link that a client builds from the content id
        // alone can check the announcement as well.
        let content_id = self.node.publish_descriptor(
            &crate::torrent::announcement_secret(&descriptor.info_hash),
            &descriptor,
            &announced,
            Some(route.route_id),
        )?;
        if content_id != descriptor.info_hash {
            return Err(Error::Protocol(
                "the directory announced another content id than the plan".into(),
            ));
        }
        // The index grew by the slot of this publication, and the number of
        // the slots is the length of a blind query.  The engine reads the
        // shape again before anything else queries the index: a client that
        // kept the old shape would send a query that no shard holds any
        // more, and its searches would fail until the next start.
        self.refresh_index()?;
        let magnet_uri = magnet.to_uri();
        // The content is in the store before the answer: a client that reads
        // the magnet out of this answer can ask for a chunk immediately.
        {
            let mut served = crate::guard::lock(&*self.provider);
            served.insert(ProviderContent {
                magnet: magnet.clone(),
                descriptor: descriptor.clone(),
                data: SeedPayload::new(data.to_vec()),
                discoverable,
            });
        }
        // The node answers chunks as well, not only descriptors: a publisher
        // that announced a content and cannot serve a chunk of it would be a
        // slot that leads nowhere.
        self.node.set_handler(Arc::new(SeederHandler {
            content: self.provider.clone(),
            seeds: self.seeds.clone(),
            plans: None,
            store: self.store.clone(),
        }));
        Ok(PublishOutcome {
            magnet_uri,
            content_id,
            descriptor_id: magnet.descriptor_id.unwrap_or([0u8; 16]),
            size: descriptor.size,
            chunk_count: descriptor.chunk_count(),
            keywords: announced,
            provider_route: route.route_id,
        })
    }

    /// Withdraw a content that this node published.
    ///
    /// The order is the mirror of the order of a publication: the directory
    /// drops the announcement and hands the withdrawal to the shards, and
    /// only then does the node stop serving the content.  A withdrawal that
    /// the directory refuses leaves the content served and indexed, which is
    /// the truth about it: a publisher that is told that its content is gone
    /// while a client can still download it would act on a lie.
    ///
    /// What a withdrawal does **not** do: it does not reach a client that
    /// already downloaded the bytes - they are on its disk - and it does not
    /// revoke a magnet link, which carries the content id and the secret of
    /// a content that no longer has a provider.  A client that resolves such
    /// a link from then on is told that the content was withdrawn.
    pub fn withdraw(&self, content_id: [u8; crate::torrent::CONTENT_ID_LEN]) -> Result<bool> {
        let withdrew = self.node.withdraw_descriptor(content_id)?;
        {
            let mut served = crate::guard::lock(&*self.provider);
            served.remove(&content_id);
        }
        // The index shrank by the withdrawal?  It did not: a withdrawal is a
        // slot of its own, so the shape of the index did not change.  The
        // client reads it again anyway, because a shard that a withdrawal
        // reached is a shard whose index a search has to see.
        self.refresh_index()?;
        Ok(withdrew)
    }

    /// Whether this node still serves a content.
    pub fn serves(&self, content_id: &[u8; crate::torrent::CONTENT_ID_LEN]) -> bool {
        crate::guard::lock(&*self.provider).get(content_id).is_some()
    }

    /// Read the shape of the index again.
    ///
    /// The discovery client is shared behind an `Arc`, so its shape is
    /// refreshed through a short write of the fields that describe the
    /// index.  A client that searches while an announcement lands sees
    /// either the shape before it or the one after it, never a mixture: the
    /// two are read from the shards and nothing is derived from a local
    /// counter.
    fn refresh_index(&self) -> Result<()> {
        let shape = crate::discovery::read_index_shape(&self.discovery.shards())?;
        self.discovery.apply_shape(shape)
    }

    /// The contents that this node serves.
    pub fn served(&self) -> Vec<ServedSummary> {
        crate::guard::lock(&*self.provider)
            .iter()
            .map(|content| ServedSummary {
                magnet_uri: content.magnet.to_uri(),
                name: content.descriptor.name.clone(),
                content_id: content.descriptor.info_hash,
                size: content.descriptor.size,
                chunk_count: content.descriptor.chunk_count(),
                discoverable: content.discoverable,
            })
            .collect()
    }

    /// Pause a running transfer.
    pub fn pause(&self, id: &str) -> Result<TorrentStatus> {
        let mut torrents = crate::guard::lock(&self.torrents);
        let entry = torrents
            .iter_mut()
            .find(|item| item.status.id == id)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        entry.status.state = TorrentStateKind::Paused;
        Ok(entry.status.clone())
    }

    /// Resume a paused transfer.
    ///
    /// A torrent whose descriptor was never fetched is resolved again: the
    /// first attempt can fail when the provider is temporarily unreachable
    /// and the transfer would never start otherwise.
    ///
    /// The reason of an old failure is cleared: the transfer runs again,
    /// and a reason that describes a run that is over would confuse the
    /// user.
    pub fn resume(&self, id: &str) -> Result<TorrentStatus> {
        {
            let mut torrents = crate::guard::lock(&self.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == id)
                .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
            entry.status.error = None;
            // The attempts that failed before are forgotten: the transfer
            // runs again, and a counter that describes a run that is over
            // would fail the transfer right away.
            entry.failures = 0;
            // The sources are asked again: a seed that offered itself while
            // the transfer was stuck is what the retry is for, and a peer
            // that was gone may be back.
            entry.sources_asked = false;
            entry.dropped.clear();
            if entry.descriptor.is_some() {
                entry.status.state = TorrentStateKind::Downloading;
                return Ok(entry.status.clone());
            }
            entry.status.state = TorrentStateKind::Resolving;
        }
        self.resolve_descriptor(id)
    }

    /// Remove a torrent and wipe its blinded data.
    pub fn cancel(&self, id: &str) -> Result<TorrentStatus> {
        // The lock is held while the blinded data is removed: a chunk that
        // is written at the same time must not survive the cancellation.
        let mut torrents = crate::guard::lock(&self.torrents);
        let index = torrents
            .iter()
            .position(|item| item.status.id == id)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        let status = torrents[index].status.clone();
        // The blinded data is removed first: a cancellation that fails keeps
        // the torrent in the list, so that it can be tried again instead of
        // leaving files behind that nobody knows about.
        //
        // A torrent without a key never wrote anything to the disk, the
        // descriptor was not fetched yet.
        if let Some(storage_key) = torrents[index].storage_key {
            self.store.forget(&storage_key)?;
        }
        // The seed of the content goes with the chunks: a node that was
        // offering a content and cancels it must not be named as a source of
        // it any more.  A peer that asks finds the other seeds of the
        // content, which is the truth about it.
        if let Some(descriptor) = &torrents[index].descriptor {
            let descriptor_id = crate::torrent::descriptor_id(descriptor);
            crate::guard::lock(&self.seeds)
                .retain(|seed| seed.descriptor_id != descriptor_id);
        }
        torrents.remove(index);
        Ok(status)
    }

    /// All known torrents.
    pub fn list_torrents(&self) -> Vec<TorrentStatus> {
        crate::guard::lock(&self.torrents)
            .iter()
            .map(|item| item.status.clone())
            .collect()
    }

    /// Remove every blinded file of this engine and forget the transfers.
    ///
    /// The store of the engine lives on the disk and outlives the engine:
    /// a restart of the client, a change of the privacy level or a crash
    /// leave files behind that the engine does not know any more.  Such a
    /// file cannot be removed with [`Engine::cancel`], because the key that
    /// addresses it is derived from the secret of the content, and the
    /// engine no longer knows the secret.
    ///
    /// The wipe is therefore the way out: it removes every file of the
    /// store and forgets the transfers of the engine.  The user is told
    /// that the transfers are gone.
    ///
    /// The pool of the masks is removed as well: the masks are shared
    /// between the contents, a pool that survives the wipe would still
    /// hold bytes of the content.
    pub fn wipe_store(&self) -> Result<usize> {
        // The lock is held while the store is emptied: a chunk that is
        // written at the same time must not survive the wipe.
        let mut torrents = crate::guard::lock(&self.torrents);
        let forgotten = torrents.len();
        self.store.wipe()?;
        torrents.clear();
        // The seeds point into the store that was just emptied: a node that
        // offered a content and lost its chunks must stop offering it, the
        // next peer that asked would be answered with a failure of the disk.
        crate::guard::lock(&self.seeds).clear();
        Ok(forgotten)
    }

    /// The traffic of the whole overlay.
    ///
    /// The overlay is the directory, the provider and the relays of the in
    /// process network.  Their counters together describe the traffic of a
    /// transfer.
    pub fn overlay_stats(&self) -> OverlayStats {
        let mut stats = OverlayStats::default();
        for node in &self.overlay_nodes {
            let node_stats = node.stats();
            stats.messages += node_stats.messages_sent;
            stats.packets += node_stats.packets_sent;
            stats.bytes += node_stats.bytes_sent;
            stats.layers += node_stats.onion_layers;
            stats.relayed += node_stats.packets_relayed;
        }
        stats
    }

    /// Diagnostics of the running engine.
    pub fn diagnostics(&self) -> Diagnostics {
        let stats = self.node.stats();
        let audit = self.audit();
        // A store that cannot be read is not an empty store: the reason is
        // reported, so that the numbers of the store are not read as
        // "there is nothing on the disk".
        let (store, store_error) = match self.store.stats() {
            Ok(store) => (store, None),
            Err(error) => (StoreStats::default(), Some(error.to_string())),
        };
        Diagnostics {
            privacy: self.config.privacy.as_str().to_string(),
            hops: self.config.privacy.safety_hops() + self.config.privacy.private_hops() + 1,
            frame_size: if self.config.privacy.padding() {
                self.config.frame_size
            } else {
                0
            },
            mid_latency: self.config.privacy.mid_latency(),
            cover_frames: self.config.cover_frames,
            recommended_cover_frames: RECOMMENDED_COVER_FRAMES,
            discovery_mode: self.discovery.mode().label().to_string(),
            index_shards: self.discovery.shard_count(),
            indexed_keywords: self.discovery.keyword_count(),
            routing_table: self.node.routing_table().len(),
            packets_sent: stats.packets_sent,
            packets_relayed: stats.packets_relayed,
            packets_delivered: stats.packets_delivered,
            packets_dropped: stats.packets_dropped,
            store,
            store_error,
            audit,
        }
    }

    /// The forensic audit of the blinded store.
    ///
    /// The audit reads every file of the store, hashes it and searches it
    /// for the plaintext of the known contents.  That is expensive, and
    /// the client reads the diagnostics of the engine every second, so the
    /// report is only computed again when the store or the known contents
    /// have changed.  A report that describes the bytes of the store as
    /// they are now is worth as much as a report that was computed a
    /// moment ago.
    fn audit(&self) -> ForensicsReport {
        let mut known_hashes: Vec<[u8; crate::torrent::CONTENT_ID_LEN]> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        {
            let torrents = crate::guard::lock(&self.torrents);
            for entry in torrents.iter() {
                if let Some(descriptor) = &entry.descriptor {
                    names.push(descriptor.name.clone());
                    for chunk in &descriptor.chunks {
                        known_hashes.push(chunk.hash);
                    }
                }
            }
        }
        let version = self.store.version();
        let mut cache = crate::guard::lock(&self.audit);
        if let Some(cached) = cache.as_ref() {
            if cached.version == version && cached.hashes == known_hashes && cached.names == names
            {
                return cached.report.clone();
            }
        }
        self.audit_runs.fetch_add(1, Ordering::Relaxed);
        match self.store.audit(&known_hashes, &names) {
            Ok(report) => {
                *cache = Some(AuditCache {
                    version,
                    hashes: known_hashes,
                    names,
                    report: report.clone(),
                });
                report
            }
            Err(error) => {
                // A failed audit is not cached: the store may be readable
                // again a moment later, and a report that describes a
                // failure that is over would be read as "not clean" for
                // the whole lifetime of the client.  The report names the
                // reason instead.
                ForensicsReport {
                    clean: false,
                    files_scanned: 0,
                    plaintext_leaks: 0,
                    leaking_files: Vec::new(),
                    min_entropy: 0.0,
                    name_leaks: 0,
                    summary: format!("the audit could not be executed: {error}"),
                }
            }
        }
    }

    /// The number of the forensic audits that were executed.
    ///
    /// The number tells whether the audit of the store was computed again
    /// or whether the last report was used.
    pub fn audit_runs(&self) -> u64 {
        self.audit_runs.load(Ordering::Relaxed)
    }

    /// Check the plan of a content against the announcement of the directory.
    ///
    /// A content is announced to the directory before it is indexed, and the
    /// announcement is sealed to the secret that the content id derives (see
    /// `torrent::announcement_secret`).  The client fetches that blob and
    /// compares the plan with the one that the seeder served: the two have to
    /// be the same content, and the client does not have to trust the seeder
    /// for it.
    ///
    /// The announcement is sealed to the secret that the content id derives,
    /// so the client opens it with the very same derivation and does not
    /// need the magnet secret for it: a search result can check the plan of
    /// the seeder before it knows the secret of the content.
    ///
    /// A content whose plan is not announced is refused by name.  The
    /// demonstration announces every content of its catalogue; a seeder that
    /// serves a content that nobody announced is not trusted by silence.
    fn check_against_announcement(
        &self,
        magnet: &Magnet,
        descriptor: &TorrentDescriptor,
    ) -> Result<()> {
        self.announcement_of(magnet, descriptor).map(|_| ())
    }

    /// Check a plan against its announcement and name the source of it.
    ///
    /// The answer is the route under which the publisher serves the content.
    /// A magnet link that came from a blind search carries no route - the
    /// search result is a link without a provider - so the route of the
    /// announcement is the one the transfer starts with.  A route of zeroes
    /// is a publisher that announced before it published a route: the
    /// client has no source of the link, and the seeds are what it asks for.
    fn announcement_of(
        &self,
        magnet: &Magnet,
        descriptor: &TorrentDescriptor,
    ) -> Result<[u8; 32]> {
        let (blob, alias, provider_route) = self
            .node
            .fetch_announcement(magnet.info_hash)
            .map_err(|error| {
                Error::Protocol(format!(
                    "the content is not announced to the directory: {error}"
                ))
            })?;
        // The secret of an announcement is derived from the content id
        // alone, so the client does not need the magnet secret to check it.
        let announced =
            crate::torrent::open_descriptor(&magnet.descriptor_secret, &blob).map_err(|error| {
                Error::Protocol(format!(
                    "the announcement does not open with the secret of the content: {error}"
                ))
            })?;
        if announced.info_hash != descriptor.info_hash {
            return Err(Error::Protocol(
                "the seeder serves a plan that the directory does not announce".into(),
            ));
        }
        if alias != announced.alias {
            return Err(Error::Protocol(
                "the directory names another public alias than the announced plan".into(),
            ));
        }
        Ok(provider_route)
    }

    /// The route of the publisher of a content, from the directory.
    ///
    /// A magnet link that a blind search returned names no provider: the
    /// search result is the content id and the secret of the announcement,
    /// and the route of the provider is part of the announcement.  The
    /// question is asked once per transfer, before the plan, and a content
    /// that the directory does not hold has no route.
    ///
    /// The route of zeroes of an announcement that was made before the
    /// publisher published a route is not a source: a client that tried it
    /// would try a route that nobody published.
    fn lookup_announcement_route(
        &self,
        content: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<[u8; 32]> {
        match self.node.fetch_announcement(*content) {
            Ok((_, _, route)) if route != [0u8; 32] => Some(route),
            _ => None,
        }
    }

    /// Remember a failure that happened outside of a transfer.
    ///
    /// The reason is written on every transfer that is still running: the
    /// user sees that the transfer does not move and can resume it.
    fn note_failure(&self, message: &str) {
        let mut torrents = crate::guard::lock(&self.torrents);
        for entry in torrents.iter_mut() {
            if entry.status.state == TorrentStateKind::Downloading {
                entry.status.state = TorrentStateKind::Failed;
                entry.status.error = Some(message.to_string());
            }
        }
    }

    /// Fetch the descriptor of a torrent and prepare the transfer.
    fn resolve_descriptor(&self, id: &str) -> Result<TorrentStatus> {
        // The reason of a failure is stored on the torrent, the user can see
        // why the transfer did not start and can try again.
        let outcome = self.resolve_descriptor_inner(id).map_err(|error| {
            // A transfer of a withdrawn content fails at the provider long
            // before it could name the withdrawal: the route of the provider
            // is gone, and the descriptor that the directory held is gone
            // with it.  The index is asked once, and only for a transfer that
            // failed already, so that the user reads the reason that is true
            // instead of the reason that happens to come first.
            // The magnet carries the content id; the guard is released
            // before the index is asked, because a query is a round trip.
            let content = {
                let torrents = crate::guard::lock(&self.torrents);
                torrents
                    .iter()
                    .find(|item| item.status.id == id)
                    .map(|item| item.magnet.info_hash)
            };
            if content.is_some_and(|content| self.content_withdrawn(&content)) {
                crate::discovery::withdrawn_error(None)
            } else {
                error
            }
        });
        match outcome {
            Ok(status) => Ok(status),
            Err(error) => {
                let mut torrents = crate::guard::lock(&self.torrents);
                if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                    entry.status.error = Some(error.to_string());
                }
                Err(error)
            }
        }
    }

    /// Take a content that this node publishes into the list of transfers.
    ///
    /// The publisher of a content holds the bytes already, so its own client
    /// is a peer of that content at once: the descriptor is the one it
    /// announced, and every chunk is complete.  This is not a shortcut of
    /// the anonymity of a transfer - the bytes are the caller's own - it is
    /// what makes the publishing path usable: a user who publishes a file
    /// sees it in the list and serves it, and the client does not send a
    /// request over a private route that points at itself, which the route
    /// check of the transport refuses for good reason.
    ///
    /// The chunks are written into the blinded store like the chunks of any
    /// other transfer, under the key that the secret of the content derives:
    /// a publication is not kept in a second place with a second layout, and
    /// the export of it works like the export of any other content.
    ///
    /// Returns `false` when the content is not one of the served contents.
    fn adopt_own_content(&self, id: &str) -> Result<bool> {
        let (secret, hash) = {
            let torrents = crate::guard::lock(&self.torrents);
            match torrents.iter().find(|item| item.status.id == id) {
                Some(entry) => (entry.magnet.secret, entry.magnet.info_hash),
                None => return Err(Error::NotFound("unknown torrent".into())),
            }
        };
        let content = {
            let served = crate::guard::lock(&*self.provider);
            match served.get(&hash) {
                Some(content) => content.clone(),
                None => return Ok(false),
            }
        };
        if secret == [0u8; crate::torrent::SECRET_LEN] {
            // A link without the secret is a search result: the publisher
            // knows the secret, a client that found the title does not.
            return Ok(false);
        }
        let descriptor = content.descriptor.clone();
        // The bytes of this node are its own, and the checks of a client are
        // still the checks of a client: a descriptor that does not fit
        // together, that describes another content than the link names or
        // that the directory does not announce is refused here as well.  The
        // tests of the provider substitute a plan on purpose, and a plan that
        // is not checked would reach the store of the client.
        descriptor.validate()?;
        descriptor.verify_content_id(&hash)?;
        self.check_against_announcement(&content.magnet, &descriptor)?;
        let storage_key = crate::storage::storage_key(&secret);
        self.store.store_descriptor(&storage_key, &descriptor)?;
        let mut chunks = Vec::with_capacity(descriptor.chunks.len());
        for chunk in &descriptor.chunks {
            let (start, end) = crate::torrent::chunk_range(
                chunk.index,
                descriptor.chunk_size,
                content.data.len(),
            )
            .ok_or_else(|| {
                Error::Protocol("the plan of the published content does not fit its bytes".into())
            })?;
            let data = content.data.slice(start, end);
            // The hash of the chunk is checked before it reaches the store:
            // the store blinds what it is given and does not know the plan.
            if crate::crypto::sha3_512(data.as_slice()) != chunk.hash
                || data.len() != chunk.len as usize
            {
                return Err(Error::Protocol(
                    "the bytes of the served content do not match its plan".into(),
                ));
            }
            let entry = self.store.put_chunk(&storage_key, chunk.index, data.as_slice())?;
            self.store.append_chunk_entry(&storage_key, &entry)?;
            chunks.push(entry);
        }
        let mut torrents = crate::guard::lock(&self.torrents);
        let entry = torrents
            .iter_mut()
            .find(|item| item.status.id == id)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
        entry.storage_key = Some(storage_key);
        entry.descriptor = Some(descriptor.clone());
        entry.completed = chunks.iter().map(|chunk| chunk.index).collect();
        entry.chunks = chunks;
        entry.status.name = descriptor.name.clone();
        entry.status.size = descriptor.size;
        entry.status.chunk_count = descriptor.chunk_count();
        entry.status.completed = entry.completed.len() as u64;
        entry.status.state = TorrentStateKind::Seeding;
        entry.status.error = None;
        drop(torrents);
        // The chunks of the content are in the blinded store now, and the
        // node of a publisher answers the chunk questions out of that store
        // already.  The offer to the directory is not made here: it is a
        // message of the network, and the adoption runs inside the path that
        // resolves a transfer, whose answer is made from a read of the list
        // of the transfers.  The first round of the transfer offers instead
        // (see `pump_transfers`), which is the same path a downloaded
        // content takes, so a publisher and a client are named the same way.
        Ok(true)
    }

    /// The actual work of [`Engine::resolve_descriptor`].
    fn resolve_descriptor_inner(&self, id: &str) -> Result<TorrentStatus> {
        // A content that this node serves is already here: the bytes of a
        // publication are in the store of the served contents, and the
        // transfer is complete from the first moment.  Asking the provider
        // for them would be a request to this node over a private route
        // that this node did not build for itself, and the answer of the
        // route check is right: a node cannot use its own route.
        if self.adopt_own_content(id)? {
            return self
                .list_torrents()
                .into_iter()
                .find(|item| item.id == id)
                .ok_or_else(|| Error::NotFound("unknown torrent".into()));
        }
        let (magnet, provider_route, descriptor_id) = {
            let torrents = crate::guard::lock(&self.torrents);
            let entry = torrents
                .iter()
                .find(|item| item.status.id == id)
                .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
            (
                entry.magnet.clone(),
                entry.magnet.provider_route,
                entry.magnet.descriptor_id,
            )
        };
        // A link without a provider - the link that a blind search returns -
        // has no route of its own, and the directory is where the routes
        // are: the announcement carries the route of the publisher, and the
        // seeds carry theirs.  A link that carries a provider is used as it
        // is, that is what the holder of the link chose.
        let route_id = match provider_route {
            Some(route) => route,
            None => {
                let announced = self.lookup_announcement_route(&magnet.info_hash);
                match announced {
                    Some(route) => {
                        let mut torrents = crate::guard::lock(&self.torrents);
                        if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                            entry.magnet.provider_route = Some(route);
                        }
                        route
                    }
                    None => {
                        // Nothing to resolve: either the index never held the
                        // content or the publisher took it back.  The two are
                        // different answers, and only one of them tells the
                        // user to wait for a provider.
                        let error = if self.content_withdrawn(&magnet.info_hash) {
                            crate::discovery::withdrawn_error(None)
                        } else {
                            Error::InvalidArgument(
                                "the magnet carries no provider route".into(),
                            )
                        };
                        let mut torrents = crate::guard::lock(&self.torrents);
                        if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                            entry.status.state = TorrentStateKind::Failed;
                            entry.status.error = Some(error.to_string());
                        }
                        return Err(error);
                    }
                }
            }
        };
        // The plan is asked for by its identifier, and a link that names no
        // plan is a link that the search of this client did not fill in.
        // The route is resolved first: a content that nobody serves has no
        // source to ask at all, and that is the reason the user has to read -
        // a missing plan is a reason only once there is a peer to ask.
        let descriptor_id = descriptor_id
            .ok_or_else(|| Error::InvalidArgument("the magnet carries no descriptor id".into()))?;

        // The plan is asked of the sources of the content, the source of the
        // link first: a content that the publisher serves and a seed of it
        // serve the same plan, and a source that stops answering - a
        // publisher that went offline - must not end the transfer (item
        // 3.1).  The further sources are asked for before the first plan is
        // fetched, so that the descriptor and the chunks of the transfer ask
        // the same list.
        let mut routes: Vec<[u8; 32]> = vec![route_id];
        let mut compiled: Vec<CompiledRoute> = Vec::new();
        for extra in self.node.fetch_seeds(magnet.info_hash).unwrap_or_default() {
            if !routes.contains(&extra) {
                routes.push(extra);
            }
        }

        let mut answer = None;
        let mut failure = None;
        let mut answered = None;
        for route in &routes {
            // A route that cannot be fetched is a source that is gone: the
            // next one is tried instead of failing the transfer on it.
            let private = match self.node.fetch_private_route(*route) {
                Ok(private) => private,
                // The route of a source that is in the list of this client
                // is kept in the node: a seed that published its route
                // after the directory handed the list out is reached with
                // it, and a source that this node *is* answers itself.
                Err(error) => match self.own_route(*route) {
                    Some(private) => private,
                    None => {
                        failure = Some(error);
                        continue;
                    }
                },
            };
            let built = self.node.build_compiled_route(&private);
            match self.node.request(
                &built.hops(),
                RequestPayload::Descriptor { descriptor_id },
                self.node.config.request_timeout,
            ) {
                Ok(Message::Response {
                    payload: ResponsePayload::Descriptor { blob, secret },
                    ..
                }) => {
                    answer = Some((blob, secret));
                    answered = Some(*route);
                    compiled.push(built);
                    break;
                }
                Ok(Message::Error { message, .. }) => {
                    failure = Some(Error::Protocol(message));
                }
                Ok(unexpected) => {
                    crate::node::discard_response(unexpected);
                    failure = Some(Error::Protocol("unexpected descriptor response".into()));
                }
                Err(error) => {
                    failure = Some(error);
                }
            }
        }
        let (blob, secret) = match answer {
            Some((blob, secret)) => (blob, secret),
            None => {
                let error = failure.unwrap_or_else(|| {
                    Error::NotFound("no source of the content answered".into())
                });
                let mut torrents = crate::guard::lock(&self.torrents);
                if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                    entry.status.state = TorrentStateKind::Failed;
                    entry.status.error = Some(error.to_string());
                }
                return Err(error);
            }
        };
        let compiled = compiled.pop().expect("the source that answered is kept");

        // The descriptor is encrypted with the magnet secret.  A client that
        // discovered the content blindly receives the secret inside the
        // encrypted tunnel, a client that got a magnet link already knows it.
        //
        // A content that is not discoverable never hands out its secret: the
        // client needs the magnet link, otherwise it could not decrypt the
        // descriptor anyway.  The reason is stated instead of a cryptic
        // authentication failure.
        let secret = match secret.or(Some(magnet.secret)) {
            Some(secret) if secret != [0u8; crate::torrent::SECRET_LEN] => secret,
            _ => {
                return Err(Error::Protocol(
                    "the content is not public: the magnet link with the secret is needed"
                        .into(),
                ))
            }
        };
        // The helper wipes the local copy of the derived key and the
        // buffer of the cleartext once the descriptor has been parsed out
        // of it.
        let descriptor: TorrentDescriptor = crate::torrent::open_descriptor(&secret, &blob)?;
        if descriptor.version != crate::torrent::DESCRIPTOR_VERSION {
            return Err(Error::Protocol(format!(
                "the descriptor has version {}, this client speaks version {}",
                descriptor.version,
                crate::torrent::DESCRIPTOR_VERSION
            )));
        }
        // The descriptor comes from the provider: its plan has to fit
        // together before the client acts on it.  A descriptor with a size
        // that does not match its chunk list or with chunk indices that
        // skip a chunk is refused here, with a reason the user can see.
        descriptor.validate()?;
        // The descriptor has to belong to the content that was asked for.
        // A provider knows the secret of its content and could seal a
        // descriptor of another content: without this check the client
        // would store the chunks of the wrong content under the name of the
        // content it wanted.
        descriptor.verify_content_id(&magnet.info_hash)?;
        // The plan of the seeder is not enough: the directory holds the plan
        // that the publisher announced, and the two have to be the same
        // content.  A seeder can serve any plan it likes, and a client that
        // only trusted it would download the bytes of the seeder under the
        // name of the content it asked for.  The check comes after the
        // identity of the plan, so that a plan of another content is named
        // as such and not as an unannounced one.
        self.check_against_announcement(&magnet, &descriptor)?;

        // The plan of the content is kept in this block, and the lock of the
        // transfers is released before a route is fetched: the fetch is a
        // request of the overlay, and a request is answered by the nodes of
        // this engine.  A second lock of the same mutex is a panic that ends
        // the process of the browser build, where a lock cannot be taken
        // twice by the same thread.
        let ordered: Vec<[u8; 32]> = {
            let mut torrents = crate::guard::lock(&self.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == id)
                .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
            entry.descriptor = Some(descriptor.clone());
            entry.magnet.secret = secret;
            // The secret is known now, so the key of the blinded store can be
            // derived from it.  Every chunk is blinded under this key, and
            // the names of the files cannot be computed from the public
            // content id any more.
            let storage_key = crate::storage::storage_key(&secret);
            // The descriptor of the content is written once.  The entries of
            // the chunks are appended to the journal of the content, so the
            // metadata is not rewritten after every chunk and the cost of a
            // transfer stays linear in the number of chunks.
            self.store.store_descriptor(&storage_key, &descriptor)?;
            entry.storage_key = Some(storage_key);
            entry.status.name = descriptor.name.clone();
            entry.status.size = descriptor.size;
            entry.status.chunk_count = descriptor.chunk_count();
            entry.status.state = TorrentStateKind::Downloading;
            // The reason of the last failure is not shown any more.
            entry.status.error = None;
            // The attempts that failed before are forgotten: the transfer
            // starts again.
            entry.failures = 0;
            entry.route = Some(compiled);
            // The link of the transfer names the source that answered: a
            // retry after a failure starts with a source that exists
            // instead of the one that was gone.
            if let Some(answered) = answered {
                entry.magnet.provider_route = Some(answered);
            }
            // The other sources of the content are the alternates of the
            // transfer: the rounds rotate over them, so the chunks of a
            // content come from several peers and a source that stops
            // answering costs one round and not the transfer (item 3.1).
            // The route that answered is the route of the round, and the
            // full list is asked again when it stops answering.
            entry.alternates.clear();
            entry.source = 0;
            entry.dropped.clear();
            entry.sources_asked = false;
            // The source that answered the plan is asked first, the others
            // follow: the dead source of a link costs one round of a
            // rotation and not the transfer.
            let primary = entry.route.as_ref().map(|route| route.route_id());
            let mut ordered: Vec<[u8; 32]> = primary.into_iter().collect();
            for route in routes.iter() {
                if !ordered.contains(route) {
                    ordered.push(*route);
                }
            }
            ordered
        };
        // The routes are fetched with no lock of this engine held: every one
        // of them is a request of its own, and a node that asked the
        // directory with the list of its transfers in hand would hold it for
        // the whole timeout of a source that is gone - and would take the
        // lock of the list a second time, because the handler of a peer reads
        // the list to find the plan of a seed.
        let alternates: Vec<CompiledRoute> = ordered
            .iter()
            .filter_map(|route| {
                let private = self.node.fetch_private_route(*route).ok()?;
                Some(self.node.build_compiled_route(&private))
            })
            .collect();
        {
            let mut torrents = crate::guard::lock(&self.torrents);
            if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                entry.alternates = alternates;
            }
        }
        self.list_torrents()
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| Error::NotFound("unknown torrent".into()))
    }

    /// Offer a content that this client holds to the peers of the overlay.
    ///
    /// A client that holds every chunk of a content is a second source of
    /// it (item 3.1): the peers that ask the directory where the content can
    /// be had find this client next to the publisher, and they download from
    /// both.  The offer has three parts and the order matters:
    ///
    /// 1. the node publishes a route of its own, because a peer has to be
    ///    able to ask for a chunk without learning the address of the seed;
    /// 2. the seed is recorded, so that the handler of this client answers
    ///    the peer before the offer names it;
    /// 3. the directory is told the route of the seed, and it answers the
    ///    clients that look the content up with the seed as well.
    ///
    /// The plan does **not** travel with the offer.  The directory keeps the
    /// plan that the publisher announced, sealed to the secret that belongs
    /// to the content id; a seed that announced a plan of its own could hand
    /// out another plan under the name of the content, and the clients that
    /// check the plan against the announcement would be the only ones to
    /// notice.  A seed of a content whose publisher did not announce it is
    /// therefore recorded and served - the holder of a magnet link reaches
    /// it - but it is not offered to the directory, because the directory
    /// would have no plan to hand out with it.
    ///
    /// Nothing of this is done here: the content is queued, and the
    /// beginning of the next round does the three parts
    /// (`make_pending_offers`).  A request of the overlay is answered by the
    /// nodes that this engine moves, so a round that waited for its own
    /// offer would wait for itself - in the browser that is the same thread,
    /// and the lock of the transfers would be taken twice.
    fn queue_seed(&self, content_id: [u8; crate::torrent::CONTENT_ID_LEN]) -> Result<()> {
        crate::guard::lock(&self.pending_offers).push(content_id);
        Ok(())
    }

    /// Request the next missing chunks of every running transfer.
    ///
    /// The chunks of a transfer are asked for in **batches**: one message
    /// carries the request of several chunks and one message carries their
    /// answer.  The number of messages - and with it the number of delays
    /// of the mid latency shaping and the number of onion headers - does
    /// not grow with the number of chunks, which is what limits the
    /// throughput of a transfer.
    fn pump_transfers(&self) {
        // Cover traffic: a round that asks for chunks is one session.  The
        // session is opened before the first request of the round and closed
        // after the last one, so the level of the session is compared with
        // what this round needed and not with the history of the node.  The
        // hops of the first route of the round carry the cover frames; the
        // route of the last one is not part of the secret, only its shape.
        let mut session: Option<Vec<crate::transport::RouteHop>> = None;
        struct Candidate {
            id: String,
            /// The chunks that are missing, in order.
            missing: Vec<u64>,
            /// The sources of the content, in the order of this round.
            routes: Vec<CompiledRoute>,
            /// The proofs of the missing chunks.
            proofs: Vec<[u8; 32]>,
        }
        let candidates: Vec<Candidate> = {
            let torrents = crate::guard::lock(&self.torrents);
            torrents
                .iter()
                .filter(|item| item.status.state == TorrentStateKind::Downloading)
                .map(|item| {
                    let mut missing: Vec<u64> = Vec::new();
                    let mut proofs: Vec<[u8; 32]> = Vec::new();
                    let count = item
                        .descriptor
                        .as_ref()
                        .map(|descriptor| descriptor.chunk_count())
                        .unwrap_or(0);
                    if let Some(descriptor) = &item.descriptor {
                        // The batch is bounded by the number of chunks and
                        // by the number of bytes: the answer of a batch has
                        // to fit into the budget of the reassembly buffer of
                        // the receiver - and, when this client asks over a
                        // reply box, into a letter.  The budget is read from
                        // the way home and not guessed here, so that a
                        // narrower answer never meets a request that was
                        // wider than its way home.
                        let per_chunk = descriptor.chunk_size.max(1) as usize;
                        let budget = if self.node.config.concealed_reply {
                            crate::node::MAX_CONCEALED_BATCH_BYTES
                        } else {
                            crate::node::MAX_BATCH_BYTES
                        };
                        let limit = crate::node::MAX_CHUNK_BATCH
                            .min((budget / per_chunk).max(1));
                        let mut index = 0u64;
                        while index < count && missing.len() < limit {
                            if !item.completed.contains(&index) {
                                missing.push(index);
                                // The seeder only hands out a chunk to a peer
                                // that proves that it knows the secret of
                                // the content.  The secret arrived with the
                                // encrypted descriptor.
                                proofs.push(crate::torrent::chunk_proof(
                                    &item.magnet.secret,
                                    &descriptor.info_hash,
                                    index,
                                ));
                            }
                            index += 1;
                        }
                    }
                    // The round asks one of the sources of the content:
                    // the peers that hold it rotate, so the chunks of a
                    // transfer come from several of them and no single peer
                    // sees the whole transfer.  A content with one source -
                    // the usual case of a link that was just published -
                    // asks that one every round.
                    Candidate {
                        id: item.status.id.clone(),
                        missing,
                        routes: Engine::sources_of_round(
                            item.route.clone(),
                            &item.alternates,
                            item.source,
                        ),
                        proofs,
                    }
                })
                .collect()
        };
        for candidate in candidates {
            let Candidate {
                id,
                missing,
                routes,
                mut proofs,
            } = candidate;
            if missing.is_empty() {
                // Every chunk of the content is stored, the transfer is
                // finished and the client seeds the content from now on
                // (item 3.1).  A seed offers a route of its own, which it
                // publishes the way a publisher does, and it tells the
                // directory about its own route and about the sources it
                // downloaded from.
                let offer = {
                    let mut torrents = crate::guard::lock(&self.torrents);
                    match torrents.iter_mut().find(|item| item.status.id == id) {
                        Some(entry) if !entry.seeded => {
                            entry.status.state = TorrentStateKind::Seeding;
                            match (&entry.descriptor, entry.storage_key) {
                                (Some(descriptor), Some(_)) => {
                                    let content_id = descriptor.info_hash;
                                    // The offer is counted as made before it
                                    // is made: the round that runs while the
                                    // offer is queued (a request of this
                                    // round moves the nodes of the overlay)
                                    // must not queue the same content again.
                                    entry.seeded = true;
                                    Some(content_id)
                                }
                                _ => None,
                            }
                        }
                        Some(entry) => {
                            entry.status.state = TorrentStateKind::Seeding;
                            None
                        }
                        None => None,
                    }
                };
                if let Some(content_id) = offer {
                    // A failure of the offer is not a failure of the
                    // transfer: the client holds the bytes, it only cannot
                    // be named as a source yet.  The offer is queued, and the
                    // beginning of the next round makes it.
                    let _ = self.queue_seed(content_id);
                }
                continue;
            }
            if routes.is_empty() {
                // No source of the content is known: the transfer cannot
                // ask anybody.  The failure is counted like the failure of a
                // source, so the transfer fails with a reason the user can
                // read instead of waiting forever.
                self.note_transfer_failure(&id, "the content has no source to ask");
                continue;
            }
            // The first request of the round opens the session of cover
            // traffic; `close_session` fills the rest of it below.
            if self.config.cover_frames > 0 && session.is_none() {
                self.node.begin_session();
                session = Some(routes[0].hops());
            }
            let first = proofs.remove(0);
            let extra: Vec<crate::node::ChunkRequest> = missing
                .iter()
                .skip(1)
                .zip(proofs.iter())
                .map(|(index, proof)| crate::node::ChunkRequest {
                    index: *index,
                    proof: *proof,
                })
                .collect();
            // The sources of the content are tried in the order of this
            // round: a source that does not answer, or that answers without
            // a chunk, costs its own timeout and not the transfer (item
            // 3.1).  A content with one source asks it once and fails the
            // way it did before, because there is nothing else to ask.
            let mut attempt = Err(Error::NotFound(
                "the content has no source to ask".into(),
            ));
            let mut answered = false;
            for route in &routes {
                let hops = route.hops();
                match self.node.request(
                    &hops,
                    RequestPayload::Chunk {
                        index: missing[0],
                        proof: first,
                        extra: extra.clone(),
                    },
                    self.node.config.request_timeout,
                ) {
                    Ok(response) => {
                        attempt = Ok(response);
                        answered = true;
                    }
                    Err(error) => {
                        // The source is dropped from the rotation of this
                        // transfer: the client cannot tell a peer that is
                        // gone from a peer that does not want to answer.
                        self.drop_route(&id, route.route_id());
                        attempt = Err(error);
                    }
                }
                if answered {
                    break;
                }
            }
            let response = match attempt {
                Ok(response) => response,
                Err(error) => {
                    // Every source of this round failed.  The directory is
                    // asked for the peers that downloaded the content, and
                    // the transfer goes on if one of them is new: a content
                    // whose publisher went away can still be had (item 3.1).
                    if self.learn_sources(&id) {
                        continue;
                    }
                    // No source left.  A few attempts in a row mean that the
                    // content is not reachable: the transfer is failed with
                    // a reason the user can see, and it stops holding up the
                    // other transfers while it waits for a timeout.
                    self.note_transfer_failure(&id, &error.to_string());
                    continue;
                }
            };
            // The answer of a batch carries every chunk that the provider
            // was able to serve.  A provider of the first protocol version
            // answers with the single chunk that was asked for.
            let chunks = match ProviderAnswer::read(response) {
                ProviderAnswer::Chunks(chunks) => chunks,
                // A refusal of the seeder is not a hiccup: the reason is
                // shown and the transfer can be retried.
                ProviderAnswer::Refused(message) => {
                    let mut torrents = crate::guard::lock(&self.torrents);
                    if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                        entry.status.state = TorrentStateKind::Failed;
                        entry.status.error = Some(message.clone());
                    }
                    continue;
                }
                // The provider answered with a message the client did not
                // ask for.  That is not progress either: a provider that
                // answers with something else would keep the transfer
                // waiting for the whole lifetime of the client without
                // ever telling anybody that it is stuck.  The attempt is
                // counted like every other attempt that did not bring a
                // chunk.
                ProviderAnswer::Unexpected => {
                    self.note_transfer_failure(
                        &id,
                        "the provider answered with something that is not a chunk",
                    );
                    continue;
                }
            };
            if chunks.is_empty() {
                // The source answered, but it did not send a single chunk.
                // That is not progress: a source that answers with nothing is
                // as gone as a source that does not answer at all, and the
                // transfer would wait for it for the whole lifetime of the
                // client without ever telling anybody that it is stuck.  The
                // sources of this round were all tried already, so the
                // directory is asked for the peers that hold the content.
                for route in &routes {
                    self.drop_route(&id, route.route_id());
                }
                if self.learn_sources(&id) {
                    continue;
                }
                self.note_transfer_failure(&id, "the provider answered without a chunk");
                continue;
            }
            // The source answered with a chunk: the transfer made progress
            // and the attempts that failed before are forgotten.  The next
            // round asks the next source of the content, so the chunks of a
            // transfer are spread over the peers that hold it.
            self.note_transfer_progress(&id);
            self.advance_source(&id);
            for (index, data) in chunks {
                if let Err(error) = self.store_chunk(&id, index, &data) {
                    let mut torrents = crate::guard::lock(&self.torrents);
                    if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                        entry.status.state = TorrentStateKind::Failed;
                        entry.status.error = Some(error.to_string());
                    }
                }
            }
        }
        // The round is over: the rest of the session is cover traffic.  A
        // round that sent nothing sends nothing here either - the session
        // was never opened.
        if let Some(hops) = session {
            // A cover frame that cannot be built ends the session instead of
            // failing the transfer: the chunks of the round are already on
            // their way, and the reason would be a reason about the cover.
            let _ = self.node.close_session(&hops);
        }
    }

    /// The sources that the next round of a transfer asks.
    ///
    /// The route of the link comes first, because it is the source that the
    /// holder of the link chose, and the seeds of the directory follow.  A
    /// content with one source - the usual case of a link that was just
    /// published - asks that one every round, exactly as before item 3.1: a
    /// rotation with nothing to rotate over is not a rotation.
    ///
    /// A source whose fetch failed is dropped from the list of the transfer
    /// (`drop_failed_source`), so the next round has one candidate fewer.
    fn sources_of_round(
        route: Option<CompiledRoute>,
        alternates: &[CompiledRoute],
        source: usize,
    ) -> Vec<CompiledRoute> {
        let mut ordered: Vec<CompiledRoute> = route.into_iter().collect();
        for alternate in alternates {
            if !ordered
                .iter()
                .any(|held| held.route_id() == alternate.route_id())
            {
                ordered.push(alternate.clone());
            }
        }
        if ordered.len() <= 1 {
            return ordered;
        }
        // The rotation starts at the source of this round and wraps around:
        // the route of the link is not special any more once the content has
        // more than one source, and a dead source costs one round instead of
        // the whole transfer.
        let count = ordered.len();
        let start = source % count;
        ordered.rotate_left(start);
        ordered
    }

    /// Count an attempt of a transfer that failed.
    ///
    /// A provider that does not answer is counted, and a transfer that
    /// failed several times in a row is failed with a reason the user can
    /// see.  Without the counter a transfer would wait for a provider
    /// that is gone for the whole lifetime of the client, without ever
    /// telling anybody that it is stuck.
    fn note_transfer_failure(&self, id: &str, reason: &str) {
        let mut torrents = crate::guard::lock(&self.torrents);
        let entry = match torrents.iter_mut().find(|item| item.status.id == id) {
            Some(entry) => entry,
            None => return,
        };
        entry.failures += 1;
        if entry.failures < MAX_TRANSFER_FAILURES {
            return;
        }
        entry.status.state = TorrentStateKind::Failed;
        entry.status.error = Some(format!(
            "the provider did not answer {} times in a row: {reason}",
            entry.failures
        ));
    }

    /// Drop a source that did not answer from the transfer.
    ///
    /// A source that does not answer a round is not asked again by this
    /// transfer: the client cannot tell a peer that is gone from a peer that
    /// does not want to answer, and a round that asks it again would be the
    /// timeout again.  The list of the sources is asked from the directory
    /// again the next time a source is missing, and the dropped route is not
    /// handed back by that answer (`learn_sources`).
    fn drop_route(&self, id: &str, route: [u8; 32]) {
        let mut torrents = crate::guard::lock(&self.torrents);
        let entry = match torrents.iter_mut().find(|item| item.status.id == id) {
            Some(entry) => entry,
            None => return,
        };
        if !entry.dropped.contains(&route) {
            entry.dropped.push(route);
        }
        entry.alternates.retain(|held| held.route_id() != route);
        // The route of the link is the source of the magnet: it stays where
        // it is, because the link of the transfer names it and a retry of
        // the transfer starts there.  It is not asked again by a round of
        // this transfer, which is what the list of the failures says.
        if entry.source >= entry.alternates.len() {
            entry.source = 0;
        }
    }

    /// Move the transfer to its next source after a round that worked.
    ///
    /// The round that brought chunks moves on to the next source: the
    /// chunks of a content are spread over the peers that hold it, so no
    /// single peer sees the whole transfer (item 3.1).  A content with one
    /// source keeps asking that one.
    fn advance_source(&self, id: &str) {
        let mut torrents = crate::guard::lock(&self.torrents);
        if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
            entry.source = entry.source.wrapping_add(1);
        }
    }

    /// The published route of this node, when the caller names its id.
    ///
    /// The route of the node itself answers a list of sources that names the
    /// node - the client that offered a seed answers the question about its
    /// own chunk itself, and it does not go through the network for it.
    fn own_route(&self, route_id: [u8; 32]) -> Option<crate::transport::PrivateRoute> {
        let route = self.node.private_route()?;
        if route.route_id != route_id {
            return None;
        }
        Some(route)
    }

    /// Ask the directory for the further sources of a content.
    ///
    /// The sources are the peers that downloaded the content and offered
    /// themselves.  The directory is asked at most once per transfer: a
    /// client that asked on every failed round would turn a content with
    /// one source into a stream of requests that the directory can count.
    /// The primary route of the link is part of the answer, and it is kept
    /// as it is: the answer does not replace the source of the magnet.
    fn learn_sources(&self, id: &str) -> bool {
        let (content_id, known, asked) = {
            let torrents = crate::guard::lock(&self.torrents);
            let entry = match torrents.iter().find(|item| item.status.id == id) {
                Some(entry) => entry,
                None => return false,
            };
            if entry.descriptor.is_none() {
                return false;
            }
            let known: Vec<[u8; 32]> = entry.alternates.iter().map(|route| route.route_id()).collect();
            (
                entry.magnet.info_hash,
                known,
                entry.sources_asked,
            )
        };
        if asked {
            return false;
        }
        // The flag is set before the directory is asked: a directory that
        // does not answer must not turn every round into another request.
        {
            let mut torrents = crate::guard::lock(&self.torrents);
            if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                entry.sources_asked = true;
            }
        }
        let routes = match self.node.fetch_seeds(content_id) {
            Ok(routes) => routes,
            Err(_) => Vec::new(),
        };
        let dropped = {
            let torrents = crate::guard::lock(&self.torrents);
            torrents
                .iter()
                .find(|item| item.status.id == id)
                .map(|entry| entry.dropped.clone())
                .unwrap_or_default()
        };
        let mut added = false;
        for route in routes {
            if known.contains(&route) || dropped.contains(&route) {
                continue;
            }
            // A route that cannot be fetched is skipped: the directory may
            // hold a seed of a route that is gone, and one stale seed must
            // not end the list of the others.
            let private = match self.node.fetch_private_route(route) {
                Ok(private) => private,
                Err(_) => continue,
            };
            let compiled = self.node.build_compiled_route(&private);
            let mut torrents = crate::guard::lock(&self.torrents);
            if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
                if !entry.alternates.iter().any(|held| held.route_id() == route) {
                    entry.alternates.push(compiled);
                    added = true;
                }
            }
        }
        if !added {
            // Nothing new came back: the question is not asked again until
            // the transfer is resumed.  A directory that holds no seed of a
            // content is asked once, not once per round.
            return false;
        }
        added
    }

    /// Forget the attempts of a transfer that failed.
    ///
    /// The provider answered: the transfer makes progress again.
    fn note_transfer_progress(&self, id: &str) {
        let mut torrents = crate::guard::lock(&self.torrents);
        if let Some(entry) = torrents.iter_mut().find(|item| item.status.id == id) {
            entry.failures = 0;
        }
    }

    fn store_chunk(&self, id: &str, index: u64, data: &[u8]) -> Result<()> {
        // A chunk that arrives after the engine was stopped is dropped: the
        // engine that is stopped does not own the store any more, and a
        // file that is written behind the back of a new engine would stay
        // on the disk without anybody knowing its name.
        if self.stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // The lock is held while the chunk is written.  A cancellation that
        // runs at the same time must not be able to remove the files of a
        // chunk that is written afterwards: such a file would stay on the
        // disk forever, because the torrent is gone and nobody knows the
        // name of the file any more.
        let mut torrents = crate::guard::lock(&self.torrents);
        let entry = match torrents.iter_mut().find(|item| item.status.id == id) {
            Some(entry) => entry,
            None => return Ok(()),
        };
        let descriptor = match &entry.descriptor {
            Some(descriptor) => descriptor,
            None => return Ok(()),
        };
        // Without the secret there is no key, and without a key nothing is
        // written to the disk.
        let storage_key = match entry.storage_key {
            Some(key) => key,
            None => return Ok(()),
        };
        // The chunk has to be described by the descriptor and it has to match
        // its hash.  A chunk that does not is never counted as transferred
        // and never written: the check happens before the chunk reaches the
        // disk, so a rejected chunk never leaves a file behind.
        //
        // The hash is read without copying the descriptor: the descriptor of
        // a content with many chunks is big and it must not be copied for
        // every chunk.
        let expected = descriptor
            .chunks
            .iter()
            .find(|chunk| chunk.index == index)
            .map(|chunk| chunk.hash)
            .ok_or_else(|| {
                Error::Protocol("the chunk is not part of the descriptor".into())
            })?;
        if crate::crypto::sha3_512(data) != expected {
            return Err(Error::Crypto(
                "the chunk does not match the hash of the descriptor".into(),
            ));
        }
        let chunk_entry = self.store.put_chunk(&storage_key, index, data)?;
        let mut chunks = entry.chunks.clone();
        // A chunk that is stored again replaces its entry: the masks are
        // picked at random, so the entry has to describe the file that is
        // on the disk now.
        chunks.retain(|item| item.index != index);
        chunks.push(chunk_entry.clone());
        // The entry of the chunk is written before the chunk counts as
        // transferred: a chunk that is not described cannot be
        // reconstructed.  The entry is appended to the journal of the
        // content, the metadata is not rewritten after every chunk.
        self.store.append_chunk_entry(&storage_key, &chunk_entry)?;
        entry.completed.insert(index);
        entry.status.completed = entry.completed.len() as u64;
        // The transfer runs again, the reason of the last failure is not
        // shown any more.
        entry.status.error = None;
        entry.chunks = chunks;
        Ok(())
    }

    /// Reconstruct a finished torrent into a file.
    ///
    /// This is the single documented place where cleartext is written to disk.
    pub fn export(&self, id: &str, target: &std::path::Path) -> Result<u64> {
        let (storage_key, descriptor, completed) = {
            let torrents = crate::guard::lock(&self.torrents);
            let entry = torrents
                .iter()
                .find(|item| item.status.id == id)
                .ok_or_else(|| Error::NotFound("unknown torrent".into()))?;
            let descriptor = entry
                .descriptor
                .clone()
                .ok_or_else(|| Error::NotFound("the descriptor was not fetched yet".into()))?;
            let storage_key = entry
                .storage_key
                .ok_or_else(|| Error::NotFound("the descriptor was not fetched yet".into()))?;
            (storage_key, descriptor, entry.completed.clone())
        };
        if (completed.len() as u64) < descriptor.chunk_count() {
            return Err(Error::InvalidArgument("the transfer is not complete".into()));
        }
        // The descriptor comes from the provider, so its numbers are not
        // trusted for an allocation: the file is written chunk by chunk and
        // the number of written bytes is counted, never reserved.
        descriptor.validate()?;
        let stored = self.store.load_descriptor(&storage_key)?;
        // The file is written next to the target and moved into place at the
        // end.  A failure in the middle must not leave a half written file
        // of cleartext behind.
        let temporary = export_temporary_path(target);
        match write_export(&self.store, &storage_key, &descriptor, &stored, &temporary) {
            Ok(bytes) => {
                move_into_place(&temporary, target)?;
                Ok(bytes)
            }
            Err(error) => {
                // The cleartext of a half written file must not stay on the
                // disk.  A file that could not be removed is named, so
                // that the user knows that cleartext is left where it
                // should not be.
                match std::fs::remove_file(&temporary) {
                    Ok(()) => Err(error),
                    // The file was never written: there is nothing to
                    // remove and nothing to report.
                    Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(error),
                    Err(cleanup) => Err(Error::Io(std::io::Error::new(
                        cleanup.kind(),
                        format!(
                            "{error} - the half written file at {} could not be removed: {cleanup}",
                            temporary.display()
                        ),
                    ))),
                }
            }
        }
    }
}

/// Counter that keeps the name of the temporary file of an export unique.
static EXPORT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ask the index of an engine for the numbers that a query needs.
///
/// The shape of the index, its parameters and the commitment of the directory
/// are read before the first query, and every one of them is a request of the
/// client.  The step is named in the reason of a start that fails here.
fn probe_index(
    client: &Arc<Node>,
    discovery: &Arc<crate::discovery::DiscoveryClient>,
) -> Result<()> {
    let _ = client;
    discovery
        .resolve_keyword("blackbox")
        .map(|_| ())
        .map_err(|error| {
            // The shape of the index is the first thing a query reads, and
            // it is a request like every other one.
            crate::Error::Protocol(format!(
                "the start did not read the index: {error}"
            ))
        })
}

/// Ask the directory of an engine for the nodes of its overlay.
///
/// The routing table of a client is what it can ask: without the list, the
/// only node it knows is the directory, and every request of it fails in a
/// way that names the box and not the missing table.  The step is therefore
/// named in the reason of a start that fails here.
/// A compact account of what the nodes of an overlay counted.
///
/// The reason of a failure is read from a log or from an annotation that is
/// cut after a few hundred characters, so the account is short and it stands
/// in front of the failure and not behind it.
fn overlay_summary(nodes: &[Arc<Node>]) -> String {
    let mut summary = String::new();
    for (index, node) in nodes.iter().enumerate() {
        let stats = node.stats();
        if index > 0 {
            summary.push(' ');
        }
        summary.push_str(&format!(
            "{index}:recv={},relay={},drop={},ans={},dep={},col={},und={},box={},dropbox={},ref={},reasm={},netdrop={},wait={},tun={}{}",
            stats.packets_received,
            stats.packets_relayed,
            stats.packets_dropped,
            stats.boxes_answered,
            stats.boxes_deposited,
            stats.boxes_collected,
            stats.boxes_undelivered,
            node.letterbox_len(),
            stats.boxes_dropped,
            stats.answers_refused,
            node.reassembling(),
            node.wire_counts().0,
            node.wire_counts().1,
            match &stats.tunnel_error {
                Some(reason) => reason.as_str(),
                None => "-",
            },
            match (&stats.last_box_failure, &stats.last_answer_error) {
                (Some(reason), _) => format!(",last={reason}"),
                (None, Some(error)) => format!(",err={error}"),
                (None, None) => String::new(),
            }
        ));
    }
    summary
}

fn node_list(client: &Arc<Node>, nodes: &[Arc<Node>]) -> Result<()> {
    client.refresh_routing_table().map(|_| ()).map_err(|error| {
        // The client cannot name the peer that did not answer - that is the
        // point of a box - so the reason of the start carries what the nodes
        // of this overlay counted: a letter that no relay kept is a fault of
        // the answering side and a box that was asked and was empty is a
        // fault of the collection.
        crate::Error::Protocol(format!(
            "the start did not get the node list of the directory. counted: {} | {error}",
            overlay_summary(nodes)
        ))
    })
}

/// Let the nodes of an engine answer each other.
///
/// Without threads the caller drives the network with [`Engine::tick`], and
/// the blocking requests of the builder would never see an answer if nobody
/// moved the packets in the meantime: every node gets a pump that moves the
/// nodes of this engine.  With threads a worker does the same in a loop.
/// The nodes of another engine are never moved here - they belong to the
/// engine that built them.
fn start_network(
    own: &[Arc<Node>],
    extra: &[Arc<Node>],
    stop: &Arc<AtomicBool>,
    background_threads: bool,
    joined: &Arc<Mutex<Vec<Arc<Node>>>>,
) {
    // The joined clients are not known when the overlay is built: a client
    // joins the overlay after the overlay runs, and the list is read at
    // every round instead of at the start.  An engine whose nodes are moved
    // by a pump of its own does not hold the list, so the field is empty
    // there and no client of another engine is moved twice.
    let registry = joined.clone();
    let handles: Vec<Arc<Node>> = own.to_vec();
    if !background_threads {
        // Without threads nobody else moves the packets of the overlay: the
        // pump of a client moves the nodes that came with the handle as
        // well.  A node is polled once per round, so the list has no
        // duplicates.
        let mut polled = handles.clone();
        polled.extend(extra.iter().cloned());
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &polled {
                node.poll_once();
            }
            let clients = {
                let joined = crate::guard::lock(&registry);
                joined
                    .iter()
                    .filter(|client| !polled.iter().any(|known| Arc::ptr_eq(known, client)))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            for client in clients {
                client.poll_once();
            }
        });
        for node in own {
            node.set_pump(pump.clone());
        }
        return;
    }
    let engine_flag = stop.clone();
    std::thread::spawn(move || {
        let mut index = 0usize;
        while !engine_flag.load(Ordering::Relaxed) {
            // A panic inside a worker must not end the thread: the engine
            // would silently stop working, the transfers would not move any
            // more and nobody would know why.  The step is guarded and the
            // worker carries on.
            let survived = worker_step(|| {
                let clients = {
                    let joined = crate::guard::lock(&registry);
                    joined.clone()
                };
                let count = handles.len() + clients.len();
                if count == 0 {
                    return;
                }
                let position = index % count;
                match handles.get(position) {
                    Some(node) => {
                        node.poll_once();
                    }
                    // The index is past the nodes of the overlay: the rest
                    // of the round belongs to the clients that joined.
                    None => {
                        clients[position - handles.len()].poll_once();
                    }
                }
            });
            index += 1;
            if !survived {
                crate::net::sleep(Duration::from_millis(50));
            } else if index % 32 == 0 {
                crate::net::sleep(Duration::from_millis(1));
            }
        }
    });
}

/// Run one step of a background worker and survive a panic.
///
/// The workers of the engine run in threads of their own.  A panic inside
/// a worker ends the thread, and the engine would carry on without it: the
/// transfers would not move any more and nobody would know why.  The step
/// is therefore guarded, the worker carries on with the next round and the
/// caller learns that the step failed.
///
/// The answer is `true` when the step survived.
fn worker_step(step: impl FnOnce()) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(step)) {
        Ok(()) => true,
        Err(_) => false,
    }
}

/// Build the name of the temporary file of an export.
///
/// The temporary file lives next to the target, so that the finished file
/// can be moved into place without crossing a file system boundary.  The
/// name carries the process id and a counter, so two exports of the same
/// target do not write into the same file.
fn export_temporary_path(target: &std::path::Path) -> std::path::PathBuf {
    let counter = EXPORT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target.as_os_str().to_os_string();
    name.push(format!(
        ".blackbox-part.{}.{}",
        std::process::id(),
        counter
    ));
    std::path::PathBuf::from(name)
}

/// Move a finished export into place.
///
/// The rename replaces the target, so an old file of the same name is
/// overwritten.  A failed rename leaves the old file alone and removes the
/// temporary file, so that no half written cleartext stays on the disk.
fn move_into_place(temporary: &std::path::Path, target: &std::path::Path) -> Result<()> {
    match std::fs::rename(temporary, target) {
        Ok(()) => Ok(()),
        Err(error) => {
            // The file that could not be moved holds the cleartext of the
            // content.  A file that could not be removed is named, so that
            // the user knows that cleartext is left where it should not
            // be.
            match std::fs::remove_file(temporary) {
                Ok(()) => Err(Error::Io(error)),
                // The file is already gone: there is nothing to remove and
                // nothing to report.
                Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => {
                    Err(Error::Io(error))
                }
                Err(cleanup) => Err(Error::Io(std::io::Error::new(
                    cleanup.kind(),
                    format!(
                        "{error} - the cleartext at {} could not be removed: {cleanup}",
                        temporary.display()
                    ),
                ))),
            }
        }
    }
}

/// Write the content of a torrent into a file.
///
/// The numbers of the descriptor are not trusted: the file is written chunk
/// by chunk and the number of written bytes is counted, never reserved, and
/// every chunk has to match the hash and the length of the plan.
fn write_export(
    store: &BlindedStore,
    storage_key: &[u8; 32],
    descriptor: &TorrentDescriptor,
    stored: &StoredTorrent,
    target: &std::path::Path,
) -> Result<u64> {
    let mut file = std::fs::File::create(target)?;
    let mut written = 0u64;
    for chunk in &descriptor.chunks {
        let entry = stored
            .chunks
            .iter()
            .find(|item| item.index == chunk.index)
            .ok_or_else(|| Error::NotFound("a chunk is missing in the store".into()))?;
        let data = Zeroizing::new(store.get_chunk(storage_key, entry)?);
        let digest = crate::crypto::sha3_512(&data);
        if digest != chunk.hash {
            return Err(Error::Crypto("chunk integrity check failed".into()));
        }
        // The length of the chunk belongs to the plan of the content, it has
        // to match the data that was stored.  A descriptor that announces a
        // different length would produce a file that does not match the
        // content id.
        if data.len() != chunk.len as usize {
            return Err(Error::Protocol(
                "the chunk does not have the length of the plan".into(),
            ));
        }
        file.write_all(&data)?;
        written = written.saturating_add(data.len() as u64);
    }
    file.flush()?;
    Ok(written)
}

/// The provider of a magnet link: the node, the route and the identifier of
/// the descriptor.
type MagnetProvider = (Option<NodeId>, Option<[u8; 32]>, Option<[u8; 16]>);

/// Provider information carried by a magnet link.
fn magnet_provider(magnet: &Magnet) -> Option<MagnetProvider> {
    if magnet.provider_node.is_none() && magnet.provider_route.is_none() {
        return None;
    }
    Some((
        magnet.provider_node,
        magnet.provider_route,
        magnet.descriptor_id,
    ))
}

/// Build the demo catalogue and the matching index.
///
/// The catalogue is the database of the index.  Every shard of the
/// overlay holds the same copy of it, exactly like two operators of a
/// real deployment would.
fn build_demo_catalogue(
    seed: &[u8; 32],
    provider_node: NodeId,
    provider_route: [u8; 32],
) -> (Arc<ShardDb>, Option<ProviderContent>) {
    let titles = [
        ("ubuntu-24.04-desktop.iso", "Ubuntu 24.04 LTS Desktop Image"),
        ("debian-12-netinst.iso", "Debian 12 Netboot Installer"),
        ("blackbox-demo-archive.bin", "BlackBox Demonstration Archive"),
        ("fedora-40-workstation.iso", "Fedora 40 Workstation Image"),
        ("arch-linux-latest.iso", "Arch Linux Latest Installation Image"),
    ];
    let mut slots = Vec::new();
    let mut keyword_map: HashMap<String, u32> = HashMap::new();
    let mut content = None;
    for (index, (file_name, title)) in titles.iter().enumerate() {
        let mut payload = Vec::with_capacity(96 * 1024);
        let mut block = crate::crypto::sha3_512(&[seed.as_slice(), file_name.as_bytes()].concat());
        while payload.len() < 96 * 1024 {
            payload.extend_from_slice(&block);
            block = crate::crypto::sha3_512(&block);
        }
        payload.truncate(96 * 1024);
        // The chunk size has to stay below the size of a mask block of the
        // blinded store (64 KiB), otherwise a chunk could not be stored.
        let descriptor = TorrentDescriptor::from_bytes(title, &payload, 32 * 1024);
        let mut secret = [0u8; 20];
        secret.copy_from_slice(&crate::crypto::sha3_512(file_name.as_bytes())[..20]);
        let mut descriptor_id = [0u8; 16];
        descriptor_id.copy_from_slice(&crate::crypto::sha3_512(file_name.as_bytes())[..16]);
        let mut magnet = Magnet::new(descriptor.info_hash, secret, Some(title.to_string()));
        magnet.provider_node = Some(provider_node);
        magnet.provider_route = Some(provider_route);
        magnet.descriptor_id = Some(descriptor_id);
        slots.push(IndexSlot::new(
            magnet.info_hash,
            descriptor_id,
            provider_node,
            provider_route,
            descriptor.size,
            0,
        ));
        keyword_map.insert(crate::discovery::normalise_keyword(title), index as u32);
        for token in title.split_whitespace() {
            keyword_map
                .entry(crate::discovery::normalise_keyword(token))
                .or_insert(index as u32);
        }
        keyword_map.insert(crate::discovery::normalise_keyword(file_name), index as u32);
        if index == 2 {
            content = Some(ProviderContent {
                magnet,
                descriptor,
                data: SeedPayload::new(payload),
                // The demo catalogue is discoverable: a client that finds
                // the content with a blind search is able to download it.
                discoverable: true,
            });
        }
    }
    let db = Arc::new(ShardDb::build(slots, &keyword_map));
    (db, content)
}

/// The contents that a node of the engine serves.
///
/// A seeder of the demonstration serves one content; a client that
/// published a content of its own serves that one as well, and it keeps
/// serving the catalogue.  The map is keyed by the content id, so a second
/// publication of the same content replaces the first one instead of
/// serving two plans under one name.
#[derive(Default)]
pub struct ServedContent {
    contents: HashMap<[u8; crate::torrent::CONTENT_ID_LEN], ProviderContent>,
    /// The order in which the contents arrived, so that a node with more
    /// than one content answers with the one that was asked for and not
    /// with the one that happens to be first in a hash map.
    order: Vec<[u8; crate::torrent::CONTENT_ID_LEN]>,
}

impl ServedContent {
    /// Take a content into the store.
    pub fn insert(&mut self, content: ProviderContent) {
        let id = content.descriptor.info_hash;
        if !self.contents.contains_key(&id) {
            self.order.push(id);
        }
        self.contents.insert(id, content);
    }

    /// The content that an answer is about.
    ///
    /// A descriptor is asked for by its identifier and a chunk by the
    /// content id, so the two requests name the content and the store
    /// answers with exactly that one.  A node that serves one content -
    /// the seeder of the demonstration - answers any request with it,
    /// which is what the requests of the overlay of the catalogue name.
    pub fn resolve(
        &self,
        descriptor_id: Option<&[u8; 16]>,
        content_id: Option<&[u8; crate::torrent::CONTENT_ID_LEN]>,
    ) -> Option<&ProviderContent> {
        if let Some(id) = content_id {
            return self.contents.get(id);
        }
        if let Some(descriptor_id) = descriptor_id {
            return self
                .contents
                .values()
                .find(|content| content.magnet.descriptor_id.as_ref() == Some(descriptor_id));
        }
        // No identifier: the store of the demonstration, which serves one
        // content and is asked for it without naming it.
        self.order.first().and_then(|id| self.contents.get(id))
    }

    /// Take a content out of the store.
    ///
    /// A withdrawn content is not served any more: the handler of the node
    /// finds nothing for it, so a client that kept the magnet link of the
    /// content is refused with a reason instead of being served the bytes of
    /// a publication that the publisher took back.
    pub fn remove(
        &mut self,
        id: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<ProviderContent> {
        let removed = self.contents.remove(id)?;
        self.order.retain(|held| held != id);
        Some(removed)
    }

    /// The content with this id, when the store holds it.
    pub fn get(
        &self,
        id: &[u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Option<&ProviderContent> {
        self.contents.get(id)
    }

    /// The content that a chunk proof belongs to.
    ///
    /// A proof is bound to the content id of the plan and to the secret of
    /// the content, so a node that serves more than one content can tell
    /// which one a request means without trusting the request to say so.
    /// The secret is not readable from a proof, so the search is over the
    /// contents of the store: the proof is checked against every plan, and
    /// a request that no plan answers is not served.
    pub fn by_chunk_proof(
        &self,
        index: u64,
        proof: &[u8; 32],
    ) -> Option<&ProviderContent> {
        self.iter().find(|content| {
            crate::torrent::verify_chunk_proof(
                &content.magnet.secret,
                &content.descriptor.info_hash,
                index,
                proof,
            )
        })
    }

    /// Every content of the store, in the order they arrived.
    pub fn iter(&self) -> impl Iterator<Item = &ProviderContent> {
        self.order.iter().filter_map(|id| self.contents.get(id))
    }

    /// The only content of the store, mutable.
    ///
    /// The tests of the seeder break the plan of the single content of the
    /// demonstration on purpose, to prove that the client refuses a plan
    /// that does not fit together; a store with more than one content has
    /// no "only" one, and the caller has to say which it means.
    pub fn single_mut(&mut self) -> Option<&mut ProviderContent> {
        match self.order.as_slice() {
            [id] => self.contents.get_mut(id),
            _ => None,
        }
    }

    /// The number of the contents of the store.
    pub fn len(&self) -> usize {
        self.contents.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.contents.is_empty()
    }

    /// The only content of the store, when it holds exactly one.
    ///
    /// This is the shape of the seeder of the demonstration: a node that
    /// serves one content answers every request with it.  A store with more
    /// than one content is not that node any more, and a caller that wants
    /// the single one has to say which it means.
    pub fn single(&self) -> Option<&ProviderContent> {
        match self.order.as_slice() {
            [id] => self.contents.get(id),
            _ => None,
        }
    }
}

/// Handler that answers chunk and descriptor requests of the seeder.
///
/// The content is shared with the engine, so the seeder always serves what
/// the engine knows about the content.
struct SeederHandler {
    content: Arc<Mutex<ServedContent>>,
    /// The contents that this node downloaded and hands out again.
    ///
    /// A node that published a content is a seeder of it, and a node that
    /// downloaded a content is a seeder of that one too (item 3.1): the two
    /// roles are one handler, because a node has one of them at a time and
    /// the node that publishes is the node that downloads as well.
    seeds: Arc<Mutex<Vec<Seed>>>,
    /// The transfers of the client, which hold the plans of the seeds.
    ///
    /// A seed keeps the identifier of its plan and the secret and nothing
    /// else: the plan of a content is the plan that the publisher announced,
    /// and the client that downloaded the content is the one that checked
    /// it.  The handler is given that list, so that the plan it hands out
    /// and the bytes it serves are the plan and the bytes the client
    /// checked.  The seeder of a publication has no list and serves the
    /// record of the served content instead.
    plans: Option<Arc<Mutex<Vec<TorrentEntry>>>>,
    /// The blinded store that holds the chunks of the seeds.
    store: Arc<BlindedStore>,
}

impl SeederHandler {
    /// The plan of a content, from the list of the transfers of the client.
    fn plan_of(&self, content_id: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Option<TorrentDescriptor> {
        let plans = self.plans.as_ref()?;
        let entries = crate::guard::lock(plans);
        entries
            .iter()
            .find(|entry| {
                entry
                    .descriptor
                    .as_ref()
                    .map(|descriptor| descriptor.info_hash == *content_id)
                    .unwrap_or(false)
            })
            .and_then(|entry| entry.descriptor.clone())
    }

    /// The plan of a content, from the identifier of its plan.
    fn plan_for_descriptor(&self, descriptor_id: &[u8; 16]) -> Option<TorrentDescriptor> {
        let plans = self.plans.as_ref()?;
        let entries = crate::guard::lock(plans);
        entries
            .iter()
            .find(|entry| {
                entry
                    .descriptor
                    .as_ref()
                    .map(|descriptor| crate::torrent::descriptor_id(descriptor) == *descriptor_id)
                    .unwrap_or(false)
            })
            .and_then(|entry| entry.descriptor.clone())
    }

    /// Whether the node holds a content for a proof, as a seed.
    ///
    /// The answer is the handler of that seed: the plan of a seed is the
    /// plan of the content, and the chunks are read out of the store.
    fn seed_for(&self, index: u64, proof: &[u8; 32]) -> Option<SeedHandler> {
        let (content_id, secret) = {
            let seeds = crate::guard::lock(&self.seeds);
            let seed = seeds.iter().find(|seed| {
                crate::torrent::verify_chunk_proof(&seed.secret, &seed.content_id, index, proof)
            })?;
            (seed.content_id, seed.secret)
        };
        let descriptor = self.plan_of(&content_id)?;
        Some(SeedHandler {
            store: self.store.clone(),
            storage_key: crate::storage::storage_key(&secret),
            descriptor,
            secret,
        })
    }

    /// Whether the node holds a content for a descriptor id, as a seed.
    fn seed_for_descriptor(&self, descriptor_id: &[u8; 16]) -> Option<SeedHandler> {
        let secret = {
            let seeds = crate::guard::lock(&self.seeds);
            let seed = seeds.iter().find(|seed| seed.descriptor_id == *descriptor_id)?;
            seed.secret
        };
        let descriptor = self.plan_for_descriptor(descriptor_id)?;
        Some(SeedHandler {
            store: self.store.clone(),
            storage_key: crate::storage::storage_key(&secret),
            descriptor,
            secret,
        })
    }
}

impl RequestHandler for SeederHandler {
    fn handle(
        &self,
        _node: &Node,
        _session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        // A content that this node downloaded is served first: the store of
        // the publications is the store of the contents that the node
        // announced, and a node that announced a content *and* downloaded it
        // holds it once - as the seed.
        match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                if let Some(seed) = self.seed_for_descriptor(descriptor_id) {
                    return seed.handle(_node, _session_key, payload, budget);
                }
            }
            RequestPayload::Chunk { index, proof, .. } => {
                if let Some(seed) = self.seed_for(*index, proof) {
                    return seed.handle(_node, _session_key, payload, budget);
                }
            }
            _ => {}
        }
        let served = crate::guard::lock(&*self.content);
        if served.is_empty() {
            return Err(Error::NotFound("this node serves no content".into()));
        }

        // A request names its content by the identifier of the descriptor
        // or by the content id that the chunk proof is bound to.  A node
        // that serves one content - the seeder of the demonstration - is
        // asked for it without a name and answers with that one.
        let named = match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                served.resolve(Some(descriptor_id), None)
            }
            RequestPayload::Chunk { index, proof, .. } => {
                served.by_chunk_proof(*index, proof)
            }
            _ => None,
        };
        // A content that the store of the demonstration does not hold is
        // named and refused.  The store of the demonstration serves one
        // content without a name, but a *name* that matches no content is a
        // request for a publication that this seeder does not have: falling
        // back to the only content it holds would answer with the plan of
        // another content, and the client would refuse it for a reason that
        // names the wrong thing.
        // The content is copied out of the store above: the lock of the
        // store is not held while the chunks of the seed are read, and a
        // request of the store cannot meet a request of this handler.
        let content: ProviderContent = match (&named, payload) {
            (Some(content), _) => (*content).clone(),
            (None, RequestPayload::Chunk { .. }) => served
                .single()
                .cloned()
                .ok_or_else(|| Error::NotFound("this node serves no content".into()))?,
            (None, _) => return Err(Error::NotFound("unknown descriptor".into())),
        };
        // The store is not held any more: the content is a copy now, and a
        // request of the seed that follows must not meet the lock of the
        // store of this very handler.  This is the one place where a lock of
        // the handler was held while another request could be answered, and
        // the reentrant lock of the browser build ends the process.
        drop(served);

        match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                let expected = content
                    .magnet
                    .descriptor_id
                    .ok_or_else(|| Error::NotFound("the magnet has no descriptor id".into()))?;
                if expected != *descriptor_id {
                    return Err(Error::NotFound("unknown descriptor".into()));
                }
                // The descriptor is the cleartext of the answer: the
                // helper wipes its serialized copy and the local copy of
                // the derived key as soon as the cipher has sealed it.
                let blob = crate::torrent::seal_descriptor(
                    &content.magnet.secret,
                    &content.descriptor,
                )?;
                Ok(ResponsePayload::Descriptor {
                    blob,
                    // A content that is not discoverable never hands out its
                    // secret: only a holder of the magnet link may download
                    // it.
                    secret: if content.discoverable {
                        Some(content.magnet.secret)
                    } else {
                        None
                    },
                })
            }
            RequestPayload::Chunk {
                index,
                proof,
                extra,
            } => {
                // A content that this node published *and* holds as a seed
                // is served out of the blinded store: the payload of a
                // publication is kept in memory for the seeder, and the
                // store is the copy that the transfer of the client wrote.
                if let Some(seed) = self.seed_for(*index, proof) {
                    return seed.handle(_node, _session_key, payload, budget);
                }
                // The route of a content is not a secret: the directory
                // stores it and the index knows its identifier.  Only a peer
                // that holds the magnet secret may download the chunks,
                // otherwise everybody who learns the route id could take
                // the content of a torrent that was never shared with them.
                // Every chunk of a batch carries its own proof.
                crate::node::serve_chunk_batch_within(
                    &content.magnet.secret,
                    &content.descriptor.info_hash,
                    content.descriptor.chunk_size,
                    content.data.as_slice(),
                    *index,
                    proof,
                    extra,
                    budget,
                )
            }
            other => Err(Error::Unsupported(format!(
                "the seeder does not handle {other:?}"
            ))),
        }
    }
}

/// Handler of a node of the index in the overlay of the demonstration.
///
/// A client that holds a magnet link asks two questions before it has a
/// route to anything: where the content can be had, and where the route of
/// one of its sources is.  Both are answered by the directory, which is the
/// one place that knows the announcements and the published routes.
///
/// In this overlay the directory **runs** the index, so the node of a shard
/// can answer those questions itself instead of a client having to have a
/// route to the directory.  A deployment whose shards belong to another
/// operator asks the directory over a route, like a client asks for a
/// content id (item 3.2).
struct DirectoryHandlers {
    /// The node of the directory of this overlay.
    directory: Arc<Node>,
    /// The index of this shard.
    local: Arc<ShardHandler>,
}

impl RequestHandler for DirectoryHandlers {
    fn handle(
        &self,
        node: &Node,
        session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        match payload {
            // The directory holds the announcements and the offers of the
            // seeds, so the question is handed to it rather than answered
            // here: two copies of the list would disagree.
            RequestPayload::OfferSeed { .. } | RequestPayload::FetchSeeds { .. } => {
                // The network is not entered: the directory of this overlay
                // runs the node, so the question is answered by it directly,
                // the way an announcement is answered.  A deployment with
                // another operator of the index asks the directory over a
                // route (item 3.2).
                self.directory
                    .handle_request_within(session_key, payload.clone(), budget)
            }
            other => self.local.handle(node, session_key, other, budget),
        }
    }
}

/// Handler for a content that this client holds as a seed.
///
/// A seed is a peer of the content like the publisher: it answers the plan
/// and the chunks, out of the blinded store and under the same proofs.  The
/// plan is checked against the announcement of the directory like every
/// other plan, so a seed cannot serve a plan of its own under the name of
/// the content.
struct SeedHandler {
    /// The blinded store that holds the chunks of the seed.
    store: Arc<BlindedStore>,
    /// The blind index of the content: the secret is the key of the store.
    storage_key: [u8; 32],
    /// The plan, which is the answer to a request for the descriptor.
    descriptor: TorrentDescriptor,
    /// The secret, which is what a chunk proof is checked against.
    secret: [u8; crate::torrent::SECRET_LEN],
}

impl RequestHandler for SeedHandler {
    fn handle(
        &self,
        _node: &Node,
        _session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                if crate::torrent::descriptor_id(&self.descriptor) != *descriptor_id {
                    return Err(Error::NotFound("unknown descriptor".into()));
                }
                let blob = crate::torrent::seal_descriptor(&self.secret, &self.descriptor)?;
                // A seed never hands out the secret of a content: whether
                // it may travel was the decision of the publisher, and a
                // peer that gave it away would undo that decision.
                Ok(ResponsePayload::Descriptor { blob, secret: None })
            }
            RequestPayload::Chunk {
                index,
                proof,
                extra,
            } => {
                // The proof is bound to the secret and the content id: a
                // peer that holds the magnet link can ask, a peer that only
                // knows the route cannot.
                for request in std::iter::once(crate::node::ChunkRequest {
                    index: *index,
                    proof: *proof,
                })
                .chain(extra.iter().cloned())
                {
                    if !crate::torrent::verify_chunk_proof(
                        &self.secret,
                        &self.descriptor.info_hash,
                        request.index,
                        &request.proof,
                    ) {
                        return Err(Error::Protocol(
                            "the request does not prove the knowledge of the secret".into(),
                        ));
                    }
                }
                let wanted: Vec<u64> = std::iter::once(*index)
                    .chain(extra.iter().map(|request| request.index))
                    .collect();
                // The chunks are read out of the blinded store, one by one:
                // a seed holds the bytes of the content and not a second
                // copy of them, and a store that cannot be read answers
                // with the reason instead of with a wrong chunk.
                let stored = self.store.load_descriptor(&self.storage_key)?;
                let mut chunks = Vec::new();
                let mut bytes = 0usize;
                for wanted in wanted {
                    let plan = match self
                        .descriptor
                        .chunks
                        .iter()
                        .find(|chunk| chunk.index == wanted)
                    {
                        Some(plan) => plan,
                        None => continue,
                    };
                    let entry = stored
                        .chunks
                        .iter()
                        .find(|entry| entry.index == wanted)
                        .ok_or_else(|| Error::NotFound("a chunk is missing in the store".into()))?;
                    let data = Zeroizing::new(self.store.get_chunk(&self.storage_key, entry)?);
                    // The bytes are checked against the plan before they are
                    // handed out: a seed that served a chunk that does not
                    // match its hash would make the client that asks for it
                    // fail the transfer of a content that is intact.
                    if crate::crypto::sha3_512(&data) != plan.hash
                        || data.len() != plan.len as usize
                    {
                        return Err(Error::Crypto(
                            "the stored chunk does not match the plan of the content".into(),
                        ));
                    }
                    let total = match bytes.checked_add(data.len()) {
                        Some(total) => total,
                        None => break,
                    };
                    // The budget of the answer: a seed that is asked over a
                    // reply box serves only what fits into a letter.
                    if !chunks.is_empty() && total > budget {
                        break;
                    }
                    bytes = total;
                    chunks.push(crate::node::ChunkData {
                        index: wanted,
                        data: data.to_vec(),
                    });
                }
                Ok(ResponsePayload::Chunks { chunks })
            }
            other => Err(Error::Unsupported(format!(
                "a seed of this client does not handle {other:?}"
            ))),
        }
    }
}

/// Handler of the client node.
struct EngineHandler {
    engine: Arc<Engine>,
    /// The chunks of the contents that this client downloaded.
    serve: SeederHandler,
}

impl RequestHandler for EngineHandler {
    fn handle(
        &self,
        _node: &Node,
        _session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                // The client answers with the content that its own store
                // holds, for the identifier that was asked for: a client
                // that downloaded a content serves it again, and a client
                // that never held it has nothing to hand out.
                let provider = crate::guard::lock(&*self.engine.provider);
                // A publication is answered first: an engine that holds a
                // content both as a publication and as a seed published it.
                let content = provider
                    .resolve(Some(descriptor_id), None)
                    .or_else(|| provider.single())
                    .map(|content| (content.descriptor.clone(), content.magnet.secret, content.discoverable))
                    // Otherwise the content is one that this client
                    // downloaded: the plan is the plan that the client holds
                    // for the content, and the secret never travels.
                    .or_else(|| {
                        let secret = {
                            let seeds = crate::guard::lock(&self.engine.seeds);
                            seeds
                                .iter()
                                .find(|seed| seed.descriptor_id == *descriptor_id)?
                                .secret
                        };
                        let descriptor = self.serve.plan_for_descriptor(descriptor_id)?;
                        Some((descriptor, secret, false))
                    })
                    .ok_or_else(|| Error::NotFound("this node serves no content".into()))?;
                let (descriptor, secret, discoverable) = content;
                // Descriptor ids are derived from the plan, so the check is
                // the same for both shapes.
                if crate::torrent::descriptor_id(&descriptor) != *descriptor_id {
                    return Err(Error::NotFound("unknown descriptor".into()));
                }
                // The descriptor is the cleartext of the answer: the
                // helper wipes its serialized copy and the local copy of
                // the derived key as soon as the cipher has sealed it.
                let blob = crate::torrent::seal_descriptor(&secret, &descriptor)?;
                Ok(ResponsePayload::Descriptor {
                    blob,
                    // A content that is not discoverable never hands out its
                    // secret: only a holder of the magnet link may download
                    // it.
                    secret: if discoverable { Some(secret) } else { None },
                })
            }
            // The chunks of a content that this client downloaded are
            // served by the same code that serves a publication: a client
            // that finished a transfer is a second source of the content
            // (item 3.1), and the seed is looked up by the proof of the
            // chunk.
            RequestPayload::Chunk { .. } => {
                self.serve.handle(_node, _session_key, payload, budget)
            }
            other => Err(Error::Unsupported(format!(
                "the client does not handle {other:?}"
            ))),
        }
    }
}

/// Helper for the QA console: the private route of the local node.
pub fn local_private_route(engine: &Engine) -> Option<PrivateRoute> {
    engine.node.private_route()
}

/// Helper for the QA console: the compiled route of the local node.
pub fn local_compiled_route(engine: &Engine) -> Option<CompiledRoute> {
    let private = engine.node.private_route()?;
    Some(engine.node.build_compiled_route(&private))
}

/// Helper for the QA console: the node info of the local node.
pub fn local_node_info(engine: &Engine) -> NodeInfo {
    engine.node.identity.info.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_payload_of_a_seed_is_wiped_when_the_last_copy_is_dropped() {
        // Roadmap item 1.5.  A seeding node holds the cleartext of a whole
        // content in its memory, and it holds it as long as it seeds: that is
        // the residue.  What this proves is the part that is in our hands —
        // the copies.  A serving request copies a slice of the payload, a
        // withdrawal drops the content, and the engine itself is dropped when
        // the process ends; none of them may leave the bytes in a freed
        // allocation.
        // The recording is shared by the tests of the thread, and a test that
        // runs next to this one may have left its own buffers in it: the test
        // looks at what the wipes of *its* payloads added, from the start of
        // the list as it was when this test began.
        crate::node::WIPED_SEED_PAYLOADS.with(|watch| {
            if watch.borrow().is_none() {
                *watch.borrow_mut() = Some(Vec::new());
            }
        });
        let seen_before = crate::node::WIPED_SEED_PAYLOADS
            .with(|watch| watch.borrow().as_ref().map(Vec::len).unwrap_or(0));

        // A copy of a range, dropped: the copy is wiped, and the payload it
        // came from is not touched.
        let payload = SeedPayload::new(vec![0x5A; 12]);
        let copy = payload.slice(2, 6);
        assert_eq!(copy.as_slice(), &[0x5A; 4]);
        drop(copy);
        assert_eq!(
            payload.as_slice(),
            &[0x5A; 12],
            "the drop of a copy wiped the source"
        );

        // The payload itself, dropped: every byte is gone.
        drop(payload);

        // The same through the store of the served contents, which is the
        // path that a withdrawal takes.
        let mut served = ServedContent::default();
        let bytes = vec![0x77; 8];
        let descriptor = TorrentDescriptor::from_bytes("a content", &bytes, 4);
        let mut secret = [0u8; crate::torrent::SECRET_LEN];
        secret[0] = 1;
        let magnet = Magnet::new(descriptor.info_hash, secret, None);
        let id = descriptor.info_hash;
        served.insert(ProviderContent {
            magnet,
            descriptor,
            data: SeedPayload::new(bytes),
            discoverable: true,
        });
        assert_eq!(served.len(), 1);
        let removed = served.remove(&id).expect("the content is in the store");
        drop(removed);
        assert!(served.is_empty());

        let wiped = crate::node::WIPED_SEED_PAYLOADS.with(|watch| {
            watch
                .borrow()
                .as_ref()
                .map(|buffers| buffers[seen_before..].to_vec())
                .unwrap_or_default()
        });
        // The four bytes of the served slice, the twelve of the payload and
        // the eight of the withdrawn content: each one zeroed, each one the
        // length it was.
        assert_eq!(
            wiped,
            vec![vec![0u8; 4], vec![0u8; 12], vec![0u8; 8]],
            "a payload of a seed was not wiped"
        );
    }

    #[test]
    fn a_seeded_payload_is_never_printed() {
        // The payload is the cleartext of a content.  A descriptor, a magnet or
        // a store that formatted it would put it into a log line, a panic
        // message or a report of the console, where nobody would look for it
        // again (roadmap item 1.5).
        let payload = SeedPayload::new(vec![0x41; 16]);
        let printed = format!("{payload:?}");
        assert_eq!(printed, "SeedPayload(16 bytes)");
        // The debug of the payload is the only thing this asserts about: the
        // descriptor and the magnet of a content are not cleartext of the
        // content itself.
        assert!(
            !printed.contains("AAAA"),
            "the debug of a payload carries its bytes: {printed}"
        );
        // And the type gives no way to print the bytes by accident: the only
        // accessor that hands them out is the reading slice, and a pass hands
        // them to a caller who writes down what it does with them.
        let payload = SeedPayload::new(vec![1, 2, 3]);
        assert_eq!(payload.len(), 3);
        assert!(!payload.is_empty());
        assert_eq!(payload.as_slice(), &[1, 2, 3]);
        assert_eq!(payload.take(), vec![1, 2, 3]);
    }

    /// The reason why a configuration is refused.
    fn refusal(config: EngineConfig) -> String {
        match Engine::new(config) {
            Ok(_) => panic!("the configuration must be refused"),
            Err(error) => error.to_string(),
        }
    }

    fn temp_config(name: &str) -> EngineConfig {
        let directory = std::env::temp_dir().join(format!("blackbox-engine-{name}"));
        let _ = std::fs::remove_dir_all(&directory);
        EngineConfig {
            data_dir: directory.to_string_lossy().to_string(),
            // The test drives the engine itself, no thread is spawned.
            background_threads: false,
            ..EngineConfig::default()
        }
    }

    /// The engine of the tests, with the overlay of the demonstration.
    fn demo_config(name: &str) -> EngineConfig {
        EngineConfig {
            // The demonstration has a directory and two shards; the relays
            // of a reply box are the nodes in front of them and the spare
            // ones, so the overlay is the default width.
            overlay_nodes: EngineConfig::default().overlay_nodes,
            ..temp_config(name)
        }
    }

    #[test]
    fn the_engine_asks_with_a_reply_box_and_never_with_a_reply_path() {
        // Item 1.10, the half that was missing on the surface of the
        // product: the node could answer over a box, and the engine of this
        // client still sent every request with a reply path - which hands
        // the node id and the address of the client to the peer that
        // answers.  The choice is a decision and not a default of a struct
        // literal: a caller that changes it back fails here.
        let engine = Engine::new(demo_config("boxed-engine")).expect("the engine is built");
        let config = &engine.node.config;
        assert!(
            config.concealed_reply,
            "the client of this project asks over a reply box"
        );
        assert!(
            !config.allow_sender_disclosure,
            "the client of this project does not fall back to revealing its identity"
        );
        // A client that enables almost everything except the box is refused
        // a request before a packet exists: the guard of the node is what
        // makes the choice above a promise instead of a preference.
        let hops = vec![crate::transport::RouteHop::from(
            &engine.overlay_nodes[1].identity.info,
        )];
        let node = crate::node::Node::new(
            Arc::new(crate::net::SimNetwork::new([3u8; 32]).create_node("127.0.0.1"))
                as Arc<dyn crate::net::Net>,
            crate::transport::NodeAddr::new("127.0.0.1", 1),
            crate::node::NodeConfig {
                allow_sender_disclosure: false,
                concealed_reply: false,
                ..config.clone()
            },
            [1u8; 32],
        )
        .expect("the node is built");
        let error = node
            .request(
                &hops,
                crate::node::RequestPayload::NodeList,
                Duration::from_millis(50),
            )
            .expect_err("a node without a way home cannot ask");
        assert!(
            error.to_string().contains("concealed_reply"),
            "the refusal names the way home: {error}"
        );
        engine.shutdown();
    }

    #[test]
    fn a_frame_that_cannot_carry_a_box_is_refused() {
        // A request that carries a reply box travels as a JSON document,
        // because the compact format has no room for a box.  A frame that is
        // smaller than that document cannot carry the request at all: the
        // engine would start, and every request of it would die in the first
        // frame.  The configuration is refused with the reason instead.
        let error = refusal(EngineConfig {
            frame_size: MIN_CONCEALED_FRAME_SIZE - 1,
            ..demo_config("small-frame")
        });
        assert!(
            error.contains("reply box") && error.contains("frame size"),
            "the refusal names the setting and the reason: {error}"
        );
        // The smallest frame that can carry a box is a configuration that
        // the engine accepts: the bound is a bound and not a ban.
        EngineConfig {
            frame_size: MIN_CONCEALED_FRAME_SIZE,
            ..demo_config("smallest-frame")
        }
        .validate()
        .expect("a frame that carries a box is enough");
    }

    #[test]
    fn a_batch_over_a_box_fits_into_a_letter() {
        // The answer of a request over a box travels in a letter, and a
        // letter is bounded.  A batch that is as wide as the budget of a
        // reply path would be refused by the peer - "the answer is too
        // large for a reply box" - and the transfer would fail with a
        // reason that looks like a broken network.  The client therefore
        // asks for fewer chunks, and the two numbers are read from one
        // place.
        let chunk = crate::storage::POOL_BLOCK_SIZE;
        assert!(
            crate::node::MAX_CONCEALED_BATCH_BYTES + chunk < crate::node::MAX_LETTER_BYTES,
            "the budget of a boxed batch leaves room for the frames and the seal"
        );
        // The worst case of the wire: the compact format spends twelve
        // bytes per chunk of the batch on its index and its length, and the
        // seal of the letter adds the ephemeral key and the tag.
        let overhead = (crate::node::MAX_CHUNK_BATCH * 12) + 32 + crate::crypto::TAG_LEN;
        assert!(
            crate::node::MAX_CONCEALED_BATCH_BYTES + overhead <= crate::node::MAX_LETTER_BYTES,
            "a full batch of a box and its framing still fit into a letter"
        );
        // A batch that is asked over a path keeps the wider budget: the
        // budget is a property of the answer and not a setting of the node.
        assert!(crate::node::MAX_CONCEALED_BATCH_BYTES < crate::node::MAX_BATCH_BYTES);

        // The handler honours the budget: with chunks of the block size the
        // peer serves what fits, and a requester that asks for a batch as
        // wide as a letter gets a refusal instead of an answer that cannot
        // be delivered.
        let mut data = vec![0u8; chunk * 4];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let descriptor = crate::torrent::TorrentDescriptor::from_bytes(
            "a batch over a box",
            &data,
            chunk as u32,
        );
        let secret = [9u8; crate::torrent::SECRET_LEN];
        let wanted: Vec<crate::node::ChunkRequest> = (1..crate::node::MAX_CHUNK_BATCH as u64)
            .map(|index| crate::node::ChunkRequest {
                index,
                proof: crate::torrent::chunk_proof(&secret, &descriptor.info_hash, index),
            })
            .collect();
        let answer = crate::node::serve_chunk_batch_within(
            &secret,
            &descriptor.info_hash,
            descriptor.chunk_size,
            &data,
            0,
            &crate::torrent::chunk_proof(&secret, &descriptor.info_hash, 0),
            &wanted,
            chunk,
        )
        .expect("the peer serves the batch");
        match answer {
            crate::node::ResponsePayload::Chunks { chunks } => {
                assert_eq!(chunks.len(), 1, "the budget is one chunk of the block size");
            }
            other => panic!("the peer answers a batch: {other:?}"),
        }
    }

    #[test]
    fn a_configuration_that_asks_for_too_much_is_refused() {
        // The numbers of the configuration decide how much memory the
        // engine reserves: every frame is padded to the frame size and
        // every node of the overlay carries its own keys.  A configuration
        // that asks for more than the engine can honour must be refused
        // instead of emptying the memory of the process.
        fn refuse(config: EngineConfig) -> String {
            match Engine::new(config) {
                Ok(_) => panic!("the configuration must be refused"),
                Err(error) => error.to_string(),
            }
        }

        let error = refuse(EngineConfig {
            frame_size: MAX_FRAME_SIZE + 1,
            ..temp_config("huge-frame")
        });
        assert!(
            error.contains("frame size"),
            "unexpected error: {error}"
        );

        let error = refuse(EngineConfig {
            frame_size: MIN_FRAME_SIZE - 1,
            ..temp_config("tiny-frame")
        });
        assert!(
            error.contains("frame size"),
            "unexpected error: {error}"
        );

        let error = refuse(EngineConfig {
            overlay_nodes: MAX_OVERLAY_NODES + 1,
            ..temp_config("huge-overlay")
        });
        assert!(error.contains("overlay"), "unexpected error: {error}");

        let error = refuse(EngineConfig {
            index_shards: MAX_INDEX_SHARDS + 1,
            ..temp_config("many-shards")
        });
        assert!(error.contains("shards"), "unexpected error: {error}");

        let error = refuse(EngineConfig {
            jitter_rate: f64::NAN,
            ..temp_config("broken-rate")
        });
        assert!(
            error.contains("messages per second"),
            "unexpected error: {error}"
        );

        // The engine needs its overlay.  A configuration that asks for an
        // engine without one is refused with a reason instead of starting
        // an engine that cannot answer a query.
        let error = refuse(EngineConfig {
            overlay: false,
            ..temp_config("no-overlay")
        });
        assert!(error.contains("overlay"), "unexpected error: {error}");

        // The default configuration is accepted.
        let engine = Engine::new(temp_config("default")).unwrap();
        engine.shutdown();
    }

    #[test]
    fn a_configuration_with_one_index_shard_is_refused() {
        // The split PIR is only private with two independent operators: a
        // single operator sees the whole query and therefore the keyword.
        // A configuration that asks for one shard was raised to two in
        // silence, so a client believed it had the privacy it configured.
        // It is refused with a reason now.
        let error = match Engine::new(EngineConfig {
            index_shards: 1,
            ..temp_config("one-shard")
        }) {
            Ok(_) => panic!("one shard cannot be private"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("shards"), "unexpected error: {error}");
        assert!(
            error.contains("two"),
            "the reason has to name the number of operators: {error}"
        );
    }

    #[test]
    fn the_cache_of_the_search_results_is_bounded() {
        // The cache holds the provider of every content that was found, so
        // that a magnet link without a provider can be resolved.  A client
        // that searches a million keywords must not fill the memory of the
        // process with the answers.
        let engine = Engine::new(temp_config("search-cache")).unwrap();
        for index in 0..(MAX_SEARCH_CACHE * 2) {
            let mut magnet = [0u8; crate::torrent::CONTENT_ID_LEN];
            magnet[..8].copy_from_slice(&(index as u64).to_le_bytes());
            engine.remember_slot(crate::discovery::IndexSlot::new(
                magnet,
                [0u8; 16],
                crate::transport::NodeId::from_public_key(&[0u8; 32]),
                [0u8; 32],
                0,
                0,
            ));
        }
        let size = crate::guard::lock(&engine.search_cache).len();
        assert!(
            size <= MAX_SEARCH_CACHE,
            "the cache holds {size} entries, at most {MAX_SEARCH_CACHE} are allowed"
        );
        engine.shutdown();
    }

    #[test]
    fn a_torrent_without_a_descriptor_can_be_resumed() {
        // A torrent whose descriptor was never fetched is not stranded: the
        // resume fetches the descriptor again.
        let engine = Engine::new(temp_config("resume")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0);

        // The descriptor is dropped, the transfer is paused.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor = None;
            entry.status.state = TorrentStateKind::Paused;
        }

        let resumed = engine.resume(&status.id).unwrap();
        // A content of the catalogue is the content of this node: the
        // resume of it has nothing to fetch, and the transfer is complete
        // from the first moment.  A content of another node is a transfer.
        // The two links differ in the provider fields, so the content is
        // compared by its id: that is what names the content.
        let resumed_id = Magnet::parse(&resumed.magnet)
            .expect("the link of the transfer parses")
            .info_hash;
        let own = engine.served().iter().any(|content| {
            Magnet::parse(&content.magnet_uri)
                .map(|served| served.info_hash == resumed_id)
                .unwrap_or(false)
        });
        if own {
            assert_eq!(resumed.state, TorrentStateKind::Seeding);
            assert_eq!(resumed.completed, resumed.chunk_count);
        } else {
            assert_eq!(resumed.state, TorrentStateKind::Downloading);
        }
        assert!(resumed.chunk_count > 0);
        assert!(resumed.error.is_none());
        engine.shutdown();
    }

    #[test]
    fn a_plan_that_the_directory_does_not_announce_is_refused() {
        // A seeder can serve any plan it likes over its private route, and
        // the plan of the engine has to be the one that its provider
        // announced: a client that only trusted the seeder would download
        // the bytes of the seeder under the name of the content.
        let engine = Engine::new(temp_config("announced-plan")).unwrap();
        let (magnet, descriptor) = {
            let provider = crate::guard::lock(&*engine.provider);
            let content = provider.single().expect("the engine serves a content");
            (content.magnet.clone(), content.descriptor.clone())
        };
        engine
            .check_against_announcement(&magnet, &descriptor)
            .expect("the served plan is the announced plan");
        // A plan of another content is not announced under this id.
        let mut other = descriptor.clone();
        other.name = "another name".into();
        other.info_hash = other.compute_info_hash();
        let error = engine
            .check_against_announcement(&magnet, &other)
            .expect_err("the plan is not the announced one");
        assert!(
            error.to_string().contains("does not announce"),
            "unexpected error: {error}"
        );
        // A content that nobody announced is refused by name as well: the
        // announcement is the only thing that a client can check a plan
        // against, and a content without one is not trusted by silence.
        let unknown = Magnet::new(
            [0xEEu8; crate::torrent::CONTENT_ID_LEN],
            [1u8; crate::torrent::SECRET_LEN],
            None,
        );
        let error = engine
            .check_against_announcement(&unknown, &descriptor)
            .expect_err("the content is not announced");
        assert!(
            error.to_string().contains("not announced"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_engine_announces_its_content_to_the_directory() {
        // The publishing path of item 2.3 is what puts a content into the
        // network: the seeder of the demonstration has to use it, otherwise
        // the catalogue is a list in the code and not an announcement.
        let engine = Engine::new(temp_config("announced")).unwrap();
        let (magnet, descriptor) = {
            let provider = crate::guard::lock(&*engine.provider);
            let content = provider.single().expect("the engine serves a content");
            (content.magnet.clone(), content.descriptor.clone())
        };
        let (blob, alias) = engine
            .node
            .fetch_descriptor(magnet.info_hash)
            .expect("the directory knows the content");
        assert!(alias.is_none(), "the demo content carries no public alias");
        let announced = crate::torrent::open_descriptor(&magnet.descriptor_secret, &blob)
            .expect("the announcement opens with the derived secret");
        assert_eq!(announced.info_hash, descriptor.info_hash);
        assert_eq!(announced.chunk_count(), descriptor.chunk_count());
        assert_eq!(announced.name, descriptor.name);
    }

    #[test]
    fn a_request_over_a_box_reaches_the_directory() {
        // The first step of every transfer is a request to the directory, and
        // it travels in a reply box like every other request.  When it fails,
        // the client only sees its own collection - it cannot name the peer
        // that did not answer, by design.  The nodes of the engine are in
        // this process, so the test reports what the answering side saw: a
        // letter that no relay kept is a different fault from a request that
        // never arrived.
        let engine = Engine::new(temp_config("boxed-request")).expect("the engine is built");
        let directory = engine.node.directory().expect("the client knows the directory");
        let hops = vec![crate::transport::RouteHop::from(&directory)];
        let answer = engine.node.request(
            &hops,
            crate::node::RequestPayload::NodeList,
            std::time::Duration::from_secs(2),
        );
        if let Err(error) = &answer {
            let mut seen = String::new();
            // Every node of this engine, the client included: the count of
            // the boxes that were asked and the ones that were refused is
            // what tells a request that never arrived from an answer that
            // never left.
            let mut every: Vec<Arc<crate::node::Node>> = engine.overlay_nodes.clone();
            every.push(engine.node.clone());
            for node in &every {
                let stats = node.stats();
                if stats.boxes_undelivered > 0 || stats.last_box_failure.is_some() {
                    seen.push_str(&format!(
                        "undelivered={} last={:?} dropped={} answered={} deposited={} collected={} ",
                        stats.boxes_undelivered,
                        stats.last_box_failure,
                        stats.boxes_dropped,
                        stats.boxes_answered,
                        stats.boxes_deposited,
                        stats.boxes_collected
                    ));
                }
            }
            panic!("the directory did not answer over a box: {error} | {seen}");
        }
        engine.shutdown();
    }

    #[test]
    fn a_content_that_a_node_publishes_is_found_and_downloaded() {
        // The whole publishing path, which is what item 2.3 was about: a
        // node of the engine publishes bytes of its own, the directory
        // announces them and the index takes the slot, a client that never
        // saw those bytes finds them with a blind search and downloads
        // them, and the bytes it holds are the bytes that were published.
        let publisher = Engine::new(temp_config("published")).unwrap();
        // Two chunks of the size that a publication uses: the block of the
        // blinded store, so that a content of one block would be one chunk.
        let chunk_size =
            crate::torrent::DEFAULT_CHUNK_SIZE.min(crate::storage::POOL_BLOCK_SIZE as u32) as usize;
        let payload: Vec<u8> = (0..chunk_size + chunk_size / 2)
            .map(|i| (i % 251) as u8)
            .collect();
        let published = publisher
            .publish(
                "a documentary of the publisher",
                payload.clone(),
                &["documentary".to_string()],
                false,
            )
            .expect("the node publishes its content");
        assert_eq!(published.size, payload.len() as u64);
        assert_eq!(published.chunk_count, 2);
        // The magnet link is the whole answer: it carries the content id,
        // the secret, the route of the provider and the descriptor id.
        // The scheme token states the length of the body: the content id
        // and the secret, as their hexadecimal spelling.
        let scheme = crate::torrent::magnet_scheme();
        let body = published
            .magnet_uri
            .strip_prefix(&scheme)
            .expect("the link opens with the scheme of the overlay");
        assert!(
            body.len() >= crate::torrent::MAGNET_BODY_LEN * 2,
            "the body of the link carries the content id and the secret"
        );
        let parsed = Magnet::parse(&published.magnet_uri).expect("the link parses");
        assert_eq!(parsed.info_hash, published.content_id);
        assert_eq!(parsed.provider_route, Some(publisher.node.private_route().unwrap().route_id));
        // The node serves it, next to the catalogue of the demonstration.
        let served = publisher.served();
        assert!(
            served.iter().any(|item| item.name == "a documentary of the publisher"),
            "the published content is served"
        );
        // A client that never saw the bytes resolves the content by the
        // content id of the link and downloads it over the overlay.  The
        // client is the client node of this engine and not a second engine:
        // an engine that is built without a handle carries an overlay of its
        // own, and a client of that overlay could not reach the announcement
        // of this one at all.  A second engine joins over
        // `Engine::join`, which is what
        // `a_second_client_downloads_a_published_content_over_the_overlay`
        // drives.  The client node here has its own store and its own keys,
        // and the bytes reach it through the private route of the provider
        // like every other transfer of the demonstration.
        let client = publisher.clone();
        let status = match client.add_torrent(&published.magnet_uri) {
            Ok(status) => status,
            Err(error) => panic!("the client does not resolve the published content: {error}"),
        };
        assert_eq!(status.chunk_count, 2);
        // The transfer is the transfer of this content: the list of the
        // engine may hold the catalogue of the demonstration as well.
        let id = status.id.clone();
        // The same wall-clock budget as the other transfers of the suite: a
        // count of ticks would be a guess about how many round trips a
        // transfer takes.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while std::time::Instant::now() < deadline {
            client.tick();
            let done = client
                .list_torrents()
                .into_iter()
                .find(|item| item.id == id)
                .map(|item| item.completed == item.chunk_count && item.chunk_count > 0)
                .unwrap_or(false);
            if done {
                break;
            }
        }
        let listed: Vec<_> = client
            .list_torrents()
            .into_iter()
            .filter(|item| item.id == id)
            .collect();
        assert_eq!(listed.len(), 1, "the published content is one transfer");
        assert_eq!(
            listed[0].completed, listed[0].chunk_count,
            "the transfer does not finish: {:?} {:?} {} of {}",
            listed[0].state, listed[0].error, listed[0].completed, listed[0].chunk_count
        );
        assert_eq!(listed[0].completed, listed[0].chunk_count);
        // The bytes of the client are the bytes of the publisher.
        let target = std::env::temp_dir().join(format!(
            "blackbox-published-export-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&target);
        let written = client.export(&listed[0].id, &target).expect("the bytes are exported");
        assert_eq!(written, payload.len() as u64);
        let written = std::fs::read(&target).expect("the exported file is readable");
        assert_eq!(written, payload, "the downloaded bytes are the published bytes");
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn a_second_client_downloads_a_published_content_over_the_overlay() {
        // The test that the publishing path was missing: the publisher and
        // the client are two engines with two stores and two keys, and the
        // bytes travel from the one to the other over the private route of
        // the publisher.  A single engine that downloads its own
        // publication proves the store and the plan; it does not prove the
        // path.
        let publisher = Engine::new(temp_config("joined-publisher")).unwrap();
        let chunk_size =
            crate::torrent::DEFAULT_CHUNK_SIZE.min(crate::storage::POOL_BLOCK_SIZE as u32) as usize;
        let payload: Vec<u8> = (0..chunk_size + chunk_size / 3)
            .map(|i| (i % 241) as u8)
            .collect();
        let published = publisher
            .publish(
                "a film only the publisher has",
                payload.clone(),
                &["film".to_string()],
                false,
            )
            .expect("the publisher publishes its content");
        assert_eq!(published.chunk_count, 2);

        // The client joins the overlay of the publisher.  It has its own
        // store: the bytes it ends up with were transferred, not shared.
        let client = Engine::join(
            temp_config("joined-client"),
            publisher.overlay_handle(),
        )
        .expect("the client joins the overlay");
        assert_ne!(
            client.node.identity.node_id, publisher.node.identity.node_id,
            "the client is a node of its own"
        );

        // The magnet link of a publication names the content id and the
        // identifier of the plan, and not the provider: the provider is the
        // node that publishes, and a link travels further than a table of
        // nodes.  The client found the content of the demonstration by a
        // blind search, and the search cache of the engine of the publisher
        // knows the content - but the cache of the *client* does not, and
        // the index of the overlay does not hold a publication (see the
        // limits of item 2.3).  The provider is therefore named here, which
        // is what a deployment would do with a link that carries it.
        let provider_route = publisher
            .node
            .private_route()
            .expect("the publisher has a private route")
            .route_id;
        let mut with_provider = Magnet::parse(&published.magnet_uri)
            .expect("the link of the publication parses");
        with_provider.provider_node = Some(publisher.node.identity.node_id);
        with_provider.provider_route = Some(provider_route);
        with_provider.descriptor_id = Some(published.descriptor_id);
        let status = match client.add_torrent(&with_provider.to_uri()) {
            Ok(status) => status,
            Err(error) => panic!("the client does not resolve the content: {error}"),
        };
        assert_eq!(status.chunk_count, 2);
        let id = status.id.clone();

        // Both engines move their nodes: the overlay is single threaded, and
        // the packet of a seeder that nobody polls never leaves its queue.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            publisher.tick();
            client.tick();
            let finished = client
                .list_torrents()
                .into_iter()
                .find(|item| item.id == id)
                .map(|item| item.completed == item.chunk_count && item.chunk_count > 0)
                .unwrap_or(false);
            if finished {
                break;
            }
        }
        let listed: Vec<_> = client
            .list_torrents()
            .into_iter()
            .filter(|item| item.id == id)
            .collect();
        assert_eq!(listed.len(), 1, "the content is one transfer of the client");
        assert_eq!(
            listed[0].completed, listed[0].chunk_count,
            "the second client does not finish the transfer: {:?} {:?} {} of {}",
            listed[0].state, listed[0].error, listed[0].completed, listed[0].chunk_count
        );

        // The bytes of the client are the bytes of the publisher, and the
        // publisher still holds its own copy: the transfer copied them.
        let target =
            std::env::temp_dir().join(format!("blackbox-joined-export-{}", std::process::id()));
        let _ = std::fs::remove_file(&target);
        let written = client
            .export(&listed[0].id, &target)
            .expect("the client exports the downloaded bytes");
        assert_eq!(written, payload.len() as u64);
        let downloaded = std::fs::read(&target).expect("the exported file is readable");
        assert_eq!(downloaded, payload, "the downloaded bytes are the published bytes");
        let _ = std::fs::remove_file(&target);

        // The publisher served it; its own list of transfers is untouched
        // by the transfer of the client.
        assert!(publisher
            .served()
            .iter()
            .any(|item| item.name == "a film only the publisher has"));
        assert!(
            publisher
                .list_torrents()
                .iter()
                .all(|item| item.id != id),
            "the transfer of the client is not a transfer of the publisher"
        );
    }

    #[test]
    fn a_content_outlives_the_publisher_that_went_offline() {
        // Item 3.1: the content distribution of the overlay was a single
        // seeder.  A client that finished a transfer holds every chunk of the
        // content and offers itself to the directory as a source of it (the
        // *seed*); a second client that holds only the link finds the seed
        // when the publisher is gone, and the bytes it ends up with are the
        // bytes of the first client.
        //
        // The test is the honest version of the claim: it does not prove a
        // swarm.  What it proves is that a content has more than one source,
        // that a source is found through the directory, and that the chunks
        // of a content can come from a peer that is not its publisher - not
        // that a peer cannot tell which chunks it got from whom, which is the
        // limit that the README names next to the blind choice of the pieces.
        //
        // The publisher is the client node of the engine that published, and
        // this test decides when it leaves: the endpoint of that node is dead
        // after the first transfer, and a request that names the route of the
        // announcement is never answered.
        let publisher = Engine::new(temp_config("swarm-publisher")).unwrap();
        // One chunk: the second client has to reach the seed, and a content
        // of one chunk is finished in the round that asks it.  A larger
        // content would rotate over the sources and spend the timeout of the
        // dead publisher on a round of its own, which is the behaviour of
        // item 3.1 and not the subject of this test.
        let chunk_size =
            crate::torrent::DEFAULT_CHUNK_SIZE.min(crate::storage::POOL_BLOCK_SIZE as u32) as usize;
        let payload: Vec<u8> = (0..chunk_size).map(|i| (i % 233) as u8).collect();
        let published = publisher
            .publish(
                "a recording of a concert",
                payload.clone(),
                &["concert".to_string()],
                false,
            )
            .expect("the publisher publishes its content");
        assert_eq!(published.chunk_count, 1, "the content is one chunk");

        // The link of the content is the link that travels: the content id
        // and the secret of the magnet.  It names no route - the holder of a
        // link that came out of a blind search does not have one - and the
        // route of the announcement is the one the transfer starts with.
        let secret = Magnet::parse(&published.magnet_uri)
            .expect("the link of the publication parses")
            .secret;
        let mut magnet = Magnet::new(published.content_id, secret, None);
        // The identifier of the plan travels in the link of a search hit as
        // well: the blind query answers with the slot of the content, and the
        // slot names the plan.
        magnet.descriptor_id = Some(published.descriptor_id);
        let link = magnet.to_uri();

        // The engine that built the overlay moves every client that joined
        // it: the requests of the joining client are answered by the nodes of
        // the overlay, and the builder moves those.  The builder has to be
        // running while the client joins, which is what the rounds below do.
        let handle = publisher.overlay_handle();
        let join = |config: EngineConfig| {
            let client = Engine::join(config, handle.clone()).expect("the client joins the overlay");
            for _ in 0..2 {
                publisher.tick();
            }
            client
        };
        let first = join(temp_config("swarm-first"));
        let second = join(temp_config("swarm-second"));

        // The engine that built the overlay moves every client that joined
        // it, so the seed of the first client answers the second client while
        // its own loop is not ticking.  That is the property the test leans
        // on: the packets of a peer are moved by the overlay and not by the
        // goodwill of the test.
        for _ in 0..4 {
            publisher.tick();
        }

        // The first client downloads the content and becomes a seed of it.
        // Both engines move their nodes: the overlay is single threaded and
        // the packet of a peer that nobody polls never leaves its queue.
        let status = match first.add_torrent(&link) {
            Ok(status) => status,
            Err(error) => panic!("the link does not resolve for the first client: {error}"),
        };
        let id = status.id.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            publisher.tick();
            first.tick();
            let finished = first
                .list_torrents()
                .into_iter()
                .find(|item| item.id == id)
                .map(|item| item.chunk_count > 0 && item.completed == item.chunk_count)
                .unwrap_or(false);
            if finished {
                break;
            }
        }
        let listed: Vec<_> = first
            .list_torrents()
            .into_iter()
            .filter(|item| item.id == id)
            .collect();
        assert_eq!(
            listed.len(),
            1,
            "the content is one transfer of the first client"
        );
        assert_eq!(
            listed[0].completed, listed[0].chunk_count,
            "the first client does not finish the transfer: {:?} {:?} {} of {}",
            listed[0].state, listed[0].error, listed[0].completed, listed[0].chunk_count
        );

        // The offer of a seed is queued by the round that finished the
        // transfer, and the beginning of the next round makes it.
        for _ in 0..8 {
            publisher.tick();
            first.tick();
        }

        // The first client offered itself: the directory names the route of
        // its seed next to the one of the publisher, and the route of the
        // seed is the route of the node of the first client.
        let (seed_route, seed_count) = {
            let seeds = crate::guard::lock(&first.seeds);
            (
                seeds.first().map(|seed| seed.route),
                seeds.len(),
            )
        };
        assert_eq!(seed_count, 1, "the finished transfer is a seed");
        let seed_route = seed_route
            .flatten()
            .expect("the seed offered a route of its own");
        let routes = match first.node.fetch_seeds(published.content_id) {
            Ok(routes) => routes,
            Err(error) => panic!("the directory does not name the sources: {error}"),
        };
        assert!(
            routes.contains(&seed_route),
            "the directory names the seed {seed_route:?}: {routes:?}"
        );
        assert!(
            routes.contains(&published.provider_route),
            "the source of the announcement is part of the answer: {routes:?}"
        );

        // The publisher leaves the overlay: the endpoint of its node is taken
        // out of the network, the way a provider that switched its machine
        // off is gone.  A request that names it is not answered.
        let provider = publisher.node.identity.info.addr.clone();
        publisher.overlay.network.set_endpoint(
            &provider,
            crate::net::EndpointState {
                alive: false,
                ..crate::net::EndpointState::default()
            },
        );

        // The second client holds only the link.  The source of the link is
        // gone, so the plan and the chunk come from the seed of the first
        // client.
        let status = match second.add_torrent(&link) {
            Ok(status) => status,
            Err(error) => panic!("the link does not resolve while the publisher is gone: {error}"),
        };
        let id = status.id.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            publisher.tick();
            first.tick();
            second.tick();
            let finished = second
                .list_torrents()
                .into_iter()
                .find(|item| item.id == id)
                .map(|item| item.chunk_count > 0 && item.completed == item.chunk_count)
                .unwrap_or(false);
            if finished {
                break;
            }
        }
        let listed: Vec<_> = second
            .list_torrents()
            .into_iter()
            .filter(|item| item.id == id)
            .collect();
        assert_eq!(
            listed.len(),
            1,
            "the content is one transfer of the second client"
        );
        assert_eq!(
            listed[0].completed, listed[0].chunk_count,
            "the content of the publisher that went offline is not reachable: {:?} {:?} {} of {}",
            listed[0].state,
            listed[0].error,
            listed[0].completed,
            listed[0].chunk_count
        );

        // The bytes of the second client are the bytes of the publisher.
        let target =
            std::env::temp_dir().join(format!("blackbox-swarm-export-{}", std::process::id()));
        let _ = std::fs::remove_file(&target);
        let written = match second.export(&listed[0].id, &target) {
            Ok(written) => written,
            Err(error) => panic!("the second client does not export its bytes: {error}"),
        };
        assert_eq!(written, payload.len() as u64);
        let downloaded = std::fs::read(&target).expect("the exported file is readable");
        assert_eq!(
            downloaded, payload,
            "the bytes of the seed are the bytes of the publisher"
        );
        let _ = std::fs::remove_file(&target);
        first.shutdown();
        second.shutdown();
        publisher.shutdown();
    }

    #[test]
    fn a_published_content_is_found_by_a_blind_search() {
        // The keywords of a publication go into the keyword directory of the
        // index, which is what a user who does not have the link has.
        let engine = Engine::new(temp_config("published-search")).unwrap();
        let published = engine
            .publish(
                "a careful documentary about the protocol",
                vec![7u8; 4096],
                &["careful".to_string()],
                false,
            )
            .expect("the content is published");
        // A search hit is a link without the secret of the content: the
        // secret is what the holder of the magnet link has, and a result
        // that carried it would hand the content to everybody who searches
        // for a word.  So the hit names the content by its id.
        let content_id = hex::encode(published.content_id);
        let hits = engine.search("careful").expect("the search is answered");
        assert!(
            hits.iter().any(|hit| hit.magnet == content_id),
            "the published content is found by its own keyword: {hits:?}"
        );
        // A word of the title finds it as well: the title is indexed.
        let hits = engine.search("documentary").expect("the search is answered");
        assert!(
            hits.iter().any(|hit| hit.magnet == content_id),
            "the published content is found by a word of its title"
        );
        // A content that nobody published is not found.
        let hits = engine
            .search("no-such-word-in-the-index")
            .expect("the search is answered");
        assert!(hits.is_empty(), "an unknown keyword finds nothing");
    }

    #[test]
    fn a_withdrawn_publication_is_not_served_and_not_found() {
        // The withdrawal of a publication is the end of it on this node: the
        // bytes are no longer served, the title is no longer found, and a
        // link to the content names the withdrawal instead of waiting for a
        // provider that is gone.
        let engine = Engine::new(temp_config("withdrawn-publication")).unwrap();
        let published = engine
            .publish(
                "a documentary that will be taken back",
                vec![9u8; 4096],
                &["taken-back".to_string()],
                false,
            )
            .expect("the content is published");
        let content_id = published.content_id;
        let magnet_uri = published.magnet_uri.clone();
        assert!(engine.serves(&content_id));
        assert!(!engine
            .search("taken-back")
            .expect("the search is answered")
            .is_empty());

        assert!(engine
            .withdraw(content_id)
            .expect("the publisher withdraws its own content"));
        // The node does not serve the bytes any more: a peer that asks for a
        // chunk of the content finds nothing.
        assert!(!engine.serves(&content_id));
        // The catalogue of the demonstration is served by every engine and
        // stays: what left the list is the publication that was withdrawn.
        assert!(
            engine
                .served()
                .iter()
                .all(|item| item.content_id != content_id),
            "the withdrawn content is not served any more"
        );
        // The title is gone from the search, so a user who does not have the
        // link cannot find it.
        let hits = engine.search("taken-back").expect("the search is answered");
        let withdrawn_hit = hex::encode(content_id);
        assert!(
            hits.iter().all(|hit| hit.magnet != withdrawn_hit),
            "a withdrawn content is not a search result: {hits:?}"
        );
        // A second withdrawal is answered like the first: a directory that
        // said "there was nothing to withdraw" would be an oracle for who
        // announced what, and of two publishers that both withdraw, each one
        // would learn something about the other.  The second answer is asked
        // before a client joins, because the pump of a joined engine moves
        // the same nodes and this test is not about the pair of pumps.
        assert!(engine
            .withdraw(content_id)
            .expect("a repeated withdrawal answers the directory"));

        // The link says what happened, and it says it plainly: a client that
        // waited for a provider would wait for nobody.  A second engine is a
        // client that never published anything and only holds the link.
        let client = crate::engine::Engine::join(
            temp_config("withdrawn-publication-client"),
            engine.overlay_handle(),
        )
        .expect("the client joins the overlay");
        let error = client
            .add_torrent(&magnet_uri)
            .expect_err("a withdrawn content is not a transfer");
        assert!(
            error.to_string().contains("withdrawn"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_publication_that_the_node_cannot_serve_is_refused() {
        // A publication of nothing is refused before anything is announced:
        // a slot that names a content without bytes is a slot that leads
        // nowhere.
        let engine = Engine::new(temp_config("published-empty")).unwrap();
        let error = engine
            .publish("an empty content", Vec::new(), &[], false)
            .expect_err("a content without bytes is refused");
        assert!(
            error.to_string().contains("without bytes"),
            "unexpected error: {error}"
        );
        // The index did not grow: nothing was announced.
        assert!(
            engine.served().iter().all(|item| item.name != "an empty content"),
            "the refused content is not served"
        );
    }

    #[test]
    fn a_transfer_that_cannot_reach_its_provider_fails_with_a_reason() {
        // A provider that does not answer must not leave the transfer
        // waiting for the whole lifetime of the client.  The user has to
        // see a reason, the transfer has to stop holding up the other
        // transfers, and the user has to be able to try it again.
        let engine = Engine::new(temp_config("no-provider")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();

        // The provider is gone: the endpoint of its node is taken out of the
        // network, the way a provider that switched its machine off is gone,
        // and the route of the transfer is broken so that the round does not
        // spend a timeout on it.
        let provider = engine.overlay_nodes[1].identity.info.addr.clone();
        engine.overlay.network.set_endpoint(
            &provider,
            crate::net::EndpointState {
                alive: false,
                ..crate::net::EndpointState::default()
            },
        );
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.route = Some(CompiledRoute::default());
        }

        // The transfer is tried a few times and then failed with a reason.
        for _ in 0..32 {
            engine.tick();
            if engine.list_torrents().first().map(|item| item.state)
                == Some(TorrentStateKind::Failed)
            {
                break;
            }
        }
        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the transfer stays in the list");
        assert_eq!(
            listed[0].state,
            TorrentStateKind::Failed,
            "a transfer that cannot reach its provider has to fail"
        );
        let reason = listed[0].error.clone().expect("the reason has to be visible");
        assert!(
            reason.contains("did not answer"),
            "unexpected reason: {reason}"
        );

        // The user can try the transfer again: the reason of the old
        // failure is cleared and the transfer runs again.
        let retried = engine.resume(&status.id).unwrap();
        assert_eq!(
            retried.state,
            TorrentStateKind::Downloading,
            "the transfer has to run again"
        );
        assert!(
            retried.error.is_none(),
            "the reason of the old failure must not stay on the screen"
        );
        engine.shutdown();
    }

    #[test]
    fn a_failed_source_is_dropped_and_not_asked_again() {
        // Item 3.1: the transfer works through the sources of its content.
        // A source that failed is dropped from the rotation of this transfer,
        // and a later question for the sources of the content does not hand
        // the same dead route back - otherwise a client with two sources
        // would spend every other round on the timeout of the one that is
        // gone.
        let engine = Engine::new(temp_config("dropped-source")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        // The source of the link is dead: the request fails at once, the way
        // it does when a source stopped answering.  The round asks the
        // sources of the content in turn, so the route of the transfer is
        // replaced by a broken one and the directory is the only place that
        // still names a source.
        let source = {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .expect("the transfer is in the list");
            let source = entry
                .route
                .as_ref()
                .map(|route| route.route_id())
                .expect("the transfer has a source");
            entry.route = Some(CompiledRoute::default());
            entry.alternates.clear();
            entry.source = 0;
            entry.dropped.clear();
            entry.sources_asked = false;
            (source, entry.magnet.info_hash)
        };
        let (source, content_id) = source;
        // The directory names the source as a seed of the content, so a
        // client that asks for the sources of the content is handed the
        // route again.  The route exists in the registry of the directory:
        // it is the route of the provider of the demonstration.
        {
            let directory = &engine.overlay_nodes[0];
            let mut seeds = crate::guard::lock(&directory.directory_seeds);
            seeds.insert(content_id, vec![source]);
        }
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .expect("the transfer is in the list");
            entry.dropped.push(source);
        }
        // The question is answered, and the route it names is not taken: the
        // route that failed this transfer is what the list of the failures
        // is for.
        assert!(
            !engine.learn_sources(&status.id),
            "a dropped route is not handed back to the transfer"
        );
        {
            let torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter()
                .find(|item| item.status.id == status.id)
                .expect("the transfer is in the list");
            assert!(
                !entry.alternates.iter().any(|route| route.route_id() == source),
                "the dropped source is not part of the rotation"
            );
        }
        // A source that did not fail is taken, so the check above is about
        // the list of the failures and not about the mechanism in general.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .expect("the transfer is in the list");
            entry.dropped.clear();
            entry.sources_asked = false;
        }
        assert!(
            engine.learn_sources(&status.id),
            "a source that did not fail is taken into the rotation"
        );
        {
            let torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter()
                .find(|item| item.status.id == status.id)
                .expect("the transfer is in the list");
            assert!(
                entry.alternates.iter().any(|route| route.route_id() == source),
                "the source is part of the rotation now"
            );
        }
        engine.shutdown();
    }

    /// Download a content of the demonstration and return the number of
    /// frames that the client of the engine emitted.
    fn frames_of_a_download(name: &str, cover_frames: usize) -> u64 {
        let config = EngineConfig {
            cover_frames,
            ..temp_config(name)
        };
        let engine = Engine::new(config).expect("the engine is built");
        // The catalogue of the demonstration is offered by the client of this
        // engine as well (item 3.1), and the offer is a message of the
        // overlay like any other.  The build only queues the offer, so the
        // first round is the round that makes it: the round is spent before
        // the count starts, and the count is the one of the transfer.
        engine.tick();
        // The catalogue of the demonstration is indexed with five titles,
        // and the seeder serves the third one: the archive of the
        // demonstration.  A title that the seeder does not hold is refused
        // by the seeder - named and honestly - and not answered with the
        // plan of the content that it happens to serve.
        let hit = engine
            .search("demonstration")
            .expect("the catalogue is searchable")
            .into_iter()
            .next()
            .expect("the catalogue has a content");
        engine
            .add_torrent(&hit.magnet_uri)
            .expect("the content is added");
        // The count is the one of the transfer: the search, the fetch of the
        // descriptor and the offer of the catalogue are messages of their own
        // and are not part of a session of the transfer.  What the count
        // holds is the frame of the batch of chunks and the cover that fills
        // the session of the round that asked for it.
        let before = engine.node.stats().emitted_frames;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            engine.tick();
            let done = engine
                .list_torrents()
                .into_iter()
                .any(|item| item.chunk_count > 0 && item.completed == item.chunk_count);
            if done {
                break;
            }
        }
        let stats = engine.node.stats();
        engine.shutdown();
        let frames = stats.emitted_frames.saturating_sub(before);
        // What the round that carried the transfer contained, as text: a
        // test that compares the counts of two downloads can read it when it
        // fails on a count that does not land on the grid.
        eprintln!(
            "frames of {name}: emitted {frames}, cover {}",
            stats.cover_frames_sent
        );
        frames
    }

    #[test]
    fn the_frames_of_a_download_do_not_describe_the_transfer() {
        // Item 2.4, the half that was missing: the node could fill a
        // session, but the engine never asked for one, so the count of the
        // frames of a transfer still described it.
        //
        // A transfer of this catalogue is wider than one session of the
        // default width, so the count is the number of the sessions that
        // the transfer needed - a coarse grid, not the number of the
        // chunks.  The test compares the same download with and without
        // the setting, and then a download of a second content: two
        // transfers of the same catalogue are the same count.
        // The width of the session is a constant of this test and not the
        // cap: a session of the cap would hide a whole download in a single
        // grid step, and the test would pass without measuring anything.
        let level = 16;
        let bare = frames_of_a_download("count-bare", 0);
        let covered = frames_of_a_download("count-covered", level);
        assert!(bare > 0, "the download emitted frames");
        assert!(
            covered >= bare,
            "the cover fills the session of the transfer, it cannot need fewer frames: \
             {covered} < {bare}"
        );
        assert_eq!(
            covered % level as u64,
            0,
            "the frames of the download land on the grid of the session: \
             covered {covered}, bare {bare}"
        );
        // Without the setting the grid is not there - that is the leak.
        assert_ne!(
            bare % level as u64,
            0,
            "without cover the count is the count of the chunks"
        );
    }

    #[test]
    fn a_session_of_one_frame_is_refused() {
        // A level of one would make every message a session of its own and
        // the count would follow the transfer again: the setting is refused
        // instead of being accepted as a privacy that it is not.
        let error = refusal(EngineConfig {
            cover_frames: 1,
            ..temp_config("one-frame")
        });
        assert!(
            error.contains("one cover frame") || error.contains("session"),
            "unexpected error: {error}"
        );
        let error = refusal(EngineConfig {
            cover_frames: MAX_COVER_FRAMES + 1,
            ..temp_config("too-many-frames")
        });
        assert!(
            error.contains("cover frames"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_recommended_level_of_cover_traffic_covers_a_whole_round() {
        // Item 2.4 left the mechanism in the core and the setting at zero on
        // every surface.  A surface that offers the setting needs a level
        // for this protocol version, and a level for a whole round is one
        // that no round of the engine can outgrow: the round asks for at
        // most one batch of chunks, and the request and the answer are
        // frames of their own.
        let round = crate::node::MAX_CHUNK_BATCH + crate::node::CHUNK_ROUND_MARGIN;
        assert_eq!(RECOMMENDED_COVER_FRAMES, round);
        // The recommendation is a level that the configuration accepts, and
        // it is not a session of one frame.
        assert!(RECOMMENDED_COVER_FRAMES > 1);
        assert!(RECOMMENDED_COVER_FRAMES <= MAX_COVER_FRAMES);
        EngineConfig {
            cover_frames: RECOMMENDED_COVER_FRAMES,
            ..temp_config("recommended-cover")
        }
        .validate()
        .expect("the recommended level is a level the engine accepts");

        // The diagnostics name the level the client runs with and the one
        // the engine recommends: a surface reads both, so it can neither
        // show a level that is not in force nor carry a constant that a
        // release makes stale.
        let engine = Engine::new(temp_config("recommended-cover-diagnostics")).unwrap();
        let diagnostics = engine.diagnostics();
        assert_eq!(diagnostics.cover_frames, 0, "the default sends no cover");
        assert_eq!(diagnostics.recommended_cover_frames, RECOMMENDED_COVER_FRAMES);
        let engine = Engine::new(EngineConfig {
            cover_frames: RECOMMENDED_COVER_FRAMES,
            ..temp_config("recommended-cover-on")
        })
        .unwrap();
        assert_eq!(
            engine.diagnostics().cover_frames,
            RECOMMENDED_COVER_FRAMES,
            "the diagnostics follow the setting"
        );
    }

    #[test]
    fn a_failed_transfer_can_be_tried_again() {
        // A transfer that failed waits for the user: the reason is shown
        // and the transfer is started once more when the user asks for it.
        // The reason of the failure that is over must not stay on the
        // screen, it describes a run that does not exist any more.
        let engine = Engine::new(temp_config("retry")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        // The transfer failed: the provider refused the request.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.status.state = TorrentStateKind::Failed;
            entry.status.error = Some("the provider refused the request".into());
        }

        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the failed transfer stays in the list");
        assert_eq!(listed[0].state, TorrentStateKind::Failed);
        assert!(
            listed[0].error.is_some(),
            "the reason of the failure has to be visible"
        );

        let retried = engine.resume(&status.id).unwrap();
        assert_eq!(
            retried.state,
            TorrentStateKind::Downloading,
            "the transfer has to run again"
        );
        assert!(
            retried.error.is_none(),
            "the reason of the old failure must not stay on the screen"
        );
        engine.shutdown();
    }

    #[test]
    fn a_provider_that_answers_without_a_chunk_fails_the_transfer() {
        // A provider that answers with nothing is as gone as a provider
        // that does not answer at all.  The transfer must not wait for it
        // for the whole lifetime of the client: it has to fail with a
        // reason the user can see.
        struct SilentChunks {
            inner: SeederHandler,
        }

        impl RequestHandler for SilentChunks {
            fn handle(
                &self,
                node: &Node,
                session_key: &[u8; 32],
                payload: &RequestPayload,
                budget: usize,
            ) -> Result<ResponsePayload> {
                match payload {
                    // The descriptor is still served, the transfer has to
                    // start before the provider can be silent.
                    RequestPayload::Chunk { .. } => {
                        Ok(ResponsePayload::Chunks { chunks: Vec::new() })
                    }
                    other => self.inner.handle(node, session_key, other, budget),
                }
            }
        }

        let engine = Engine::new(temp_config("silent-provider")).unwrap();
        // The provider of the overlay answers the chunks with nothing.
        engine.overlay_nodes[1].set_handler(Arc::new(SilentChunks {
            inner: SeederHandler {
                content: engine.provider.clone(),
                seeds: engine.seeds.clone(),
                plans: None,
                store: engine.store.clone(),
            },
        }));

        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        engine.add_torrent(&hits[0].magnet_uri).unwrap();

        // The transfer is tried a few times and then failed with a reason.
        for _ in 0..64 {
            engine.tick();
            if engine.list_torrents().first().map(|item| item.state)
                == Some(TorrentStateKind::Failed)
            {
                break;
            }
        }
        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the transfer stays in the list");
        assert_eq!(
            listed[0].state,
            TorrentStateKind::Failed,
            "a provider that answers nothing has to fail the transfer"
        );
        let reason = listed[0].error.clone().expect("the reason has to be visible");
        assert!(
            reason.contains("did not answer"),
            "unexpected reason: {reason}"
        );
        assert_eq!(
            listed[0].completed, 0,
            "nothing was stored for the chunks that never arrived"
        );
        engine.shutdown();
    }

    #[test]
    fn an_answer_that_the_client_did_not_ask_for_is_not_progress() {
        // The wire format allows a peer to answer with a message that the
        // client did not ask for.  Such an answer is not progress: a
        // transfer that counted it would wait for the provider for the
        // whole lifetime of the client without ever telling anybody that
        // it is stuck.
        let answer = ProviderAnswer::read(Message::Request {
            session_pub: [0u8; 32],
            reply_path: Vec::new(),
            request_id: 1,
            payload: RequestPayload::NodeList,
            wire_version: 0,
            reply_box: None,
        });
        assert!(
            matches!(answer, ProviderAnswer::Unexpected),
            "a request is not an answer"
        );

        // A refusal is a refusal, and the reason is kept.
        let answer = ProviderAnswer::read(Message::Error {
            request_id: 1,
            message: "the proof is wrong".to_string(),
        });
        match answer {
            ProviderAnswer::Refused(reason) => assert_eq!(reason, "the proof is wrong"),
            other => panic!("unexpected answer: {other:?}"),
        }

        // Both wire generations move the payload into a zeroizing owner.
        let answer = ProviderAnswer::read(Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunk { index: 3, data: vec![5, 6] },
        });
        match answer {
            ProviderAnswer::Chunks(chunks) => {
                assert_eq!(chunks[0].0, 3);
                assert_eq!(chunks[0].1.as_slice(), &[5, 6]);
            }
            other => panic!("unexpected answer: {other:?}"),
        }

        // The chunks of a batch are the chunks of the answer.
        let answer = ProviderAnswer::read(Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunks {
                chunks: vec![crate::node::ChunkData {
                    index: 4,
                    data: vec![1u8, 2u8],
                }],
            },
        });
        match answer {
            ProviderAnswer::Chunks(chunks) => {
                assert_eq!(chunks.len(), 1);
                assert_eq!(chunks[0].0, 4);
                assert_eq!(chunks[0].1.as_slice(), &[1, 2]);
            }
            other => panic!("unexpected answer: {other:?}"),
        }

        // An answer that carries something else is not a chunk either.
        let answer = ProviderAnswer::read(Message::Response {
            request_id: 1,
            payload: ResponsePayload::Ok,
        });
        assert!(
            matches!(answer, ProviderAnswer::Unexpected),
            "an acknowledgement is not a chunk"
        );
    }

    #[test]
    fn unexpected_chunks_in_descriptor_responses_are_wiped() {
        struct WrongDescriptor { batch: bool }
        impl RequestHandler for WrongDescriptor {
            fn handle(
                &self,
                _node: &Node,
                _session_key: &[u8; 32],
                payload: &RequestPayload,
                _budget: usize,
            ) -> Result<ResponsePayload> {
                match payload {
                    RequestPayload::Descriptor { .. } if self.batch => {
                        Ok(ResponsePayload::Chunks { chunks: vec![
                            crate::node::ChunkData { index: 0, data: vec![91; 173] },
                            crate::node::ChunkData { index: 1, data: vec![92; 181] },
                        ] })
                    }
                    RequestPayload::Descriptor { .. } => {
                        Ok(ResponsePayload::Chunk { index: 0, data: vec![91; 173] })
                    }
                    _ => Err(Error::Unsupported("test handler".into())),
                }
            }
        }

        for batch in [false, true] {
            let name = if batch { "unexpected-batch" } else { "unexpected-chunk" };
            let engine = Engine::new(temp_config(name)).unwrap();
            let hits = engine.search("blackbox").unwrap();
            assert!(!hits.is_empty());
            engine.overlay_nodes[1].set_handler(Arc::new(WrongDescriptor { batch }));
            crate::node::WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
            let error = engine.add_torrent(&hits[0].magnet_uri).unwrap_err();
            let wiped = crate::node::WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
            assert!(error.to_string().contains("unexpected descriptor response"));
            // Each chunk has a serving copy and a decoded receiver copy. Both
            // must have been wiped before their allocations were released.
            for length in if batch { vec![173, 181] } else { vec![173] } {
                let buffers: Vec<_> = wiped.iter().filter(|buffer| buffer.len() == length).collect();
                assert!(buffers.len() >= 2, "missing a wipe for length {length}");
                assert!(buffers.iter().all(|buffer| buffer.iter().all(|byte| *byte == 0)));
            }
            engine.shutdown();
        }
    }

    #[test]
    fn unexpected_chunks_in_shard_responses_are_wiped() {
        struct WrongShard;
        impl RequestHandler for WrongShard {
            fn handle(
                &self,
                _node: &Node,
                _session_key: &[u8; 32],
                _payload: &RequestPayload,
                _budget: usize,
            ) -> Result<ResponsePayload> {
                Ok(ResponsePayload::Chunks { chunks: vec![
                    crate::node::ChunkData { index: 0, data: vec![91; 173] },
                ] })
            }
        }
        let engine = Engine::new(temp_config("unexpected-shard-chunk")).unwrap();
        engine.overlay_nodes[2].set_handler(Arc::new(WrongShard));
        crate::node::WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let error = engine.search("blackbox").unwrap_err();
        let wiped = crate::node::WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert!(error.to_string().contains("unexpected answer of the shard"));
        let buffers: Vec<_> = wiped.iter().filter(|buffer| buffer.len() == 173).collect();
        assert!(buffers.len() >= 2, "both the sender and receiver must wipe their copies");
        assert!(buffers.iter().all(|buffer| buffer.iter().all(|byte| *byte == 0)));
        engine.shutdown();
    }

    #[test]
    fn a_link_that_was_never_searched_for_is_resolved_by_its_content_id() {
        // Roadmap 2.1: a user pastes a link that the overlay never searched
        // for.  The content id is carried by the link, so the lookup reveals
        // nothing that the client does not bring.
        let engine = Engine::new(temp_config("lookup-known")).unwrap();
        // The magnet of a content of the demonstration, with its secret but
        // without the provider fields that a search fills in.
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demonstration is searchable");
        let found = crate::torrent::Magnet::parse(&hits[0].magnet_uri).unwrap();
        let bare = crate::torrent::Magnet::new(found.info_hash, found.secret, None);
        // The cache of the last search is empty: the link has to be
        // resolved by its content id alone.  The torrent of the search is
        // forgotten as well, otherwise the second add names a torrent that
        // is already known instead of asking the index.
        {
            let mut cache = crate::guard::lock(&engine.search_cache);
            cache.clear();
        }
        crate::guard::lock(&engine.torrents).clear();
        assert_eq!(crate::guard::lock(&engine.search_cache).len(), 0);
        let status = engine
            .add_torrent(&bare.to_uri())
            .expect("the index resolves the content id of the link");
        assert!(status.chunk_count > 0, "the descriptor described chunks");
        assert_eq!(
            crate::guard::lock(&engine.search_cache).len(),
            1,
            "the resolved slot is remembered like one of a search"
        );
        // A content id that the index does not know reports the missing
        // provider instead of a protocol error.
        let unknown = crate::torrent::Magnet::new([0xEEu8; crate::torrent::CONTENT_ID_LEN], [1u8; 20], None);
        let error = engine.add_torrent(&unknown.to_uri()).unwrap_err();
        assert!(
            error.to_string().contains("provider"),
            "an unknown content names the missing provider: {error}"
        );
        engine.shutdown();
    }

    #[test]
    fn a_provider_cannot_substitute_the_descriptor_of_another_content() {
        // A provider knows the secret of its content and can therefore seal
        // the descriptor of a *different* content.  The client has to bind
        // the descriptor to the content id it asked for, otherwise it would
        // store the chunks of the wrong content under the name of the
        // content it wanted.
        let engine = Engine::new(temp_config("substitute")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        // The provider swaps the descriptor behind the back of the client.
        // The blob is sealed with the secret of the magnet, so it decrypts
        // without an error and every structural check passes.
        {
            let mut provider = crate::guard::lock(&*engine.provider);
            let content = provider.single_mut().expect("the engine serves a content");
            content.descriptor = TorrentDescriptor::from_bytes(
                "an unrelated documentary",
                b"a completely different payload",
                4096,
            );
        }

        // The descriptor is dropped, so the next attempt fetches it again.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor = None;
            entry.status.state = TorrentStateKind::Paused;
        }

        let error = engine
            .resume(&status.id)
            .expect_err("the substituted descriptor has to be rejected");
        assert!(
            error.to_string().contains("another content"),
            "unexpected error: {error}"
        );
        // The failure stays visible and the transfer can be retried.
        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the torrent stays in the list");
        assert!(
            listed[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("another content"),
            "the reason of the failure has to be visible: {:?}",
            listed[0].error
        );
        engine.shutdown();
    }

    #[test]
    fn the_wipe_removes_the_blinded_data_and_the_transfers() {
        // The store of the engine lives on the disk and outlives the
        // engine.  A restart of the client leaves files behind that the
        // engine does not know any more, and such a file cannot be removed
        // with `cancel`.  The wipe is the way out.
        let engine = Engine::new(temp_config("wipe")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");
        // The transfer runs until every chunk is stored, so that the store
        // holds blinded chunk files and not only the descriptor.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut done = false;
        while !done && std::time::Instant::now() < deadline {
            engine.tick();
            done = engine
                .list_torrents()
                .first()
                .map(|item| item.state == TorrentStateKind::Seeding)
                .unwrap_or(false);
        }
        assert!(done, "the transfer has to finish");
        let before = engine.store.stats().unwrap();
        assert!(
            before.blocks > 0,
            "the store has to hold the blinded chunks of the transfer"
        );
        assert!(
            before.total_bytes > 0,
            "the store has to hold the blinded data of the transfer"
        );

        let forgotten = engine.wipe_store().unwrap();
        assert_eq!(forgotten, 1, "the transfer has to be forgotten");
        assert!(
            engine.list_torrents().is_empty(),
            "the transfers have to be gone"
        );
        let after = engine.store.stats().unwrap();
        assert_eq!(
            after.total_bytes, 0,
            "the blinded data has to be removed from the disk"
        );
        assert_eq!(
            after.blocks, 0,
            "the blinded blocks have to be removed from the disk"
        );
        engine.shutdown();
    }

    #[test]
    fn the_wipe_of_an_empty_engine_succeeds() {
        let engine = Engine::new(temp_config("wipe-empty")).unwrap();
        assert_eq!(engine.wipe_store().unwrap(), 0);
        assert!(engine.list_torrents().is_empty());
        engine.shutdown();
    }

    #[test]
    fn the_audit_of_the_store_is_not_repeated_for_the_same_bytes() {
        // The audit reads every file of the store, hashes it and searches
        // it for the plaintext of the known contents.  The client reads the
        // diagnostics of the engine every second, so the audit must not be
        // executed again for the bytes that it has already seen.
        let engine = Engine::new(temp_config("audit-cache")).unwrap();
        let first = engine.diagnostics().audit;
        assert_eq!(engine.audit_runs(), 1, "the audit has to run once");
        assert!(first.clean, "the store of a fresh engine is clean");

        // A second look at the same store must reuse the report.
        let second = engine.diagnostics().audit;
        assert_eq!(
            engine.audit_runs(),
            1,
            "the audit must not be repeated for the same bytes"
        );
        assert_eq!(first.files_scanned, second.files_scanned);

        // A change of the store has to be seen by the next audit.
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut done = false;
        while !done && std::time::Instant::now() < deadline {
            engine.tick();
            done = engine
                .list_torrents()
                .first()
                .map(|item| item.state == TorrentStateKind::Seeding)
                .unwrap_or(false);
        }
        assert!(done, "the transfer has to finish");

        let third = engine.diagnostics().audit;
        assert!(
            engine.audit_runs() > 1,
            "a change of the store has to trigger a new audit"
        );
        assert!(
            third.files_scanned > first.files_scanned,
            "the audit has to see the files of the transfer: {} against {}",
            third.files_scanned,
            first.files_scanned
        );
        assert!(third.clean, "the blinded data must not leak");
        engine.shutdown();
    }

    #[test]
    fn an_exported_content_matches_its_descriptor() {
        // The export is the one place where cleartext reaches the disk.  The
        // file it writes has to be exactly the content the descriptor
        // describes: the length of every chunk belongs to the plan of the
        // content, and the plan is bound to the content id.
        let engine = Engine::new(temp_config("export")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        // The transfer runs until every chunk is stored.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut done = false;
        while !done && std::time::Instant::now() < deadline {
            engine.tick();
            done = engine
                .list_torrents()
                .first()
                .map(|item| item.state == TorrentStateKind::Seeding)
                .unwrap_or(false);
        }
        assert!(done, "the transfer has to finish");

        let descriptor = {
            let torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor.clone().expect("the descriptor was fetched")
        };

        let target = std::env::temp_dir().join("blackbox-engine-export.bin");
        let written = engine.export(&status.id, &target).unwrap();
        let exported = std::fs::read(&target).unwrap();
        assert_eq!(exported.len() as u64, written);
        assert_eq!(
            exported.len() as u64,
            descriptor.size,
            "the exported file has the size of the content"
        );

        // Every chunk of the file is the chunk the descriptor describes.
        let mut offset = 0usize;
        for chunk in &descriptor.chunks {
            let end = offset + chunk.len as usize;
            assert_eq!(
                crate::crypto::sha3_512(&exported[offset..end]),
                chunk.hash,
                "the exported chunk {} does not match the descriptor",
                chunk.index
            );
            offset = end;
        }
        assert_eq!(offset, exported.len());
        // The file is written next to the target and moved into place: no
        // half written file of cleartext may stay behind.
        let leftovers = std::fs::read_dir(
            target
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("blackbox-engine-export.bin.blackbox-part")
        })
        .count();
        assert_eq!(leftovers, 0, "no temporary file may stay behind");
        let _ = std::fs::remove_file(&target);
        engine.shutdown();
    }

    #[test]
    fn a_failed_export_leaves_no_cleartext_behind() {
        // The export is the one place where cleartext reaches the disk.  A
        // transfer that is not complete must not write anything at all, and
        // the file that is written has to be moved into place only after
        // every chunk was verified.
        let engine = Engine::new(temp_config("export-fail")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();

        let target = std::env::temp_dir().join("blackbox-engine-export-fail.bin");
        let _ = std::fs::remove_file(&target);
        let error = engine
            .export(&status.id, &target)
            .expect_err("an unfinished transfer cannot be exported");
        assert!(
            error.to_string().contains("not complete"),
            "unexpected error: {error}"
        );
        assert!(
            !target.exists(),
            "the target of a failed export must not exist"
        );
        let leftovers = std::fs::read_dir(
            target
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("blackbox-engine-export-fail.bin.blackbox-part")
        })
        .count();
        assert_eq!(leftovers, 0, "no temporary file may stay behind");
        engine.shutdown();
    }

    #[test]
    fn an_export_that_cannot_be_moved_leaves_no_cleartext_behind() {
        // The cleartext of a finished export waits in the temporary file
        // until it is moved into place.  A move that fails must not leave
        // the cleartext of the content on the disk.
        let engine = Engine::new(temp_config("export-move")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();

        // The transfer runs until every chunk is stored.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut done = false;
        while !done && std::time::Instant::now() < deadline {
            engine.tick();
            done = engine
                .list_torrents()
                .first()
                .map(|item| item.state == TorrentStateKind::Seeding)
                .unwrap_or(false);
        }
        assert!(done, "the transfer has to finish");

        // The target is a directory: the file cannot be moved into its
        // place.
        let target = std::env::temp_dir().join("blackbox-engine-export-move");
        let _ = std::fs::remove_dir_all(&target);
        std::fs::create_dir_all(&target).expect("the directory is created");
        let error = engine
            .export(&status.id, &target)
            .expect_err("a directory cannot be replaced by a file");
        assert!(!error.to_string().is_empty(), "the reason has to be named");

        // The cleartext of the content is not left behind.
        let leftovers = std::fs::read_dir(
            target
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("blackbox-engine-export-move.blackbox-part")
        })
        .count();
        assert_eq!(leftovers, 0, "no temporary file may stay behind");
        let _ = std::fs::remove_dir_all(&target);
        engine.shutdown();
    }

    #[test]
    fn a_provider_cannot_change_the_plan_of_a_content() {
        // The content id binds the whole plan of the content: the length of
        // every chunk, the size of the content and the name.  A provider
        // that changes one of them would hand out a file that does not
        // match the content id, and it could make the client reserve an
        // absurd amount of memory when it exports the content.  The client
        // has to refuse such a descriptor.
        let engine = Engine::new(temp_config("plan")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();

        // The provider changes the length of the last chunk and the size of
        // the content, so the plan stays consistent.  The content id of the
        // descriptor is left alone: the descriptor does not describe the
        // content it claims to describe any more.
        {
            let mut provider = crate::guard::lock(&*engine.provider);
            let content = provider.single_mut().expect("the engine serves a content");
            let last = content.descriptor.chunks.len() - 1;
            content.descriptor.chunks[last].len -= 1;
            content.descriptor.size -= 1;
        }

        // The descriptor is dropped, so the next attempt fetches it again.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor = None;
            entry.status.state = TorrentStateKind::Paused;
        }

        let error = engine
            .resume(&status.id)
            .expect_err("the changed plan has to be rejected");
        assert!(
            error.to_string().contains("content id"),
            "unexpected error: {error}"
        );
        // The failure stays visible and the transfer can be retried.
        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the torrent stays in the list");
        assert!(
            listed[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("content id"),
            "the reason of the failure has to be visible: {:?}",
            listed[0].error
        );

        // The provider is smarter now: it recomputes the content id of the
        // descriptor, so the descriptor is coherent on its own.  Only the
        // content id of the magnet link does not match any more.
        {
            let mut provider = crate::guard::lock(&*engine.provider);
            let content = provider.single_mut().expect("the engine serves a content");
            let info_hash = content.descriptor.compute_info_hash();
            content.descriptor.info_hash = info_hash;
        }
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor = None;
            entry.status.state = TorrentStateKind::Paused;
        }
        let error = engine
            .resume(&status.id)
            .expect_err("the changed plan has to be rejected");
        assert!(
            error.to_string().contains("another content"),
            "unexpected error: {error}"
        );
        engine.shutdown();
    }

    #[test]
    fn a_descriptor_that_does_not_fit_together_is_refused() {
        // A descriptor whose plan does not fit together is refused before
        // the client acts on it.  The size of the content is a number the
        // provider chose: a client that believed it would try to reserve
        // that amount of memory when the content was exported.
        let engine = Engine::new(temp_config("incoherent")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();

        {
            let mut provider = crate::guard::lock(&*engine.provider);
            let content = provider.single_mut().expect("the engine serves a content");
            // The size of the content is inflated.
            content.descriptor.size = u64::MAX;
        }

        // The descriptor is dropped, so the next attempt fetches it again.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.descriptor = None;
            entry.status.state = TorrentStateKind::Paused;
        }

        let error = engine
            .resume(&status.id)
            .expect_err("the incoherent descriptor has to be rejected");
        assert!(
            error.to_string().contains("descriptor"),
            "unexpected error: {error}"
        );
        // The reason of the refusal is visible to the user.
        let listed = engine.list_torrents();
        assert!(
            listed[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("descriptor"),
            "the reason of the failure has to be visible: {:?}",
            listed[0].error
        );
        engine.shutdown();
    }

    #[test]
    fn a_peer_without_the_secret_cannot_download_a_chunk() {
        // The route of a content is not a secret: the directory stores it
        // and the index knows its identifier.  A peer that knows the route
        // but not the secret of the content must not be able to download
        // the chunks.
        let engine = Engine::new(temp_config("proof")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        // The client keeps the route but loses the secret of the content.
        let secret = {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            let secret = entry.magnet.secret;
            entry.magnet.secret = [0u8; crate::torrent::SECRET_LEN];
            secret
        };

        // The seeder refuses the chunk and the reason stays visible.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut failed = false;
        while !failed && std::time::Instant::now() < deadline {
            engine.tick();
            failed = engine
                .list_torrents()
                .first()
                .map(|item| item.state == TorrentStateKind::Failed)
                .unwrap_or(false);
        }
        assert!(failed, "the seeder has to refuse the chunk");
        let listed = engine.list_torrents();
        assert!(
            listed[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("does not prove"),
            "the reason of the refusal has to be visible: {:?}",
            listed[0].error
        );
        // Nothing was stored for the refused chunk.
        assert_eq!(listed[0].completed, 0);

        // The transfer works again with the right secret.
        {
            let mut torrents = crate::guard::lock(&engine.torrents);
            let entry = torrents
                .iter_mut()
                .find(|item| item.status.id == status.id)
                .unwrap();
            entry.magnet.secret = secret;
        }
        engine.resume(&status.id).unwrap();
        let mut completed = 0u64;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while completed == 0 && std::time::Instant::now() < deadline {
            engine.tick();
            completed = engine
                .list_torrents()
                .first()
                .map(|item| item.completed)
                .unwrap_or(0);
        }
        assert!(completed > 0, "the transfer has to continue after the retry");
        engine.shutdown();
    }

    #[test]
    fn a_chunk_index_that_does_not_address_a_chunk_is_refused() {
        // The index of a chunk travels through the network.  A peer that
        // holds the secret of the content must not be able to make the
        // provider answer with the wrong bytes by asking for a huge index:
        // the multiplication with the chunk size must not overflow.
        let engine = Engine::new(temp_config("chunkindex")).unwrap();
        let handler = SeederHandler {
            content: engine.provider.clone(),
            seeds: engine.seeds.clone(),
            plans: None,
            store: engine.store.clone(),
        };
        let (index, proof) = {
            let provider = crate::guard::lock(&*engine.provider);
            let content = provider.single().expect("the engine serves a content");
            let index = u64::MAX;
            let proof = crate::torrent::chunk_proof(
                &content.magnet.secret,
                &content.descriptor.info_hash,
                index,
            );
            (index, proof)
        };
        let error = handler
            .handle(
                engine.node.as_ref(),
                &[0u8; 32],
                &RequestPayload::Chunk {
                    index,
                    proof,
                    extra: Vec::new(),
                },
                crate::node::MAX_BATCH_BYTES,
            )
            .expect_err("the chunk index is out of range");
        assert!(
            error.to_string().contains("out of range"),
            "unexpected error: {error}"
        );
        engine.shutdown();
    }

    #[test]
    fn a_content_that_is_not_discoverable_needs_the_magnet_link() {
        // A content whose provider keeps the secret is only downloadable
        // with the magnet link.  A client that found it with a blind search
        // gets a clear reason instead of a cryptic decryption failure.
        let engine = Engine::new(temp_config("closed")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        {
            let mut provider = crate::guard::lock(&*engine.provider);
            let content = provider.single_mut().expect("the engine serves a content");
            content.discoverable = false;
        }

        let error = engine
            .add_torrent(&hits[0].magnet_uri)
            .expect_err("a closed content cannot be resolved without the secret");
        assert!(
            error.to_string().contains("not public"),
            "unexpected error: {error}"
        );
        // The failure stays visible.
        let listed = engine.list_torrents();
        assert_eq!(listed.len(), 1, "the torrent stays in the list");
        assert!(
            listed[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("not public"),
            "the reason of the failure has to be visible: {:?}",
            listed[0].error
        );
        engine.shutdown();
    }

    #[test]
    fn a_cancelled_torrent_leaves_no_blinded_data_behind() {
        let engine = Engine::new(temp_config("cancel")).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        // The chunks arrive while the engine is pumped.
        let mut completed = 0u64;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while completed == 0 && std::time::Instant::now() < deadline {
            engine.tick();
            completed = engine
                .list_torrents()
                .first()
                .map(|item| item.completed)
                .unwrap_or(0);
        }
        assert!(completed > 0, "no chunk was transferred");

        // The blinded data of the content is on the disk.
        let files = engine.store.list_files().unwrap();
        assert!(files.iter().any(|path| path.starts_with("blocks/")));
        assert!(files.iter().any(|path| path.starts_with("meta/")));

        // The cancellation removes every file that belongs to the content,
        // only the shared pool of masks stays.
        engine.cancel(&status.id).unwrap();
        for path in engine.store.list_files().unwrap() {
            assert!(path.starts_with("pool/"), "{path} was not removed");
        }
        assert!(engine.list_torrents().is_empty());
        engine.shutdown();
    }

    #[test]
    fn the_wire_overhead_of_a_transfer_stays_small() {
        // The compact wire format carries the chunks as raw bytes.  The
        // JSON document of the first protocol version spent five to seven
        // bytes of the wire for every byte of the content, so a transfer
        // that went back to the JSON document would be an order of
        // magnitude more expensive.
        let mut config = temp_config("overhead");
        // The measurement describes the protocol and not the traffic
        // analysis defence, so the frames are not padded.
        config.privacy = PrivacyLevel::Fast;
        let engine = Engine::new(config).unwrap();
        let hits = engine.search("blackbox").unwrap();
        assert!(!hits.is_empty(), "the demo catalogue has to be searchable");
        let status = engine.add_torrent(&hits[0].magnet_uri).unwrap();
        assert!(status.chunk_count > 0, "the descriptor has to describe chunks");

        let mut completed = 0u64;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while completed < status.chunk_count && std::time::Instant::now() < deadline {
            engine.tick();
            completed = engine
                .list_torrents()
                .first()
                .map(|item| item.completed)
                .unwrap_or(0);
        }
        assert_eq!(
            completed, status.chunk_count,
            "the transfer has to finish"
        );

        let traffic = engine.overlay_stats();
        engine.shutdown();
        assert!(traffic.bytes > 0, "the transfer has to produce traffic");
        assert!(
            traffic.messages > 0,
            "the transfer has to produce messages"
        );
        // Every packet carries one onion layer per hop of its route, and a
        // route is bounded.
        assert!(
            traffic.layers <= traffic.packets * crate::node::MAX_REPLY_PATH as u64,
            "a packet carries more onion layers than a route has hops: {:?}",
            traffic
        );
        // The answer of the content travels twice - over the private route
        // and over the reply path - so the overhead is above two.  It has
        // to stay below eight.
        let overhead = traffic.bytes as f64 / status.size as f64;
        assert!(
            overhead < 8.0,
            "the wire overhead of the transfer is {overhead:.3} ({:?})",
            traffic
        );
    }

    #[test]
    fn a_store_that_cannot_be_read_is_reported_as_an_error() {
        // A store that cannot be read is not an empty store: the reason
        // has to reach the user, so that the numbers of the store are not
        // read as "there is nothing on the disk".
        let engine = Engine::new(temp_config("unreadable-store")).unwrap();
        // The store holds a file where the directory of its chunks is
        // expected: it cannot be read any more.
        let blocks = std::path::PathBuf::from(&engine.config.data_dir)
            .join("store")
            .join("blocks");
        std::fs::remove_dir_all(&blocks).expect("the directory of the chunks is there");
        std::fs::write(&blocks, b"not a directory").expect("the file is written");

        let diagnostics = engine.diagnostics();
        let reason = diagnostics
            .store_error
            .expect("the reason of the unreadable store has to be visible");
        assert!(!reason.is_empty(), "the reason is empty");
        assert_eq!(
            diagnostics.store.total_bytes, 0,
            "the numbers of a store that could not be read describe nothing"
        );
        engine.shutdown();
    }

    #[test]
    fn an_audit_that_failed_is_tried_again() {
        // A failure that is over is not a failure that lasts: the audit is
        // tried again instead of being reported for the whole lifetime of
        // the client.
        let engine = Engine::new(temp_config("audit-retry")).unwrap();
        let blocks = std::path::PathBuf::from(&engine.config.data_dir)
            .join("store")
            .join("blocks");
        std::fs::remove_dir_all(&blocks).expect("the directory of the chunks is there");
        std::fs::write(&blocks, b"not a directory").expect("the file is written");

        let failed = engine.diagnostics();
        assert!(
            failed.audit.summary.contains("could not be executed"),
            "unexpected summary: {}",
            failed.audit.summary
        );

        // The store is readable again: the audit runs again and succeeds.
        std::fs::remove_file(&blocks).expect("the file is removed");
        std::fs::create_dir_all(&blocks).expect("the directory is back");
        let repaired = engine.diagnostics();
        assert!(
            !repaired.audit.summary.contains("could not be executed"),
            "unexpected summary: {}",
            repaired.audit.summary
        );
        engine.shutdown();
    }

    #[test]
    fn a_client_without_entropy_gets_no_seed() {
        // The seed drives the blind queries of the discovery plane and the
        // choice of the reply paths.  A fixed seed is a seed that
        // everybody knows: an operator could link the queries of two runs
        // to each other.  A client that cannot draw a random one is
        // therefore told so, and it must not fall back to a fixed seed.
        fn no_entropy(_buffer: &mut [u8]) -> Result<()> {
            Err(Error::Crypto("no entropy".into()))
        }
        let error = random_seed_from(no_entropy).expect_err("the seed must not be drawn");
        assert!(
            error.to_string().contains("entropy"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn every_run_of_the_engine_draws_a_seed_of_its_own() {
        // Two runs of the engine must not share their seed, and neither
        // of them may use the fixed seed of the deterministic
        // configuration.
        let first = EngineConfig::randomised().expect("the system gives entropy");
        let second = EngineConfig::randomised().expect("the system gives entropy");
        assert_ne!(first.seed, second.seed, "two runs share their seed");
        assert_ne!(
            first.seed,
            EngineConfig::default().seed,
            "the run uses the fixed seed"
        );
    }
}

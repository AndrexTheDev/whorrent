//! The product speaks one network.
//!
//! BlackBox - anonymous torrents keeps one promise: the metadata lookup
//! and the transfer must not reveal who is talking to whom.  The public
//! protocol of BitTorrent cannot keep that promise.  A tracker of a
//! public swarm learns the address of the client and the identifier of
//! the content, every peer of that swarm learns the address of the
//! client, and a node of the public distributed hash table learns both.
//!
//! The public path is therefore not part of the client, and this test
//! proves it: it reads the sources of the workspace and fails when a path
//! to the public network reappears.  A warning in the interface is not a
//! protection, and a protection that is only a label is not one.
//!
//! The check of the texts of the project lives in
//! `scripts/check-anonymity-claims.py`, which reads the same sources and
//! the pages and the application as well.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blackbox_core::discovery::{
    DiscoveryClient, DiscoveryMode, IndexSlot, OverlayShard, PirBackend, ShardDb, ShardHandler,
    KEYWORD_ENTRY_LEN,
};
use blackbox_core::net::{Net, SimNetwork};
use blackbox_core::node::{Node, NodeConfig};
use blackbox_core::transport::{LatencyPolicy, NodeId, PaddingPolicy};

/// The root of the workspace.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the crate lives in the workspace")
        .to_path_buf()
}

/// Every source file of the Rust workspace.
fn sources() -> Vec<PathBuf> {
    let mut found = Vec::new();
    for crate_name in ["blackbox-core", "blackbox-ffi", "blackbox-node", "blackbox-wasm"] {
        let root = workspace().join("crates").join(crate_name).join("src");
        collect(&root, &mut found);
    }
    found.sort();
    found
}

/// The source files below a directory.
fn collect(root: &Path, found: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        // A crate that is not part of this workspace is not read.
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, found);
        } else if path.extension().and_then(|it| it.to_str()) == Some("rs") {
            found.push(path);
        }
    }
}

/// The paths to the public network.
///
/// The needle of every entry is a name that the public protocol of
/// BitTorrent needs and that the overlay does not: a tracker, a table of
/// peers, a handshake of a swarm or a second mode of the engine.  The
/// words of the prose are not read: a comment may name what the client
/// does not do, the code may not carry it.
const FORBIDDEN: &[(&str, &str)] = &[
    ("mod bt", "the module of the public protocol of BitTorrent"),
    ("crate::bt", "the module of the public protocol of BitTorrent"),
    (
        "engine_standard",
        "the second mode of the engine, the one that spoke the public network",
    ),
    (
        "bb_standard",
        "an entry point of the public network in the C ABI of the core",
    ),
    (
        "nativeStandard",
        "an entry point of the public network in the JNI bridge of the client",
    ),
    (
        "standard_start",
        "the second mode of the engine, the one that spoke the public network",
    ),
    (
        "Tracker",
        "the tracker of a public swarm: the overlay calls its index a shard",
    ),
    (
        "Dht",
        "the distributed hash table of the public network",
    ),
    ("BEP", "a document of the public protocol of BitTorrent"),
];

/// The files that may name the shape of a magnet link of the public
/// network.
///
/// The link of the public network is accepted and mapped onto an
/// identifier of the overlay, and only the module that does the mapping
/// has to know its shape.
const MAGNET_ALLOWED: &[&str] = &["crates/blackbox-core/src/torrent.rs"];

/// The needles of the discovery plane that would weaken it.
///
/// The split PIR is only private while the catalogue of the overlay stays
/// with its operator and while no operator ever learns the hash of the
/// keyword that a client searches for.  A path that hands the catalogue
/// out, or a lookup by the hash of a keyword, undoes both.
const FORBIDDEN_DISCOVERY: &[(&str, &str)] = &[
    (
        "slot_by_keyword_hash",
        "a lookup by the hash of a keyword hands the hash of the keyword to one operator",
    ),
    (
        "keyword_directory",
        "the keyword directory of the overlay is not handed out to anybody",
    ),
    (
        "HashedSingle",
        "a single operator mode would hand the hash of the keyword to one operator",
    ),
];

#[test]
fn the_workspace_carries_no_path_to_the_public_network() {
    let sources = sources();
    assert!(
        !sources.is_empty(),
        "the sources of the workspace have to be found"
    );
    for path in sources {
        let relative = path
            .strip_prefix(workspace())
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let text = fs::read_to_string(&path).expect("the source has to be readable");
        for (needle, reason) in FORBIDDEN {
            assert!(
                !text.contains(needle),
                "{relative} carries {reason} ({needle}): the product speaks one \
                 network, the private overlay"
            );
        }
        if !MAGNET_ALLOWED.iter().any(|allowed| relative.ends_with(allowed)) {
            assert!(
                !text.contains("btih"),
                "{relative} knows the shape of a magnet link of the public network: \
                 only the module that maps the link onto an identifier of the \
                 overlay may know it"
            );
        }
    }
}

#[test]
fn the_engine_has_no_entry_point_of_the_public_network() {
    // The check of the sources above reads the text of the files.  This
    // one reads the *interface* of the engine: a method of the engine is
    // a promise, and a promise that names a public network would be
    // visible in the API of the crate.
    let text = fs::read_to_string(workspace().join("crates/blackbox-core/src/engine.rs"))
        .expect("the engine has to be readable");
    for (needle, reason) in FORBIDDEN {
        assert!(
            !text.contains(needle),
            "the engine carries {reason} ({needle})"
        );
    }
}

#[test]
fn the_discovery_plane_does_not_hand_out_the_catalogue() {
    // The catalogue of a private overlay is not a public document.  A
    // shard that hands it out hands it to everybody who can reach it, and
    // a lookup by the hash of a keyword hands the interest of the client
    // to a single operator.  Neither of them is in the sources.
    let sources = sources();
    assert!(
        !sources.is_empty(),
        "the sources of the workspace have to be found"
    );
    for path in sources {
        let relative = path
            .strip_prefix(workspace())
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let text = fs::read_to_string(&path).expect("the source has to be readable");
        for (needle, reason) in FORBIDDEN_DISCOVERY {
            assert!(
                !text.contains(needle),
                "{relative} carries {reason} ({needle}): the catalogue of the overlay \
                 stays with its operator and the keyword stays with the client"
            );
        }
    }
}

/// Build a small overlay: a directory, the shards, a client and the relays.
fn overlay_for_the_blind_query(shards: usize) -> (SimNetwork, Vec<Arc<Node>>, Vec<Arc<Node>>, Arc<Node>) {
    let network = SimNetwork::new([23u8; 32]);
    let config = NodeConfig {
        padding: PaddingPolicy::None,
        latency: LatencyPolicy::Immediate,
        safety_hops: 2,
        private_hops: 1,
        request_timeout: Duration::from_secs(4),
        allow_sender_disclosure: true, // tests use a simulated network
        allow_relaying: true,          // tests use a simulated network
        allow_answering: true,         // tests use a simulated network
        cover_frames: 0,
        // The client of these tests answers over a reply path: the overlay
        // of the test is built for the revealing way, and the box has its
        // own test in the crate.
        concealed_reply: false,
    };
    // Nine nodes: the directory, the shards, the client and the relays.
    // The relays are the ones that carry the blind query, so there is
    // always a spare one for the safety route and for the reply path.
    let mut nodes: Vec<Arc<Node>> = Vec::new();
    for index in 0..9u8 {
        let handle = network.create_node("127.0.0.1");
        let addr = handle.my_addr();
        let mut seed = [0u8; 32];
        seed[0] = index;
        let node = Node::new(
            Arc::new(handle) as Arc<dyn Net>,
            addr,
            config.clone(),
            seed,
        )
        .expect("the node is built");
        nodes.push(Arc::new(node));
    }
    let directory = nodes[0].clone();
    let shard_nodes: Vec<Arc<Node>> = (1..=shards).map(|index| nodes[index].clone()).collect();
    let client = nodes[8].clone();
    for node in &nodes {
        node.set_directory(directory.identity.info.clone());
        for other in &nodes {
            node.add_node(other.identity.info.clone());
        }
    }
    for node in &nodes {
        directory.register_node(node.identity.info.clone());
    }
    // The test runs single threaded: while a request is pending the pump
    // drives the network of the sibling nodes.
    {
        let handles = nodes.clone();
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &handles {
                node.poll_once();
            }
        });
        for node in &nodes {
            node.set_pump(pump.clone());
        }
    }
    (network, nodes, shard_nodes, client)
}

/// A small index with eight slots and eight keywords.
fn small_index() -> Arc<ShardDb> {
    let mut slots = Vec::new();
    let mut keywords = std::collections::HashMap::new();
    for index in 0..8u32 {
        slots.push(IndexSlot::new(
            [index as u8; blackbox_core::torrent::CONTENT_ID_LEN],
            [index as u8; 16],
            NodeId::from_public_key(&[index as u8; 32]),
            [index as u8; 32],
            1024 * index as u64,
            0,
        ));
        keywords.insert(format!("file{index}"), index);
    }
    Arc::new(ShardDb::build(slots, &keywords))
}

/// Ask a shard over the overlay and return the backend of the client.
fn overlay_backend(
    client: &Arc<Node>,
    shard_node: &Arc<Node>,
    db: &Arc<ShardDb>,
) -> Arc<OverlayShard> {
    shard_node.set_handler(Arc::new(ShardHandler::new(db.clone())));
    // The shard publishes a private route.  The blind query travels over
    // it, so the operator of the shard is reached by a relay.
    let route = shard_node
        .publish_private_route(1)
        .expect("the shard publishes its route");
    let private = client
        .fetch_private_route(route.route_id)
        .expect("the route of the shard is fetched");
    let backend = Arc::new(OverlayShard::new(
        client.clone(),
        shard_node.identity.info.clone(),
    ));
    backend.set_route(private);
    backend
}

#[test]
fn the_blind_query_travels_through_the_overlay() {
    // The shard is reached by a relay, not directly by the client. This
    // test only checks the simulated network log, not sender anonymity:
    // the answering shard can read the sender's identity and address from
    // the reply path.
    //
    // The regression builds a small overlay, asks a shard for the block
    // of a bucket and reads the log of the simulated network: the shard
    // has to be reached by a relay, and the client must never talk to it
    // directly.
    let (network, nodes, shard_nodes, client) = overlay_for_the_blind_query(1);
    let shard_node = shard_nodes[0].clone();
    let db = small_index();
    client
        .refresh_routing_table()
        .expect("the routing table is refreshed");
    let backend = overlay_backend(&client, &shard_node, &db);

    // Only the traffic of the query itself is of interest here.
    network.clear_log();
    let scalars = vec![7u8; db.bucket_count()];
    let answer = backend
        .blind_keyword_query(&scalars)
        .expect("the shard answers the blind query");
    assert_eq!(
        answer.len(),
        db.bucket_capacity() * KEYWORD_ENTRY_LEN,
        "the answer is the block of one bucket"
    );

    let log = network.log();
    let client_addr = client.identity.info.addr.clone();
    let shard_addr = shard_node.identity.info.addr.clone();
    let direct = log
        .iter()
        .filter(|record| record.from == client_addr && record.to == shard_addr)
        .count();
    assert_eq!(
        direct, 0,
        "the client must not talk to the shard directly: the operator of the \
         shard would learn its address"
    );
    let inbound: Vec<_> = log.iter().filter(|record| record.to == shard_addr).collect();
    assert!(
        !inbound.is_empty(),
        "the shard has to be reached at all: the blind query has to arrive"
    );
    for record in &inbound {
        assert_ne!(
            record.from, client_addr,
            "the shard has to be reached by a relay and not by the client"
        );
        // The relay is a node of the overlay and not the client.
        assert!(
            nodes
                .iter()
                .any(|node| node.identity.info.addr == record.from),
            "the shard is only reached by the nodes of the overlay"
        );
    }
}

#[test]
fn the_split_pir_stays_split_over_the_overlay() {
    // The transport of the query does not change the construction of the
    // split PIR: the two shards answer blind, the client combines the two
    // answers, and the keyword is found.  The two shards are independent
    // operators - two nodes of the overlay with two routes of their own.
    let (_network, _nodes, shard_nodes, client) = overlay_for_the_blind_query(2);
    let db = small_index();
    client
        .refresh_routing_table()
        .expect("the routing table is refreshed");
    let mut backends: Vec<Arc<dyn PirBackend>> = Vec::new();
    for shard_node in &shard_nodes {
        let backend = overlay_backend(&client, shard_node, &db);
        backends.push(backend);
    }
    let discovery = DiscoveryClient::new(DiscoveryMode::SplitPir, backends, [5u8; 32])
        .expect("the client accepts the two shards");
    let slot = discovery
        .resolve_keyword("file3")
        .expect("the keyword is found through the overlay");
    assert_eq!(slot.magnet[0], 3, "the slot of the keyword is the one that was asked for");
    // A keyword that is not in the index is not found.
    assert!(discovery.resolve_keyword("unknown").is_err());
}

#[test]
fn the_answer_of_one_shard_is_not_the_block_of_the_bucket() {
    // The privacy of the split PIR does not depend on the transport of the
    // query: a single shard sees a mixture of all the buckets, and the
    // block of the bucket that was asked for is there only once the two
    // answers are combined.  The two shards are independent operators, and
    // an operator that keeps the answer of its own query still learns
    // nothing about the keyword.
    let (_network, _nodes, shard_nodes, client) = overlay_for_the_blind_query(2);
    let db = small_index();
    client
        .refresh_routing_table()
        .expect("the routing table is refreshed");
    let mut backends: Vec<Arc<dyn PirBackend>> = Vec::new();
    for shard_node in &shard_nodes {
        let backend = overlay_backend(&client, shard_node, &db);
        backends.push(backend);
    }
    let hash = blackbox_core::discovery::keyword_hash("file3");
    let bucket = blackbox_core::discovery::bucket_of(&hash, db.bucket_count());
    let mut scalars_a = vec![0u8; db.bucket_count()];
    for (index, scalar) in scalars_a.iter_mut().enumerate() {
        *scalar = (index as u8).wrapping_mul(7).wrapping_add(3);
    }
    let mut scalars_b = scalars_a.clone();
    scalars_b[bucket] ^= 0x01;
    let answer_a = backends[0]
        .blind_keyword_query(&scalars_a)
        .expect("the first shard answers");
    let answer_b = backends[1]
        .blind_keyword_query(&scalars_b)
        .expect("the second shard answers");
    assert_eq!(answer_a.len(), answer_b.len());
    let mut combined = vec![0u8; answer_a.len()];
    for (index, byte) in combined.iter_mut().enumerate() {
        *byte = answer_a[index] ^ answer_b[index];
    }
    // The combination of the two answers holds the keyword that was asked
    // for.
    let hash_len = blackbox_core::discovery::KEYWORD_HASH_LEN;
    let mut found = false;
    for entry in 0..db.bucket_capacity() {
        let start = entry * KEYWORD_ENTRY_LEN;
        let mut candidate = [0u8; blackbox_core::discovery::KEYWORD_HASH_LEN];
        candidate.copy_from_slice(&combined[start..start + hash_len]);
        if candidate == hash {
            found = true;
        }
    }
    assert!(found, "the combination of the two answers holds the keyword");
    // The answer of a single shard does not.
    let mut leaked = false;
    for entry in 0..db.bucket_capacity() {
        let start = entry * KEYWORD_ENTRY_LEN;
        let mut candidate = [0u8; blackbox_core::discovery::KEYWORD_HASH_LEN];
        candidate.copy_from_slice(&answer_a[start..start + hash_len]);
        if candidate == hash {
            leaked = true;
        }
    }
    assert!(
        !leaked,
        "the answer of a single shard must not hold the keyword that was asked for"
    );
}

#[test]
fn a_shard_that_holds_another_index_is_refused_over_the_overlay() {
    // The client compares the commitments and the layout of the two shards
    // before it asks for anything, and it does so over the overlay as
    // well: a shard that drifted is named before the client trusts it.
    let (_network, _nodes, shard_nodes, client) = overlay_for_the_blind_query(2);
    let db = small_index();
    // The second shard holds another directory.
    let mut other_keywords = std::collections::HashMap::new();
    other_keywords.insert("file0".to_string(), 0u32);
    let other = Arc::new(ShardDb::build(db.slots().to_vec(), &other_keywords));
    client
        .refresh_routing_table()
        .expect("the routing table is refreshed");
    let first = overlay_backend(&client, &shard_nodes[0], &db);
    let second = overlay_backend(&client, &shard_nodes[1], &other);
    let error = match DiscoveryClient::new(
        DiscoveryMode::SplitPir,
        vec![first, second],
        [5u8; 32],
    ) {
        Ok(_) => panic!("the shards do not hold the same index"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("directory"),
        "unexpected error: {error}"
    );
}

#[test]
fn the_client_refuses_to_ask_a_shard_without_a_relay() {
    // The blind query must never travel straight to the operator of the
    // shard: the operator would learn the address of the client.  An
    // overlay that is too small to put a relay in front of the shard is
    // refused with a reason instead of being asked.
    let network = SimNetwork::new([29u8; 32]);
    let config = NodeConfig {
        padding: PaddingPolicy::None,
        latency: LatencyPolicy::Immediate,
        safety_hops: 2,
        private_hops: 1,
        request_timeout: Duration::from_secs(4),
        allow_sender_disclosure: true, // tests use a simulated network
        allow_relaying: true,          // tests use a simulated network
        allow_answering: true,         // tests use a simulated network
        cover_frames: 0,
        // The client of these tests answers over a reply path: the overlay
        // of the test is built for the revealing way, and the box has its
        // own test in the crate.
        concealed_reply: false,
    };
    let mut nodes: Vec<Arc<Node>> = Vec::new();
    for index in 0..3u8 {
        let handle = network.create_node("127.0.0.1");
        let addr = handle.my_addr();
        let mut seed = [0u8; 32];
        seed[0] = index;
        let node = Node::new(
            Arc::new(handle) as Arc<dyn Net>,
            addr,
            config.clone(),
            seed,
        )
        .expect("the node is built");
        nodes.push(Arc::new(node));
    }
    let directory = nodes[0].clone();
    let shard_node = nodes[1].clone();
    let client = nodes[2].clone();
    // Everybody knows the directory and nothing else.
    for node in &nodes {
        node.set_directory(directory.identity.info.clone());
    }
    // The directory knows the nodes that talk to it: the first hop of the
    // reply path is the only hop that the directory sends a packet to, and
    // a hop that is not a node of the network is refused.
    directory.add_node(shard_node.identity.info.clone());
    directory.add_node(client.identity.info.clone());
    {
        let handles = nodes.clone();
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &handles {
                node.poll_once();
            }
        });
        for node in &nodes {
            node.set_pump(pump.clone());
        }
    }
    // The shard holds the index and answers the blind queries.
    let db = small_index();
    shard_node.set_handler(Arc::new(ShardHandler::new(db.clone())));
    // The shard publishes a route, but it has no other node to pick as a
    // relay: the directory is never a relay of a private route.
    let route = shard_node
        .publish_private_route(1)
        .expect("the shard publishes its route");
    assert!(
        route.hops.is_empty(),
        "the route of the shard has no relay: the overlay is too small"
    );
    // The client knows the directory and nothing else, so there is no
    // relay for the safety route either: the only node of its table is
    // the directory, and the directory is never a relay.
    let private = client
        .fetch_private_route(route.route_id)
        .expect("the route of the shard is fetched");
    let backend = Arc::new(OverlayShard::new(
        client.clone(),
        shard_node.identity.info.clone(),
    ));
    backend.set_route(private);
    // The query is refused: it would reach the operator of the shard
    // directly and the operator would learn the address of the client.
    let scalars = vec![7u8; db.bucket_count()];
    let error = backend
        .blind_keyword_query(&scalars)
        .expect_err("the client does not ask a shard without a relay");
    assert!(
        error.to_string().contains("relay"),
        "unexpected error: {error}"
    );
}

#[test]
fn the_engine_does_not_ask_a_shard_over_tcp() {
    // The blind query of the client travels through the overlay.  A
    // client that asks a shard over TCP hands its address to the operator
    // of the shard, and the operator of the shard can link every query of
    // the client together.
    let text = fs::read_to_string(workspace().join("crates/blackbox-core/src/engine.rs"))
        .expect("the engine has to be readable");
    assert!(
        !text.contains("TcpShard"),
        "the engine asks its shards over the overlay and not over TCP: the \
         operator of a shard must not see the address of the client"
    );
}

#[test]
fn a_configuration_cannot_ask_for_a_single_operator() {
    // The configuration of the client has no mode for a single operator.
    // A caller that asks for one is told that the mode does not exist,
    // instead of getting a client that hands the hash of the keyword to
    // one operator.
    let config = blackbox_core::engine::EngineConfig {
        data_dir: "blackbox-anonymity-test".to_string(),
        privacy: blackbox_core::engine::PrivacyLevel::Balanced,
        frame_size: 65536,
        jitter_rate: 6.0,
        discovery_mode: blackbox_core::discovery::DiscoveryMode::SplitPir,
        index_shards: 2,
        seed: 1,
        overlay: false,
        overlay_nodes: 8,
        background_threads: false,
        cover_frames: 0,
        join: None,
    };
    let mut document = serde_json::to_value(&config).expect("the configuration is a document");
    document["discovery_mode"] = serde_json::json!("hashed_single");
    let error = serde_json::from_value::<blackbox_core::engine::EngineConfig>(document)
        .expect_err("the mode does not exist");
    assert!(
        error.to_string().contains("hashed_single"),
        "unexpected error: {error}"
    );
}

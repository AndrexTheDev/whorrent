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

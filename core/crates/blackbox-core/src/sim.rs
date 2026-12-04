//! Deterministic adversarial QA.
//!
//! Before a single real socket is opened, the whole system is exercised
//! inside the deterministic simulator.  The ten scenarios below are the
//! machine checkable version of the attack table of the architecture
//! document:
//!
//! | scenario | attack | invariant |
//! |---|---|---|
//! | `sybil_eclipse` | 30 % of the nodes drop every packet | a descriptor resolves over at least one disjoint, honest path |
//! | `disk_forensics` | transfers that end in a crash and a torn write, and an attack with a suspected plaintext | no file of the store contains a plaintext name or chunk, the pool of the masks does not confirm the suspected file |
//! | `liveness_leak` | a malicious node watches for direct packets | the client never contacts a private route hop directly |
//! | `padding_frames` | traffic of very different sizes | every tunnel frame has exactly the same length |
//! | `descriptor_substitution` | a provider serves the descriptor of another content | the descriptor has to match the content id that was asked for |
//! | `route_flood` | a publisher floods the directory with routes | the registry stays inside its bounds and other publishers are not locked out |
//! | `chunk_access` | a peer knows the route of a content but not its secret | the chunks are only served to a peer that proves the knowledge of the secret |
//! | `reply_path_flood` | a peer asks for a reply path of thousands of hops | the malformed request is dropped and the node stays responsive |
//! | `relay_to_a_stranger` | a layer that names a host that is not a node of the network | the relay drops the packet, counts the drop and forwards nothing |
//! | `reply_path_to_a_stranger` | a reply path whose first hop is a host that is not a node of the network | the request is refused and counted, and no packet reaches the host of the attacker |
//! | `receiver_of_a_route` | a sender fetches the route of a content and asks for a chunk over it | the route names the receiver and not its address, no packet of the sender reaches the receiver, and the content is still served |

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::net::{Net, SimNetwork};
use crate::node::{
    Message, Node, NodeConfig, RequestHandler, RequestPayload, ResponsePayload, CONTROL_CHANNEL,
};
use crate::storage::BlindedStore;
use crate::torrent::{Magnet, TorrentDescriptor};
use crate::transport::{
    wrap_onion, FrameKind, LatencyPolicy, Mux, NodeAddr, NodeId, NodeInfo, PaddingPolicy,
    RouteHop,
};

/// Result of a single adversarial scenario.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioResult {
    /// Stable identifier of the scenario.
    pub id: String,
    /// Human readable title.
    pub title: String,
    /// Whether every invariant of the scenario held.
    pub passed: bool,
    /// One line summary.
    pub summary: String,
    /// Detailed measurements.
    pub metrics: serde_json::Value,
}

/// Report of the complete self test.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelfTestReport {
    /// Whether all scenarios passed.
    pub passed: bool,
    /// The scenarios.
    pub scenarios: Vec<ScenarioResult>,
}

/// A small overlay used by the scenarios.
struct TestOverlay {
    network: SimNetwork,
    nodes: Vec<Arc<Node>>,
    directory: Arc<Node>,
    provider: Arc<Node>,
    client: Arc<Node>,
    stop: Arc<AtomicBool>,
    private_hops: usize,
    descriptor_id: [u8; 16],
    content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    secret: [u8; crate::torrent::SECRET_LEN],
    descriptor: TorrentDescriptor,
    data: Vec<u8>,
}

impl TestOverlay {
    fn build(seed: [u8; 32], node_count: usize, config: NodeConfig) -> Result<TestOverlay> {
        let network = SimNetwork::new(seed);
        let mut nodes: Vec<Arc<Node>> = Vec::new();
        for index in 0..node_count {
            let handle = network.create_node("127.0.0.1");
            let addr = handle.my_addr();
            let mut node_seed = seed;
            node_seed[0] ^= index as u8;
            nodes.push(Arc::new(Node::new(
                Arc::new(handle) as Arc<dyn Net>,
                addr,
                config.clone(),
                node_seed,
            )?));
        }
        let directory = nodes[0].clone();
        let provider = nodes[1].clone();
        let client = nodes[nodes.len() - 1].clone();
        for node in &nodes {
            node.set_directory(directory.identity.info.clone());
            for other in &nodes {
                node.add_node(other.identity.info.clone());
            }
        }
        for node in &nodes {
            directory.register_node(node.identity.info.clone());
        }

        let stop = Arc::new(AtomicBool::new(false));
        {
            // The scenarios run single threaded: while a request is pending
            // the pump drives the network of the sibling nodes.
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

        // The provider publishes a private route and serves a descriptor.
        let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
        let descriptor = TorrentDescriptor::from_bytes("Confidential Documentary", &payload, 16 * 1024);
        let mut secret = [0u8; 20];
        secret.copy_from_slice(&crate::crypto::sha3_512(b"qa")[..20]);
        let mut descriptor_id = [0u8; 16];
        descriptor_id.copy_from_slice(&crate::crypto::sha3_512(b"qa-descriptor")[..16]);
        provider.publish_private_route(config.private_hops)?;
        provider.set_handler(Arc::new(QaProvider {
            descriptor: descriptor.clone(),
            descriptor_id,
            secret,
            data: payload.clone(),
            discoverable: true,
        }));

        Ok(TestOverlay {
            network,
            nodes,
            directory,
            provider,
            client,
            stop,
            private_hops: config.private_hops,
            descriptor_id,
            content_id: descriptor.info_hash,
            secret,
            descriptor: descriptor.clone(),
            data: payload,
        })
    }

    fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        for node in &self.nodes {
            node.stop();
        }
    }

    /// Fetch a private route of the provider.
    ///
    /// The receiver chooses its relays, it can accidentally pick the
    /// requester.  Such a route is unusable and the receiver publishes a new
    /// one, exactly like a real client would do.
    fn fetch_provider_route(&self, node: &Node) -> Result<crate::transport::PrivateRoute> {
        let mut last = Error::NotFound("no usable private route".into());
        for _ in 0..8 {
            // Every attempt publishes a new route: the receiver may have
            // picked the requester as a relay, such a route is unusable.
            // If the directory refuses the route (the publisher reached its
            // quota) the route that is published already is used again.
            let route_id = match self.provider.publish_private_route(self.private_hops) {
                Ok(route) => route.route_id,
                Err(error) => {
                    last = error;
                    match self.provider.private_route() {
                        Some(route) => route.route_id,
                        None => return Err(last),
                    }
                }
            };
            match node.fetch_private_route(route_id) {
                Ok(route) => return Ok(route),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Fetch the descriptor of the QA content over a private route.
    fn fetch_descriptor(
        &self,
        node: &Node,
        hops_override: Option<Vec<crate::transport::RouteHop>>,
        private_override: Option<crate::transport::PrivateRoute>,
    ) -> Result<Vec<u8>> {
        let private = match private_override {
            Some(route) => route,
            None => self.fetch_provider_route(node)?,
        };
        let compiled = node.build_compiled_route(&private);
        let hops = hops_override.unwrap_or_else(|| compiled.hops());
        let response = node.request(
            &hops,
            RequestPayload::Descriptor {
                descriptor_id: self.descriptor_id,
            },
            Duration::from_secs(4),
        )?;
        match response {
            Message::Response {
                payload: ResponsePayload::Descriptor { blob, secret },
                ..
            } => {
                // The descriptor must decrypt with the secret that the
                // provider delivered inside the tunnel.
                let secret = secret.ok_or_else(|| {
                    Error::Protocol("the provider did not deliver the magnet secret".into())
                })?;
                // The helper wipes the local copy of the derived key and
                // the buffer of the cleartext once the descriptor has been
                // parsed out of it.
                let descriptor: TorrentDescriptor =
                    crate::torrent::open_descriptor(&secret, &blob)?;
                if descriptor.version != crate::torrent::DESCRIPTOR_VERSION {
                    return Err(Error::Protocol(format!(
                        "the descriptor has version {}, this client speaks version {}",
                        descriptor.version,
                        crate::torrent::DESCRIPTOR_VERSION
                    )));
                }
                if descriptor.chunk_count() == 0 {
                    return Err(Error::Protocol("the descriptor is empty".into()));
                }
                // The plan of the descriptor has to fit together and the
                // descriptor has to belong to the content that was asked
                // for: a provider must not be able to substitute another
                // content or to change the plan of this one.
                descriptor.validate()?;
                descriptor.verify_content_id(&self.content_id)?;
                Ok(blob)
            }
            Message::Error { message, .. } => Err(Error::Protocol(message)),
            _ => Err(Error::Protocol("unexpected response".into())),
        }
    }

    /// Make the provider serve a different descriptor.
    ///
    /// The provider keeps the secret of the content that was asked for, so
    /// the substituted descriptor is delivered in a blob that decrypts
    /// without an error.  Only the binding between the descriptor and the
    /// content id can detect the swap.
    fn substitute_descriptor(&self, descriptor: TorrentDescriptor) {
        self.provider.set_handler(Arc::new(QaProvider {
            descriptor,
            descriptor_id: self.descriptor_id,
            secret: self.secret,
            data: self.data.clone(),
            discoverable: true,
        }));
    }

    /// The provider stops handing out the secret of the content.
    ///
    /// A content that is not discoverable can only be downloaded by a peer
    /// that holds the magnet link.  The route of the content is not a
    /// secret: the directory stores it and the index knows its identifier.
    fn close_the_content(&self) {
        self.provider.set_handler(Arc::new(QaProvider {
            descriptor: self.descriptor.clone(),
            descriptor_id: self.descriptor_id,
            secret: self.secret,
            data: self.data.clone(),
            discoverable: false,
        }));
    }
}

impl Drop for TestOverlay {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Provider used by the QA scenarios.
struct QaProvider {
    descriptor: TorrentDescriptor,
    descriptor_id: [u8; 16],
    secret: [u8; 20],
    data: Vec<u8>,
    /// Whether the content may be downloaded without the magnet link.
    discoverable: bool,
}

impl RequestHandler for QaProvider {
    fn handle(
        &self,
        _node: &Node,
        _session_key: &[u8; 32],
        payload: &RequestPayload,
    ) -> Result<ResponsePayload> {
        match payload {
            RequestPayload::Descriptor { descriptor_id } => {
                if *descriptor_id != self.descriptor_id {
                    return Err(Error::NotFound("unknown descriptor".into()));
                }
                let magnet = Magnet::new([0u8; crate::torrent::CONTENT_ID_LEN], self.secret, None);
                // The descriptor is the cleartext of the answer: the
                // helper wipes its serialized copy and the local copy of
                // the derived key as soon as the cipher has sealed it.
                let blob = crate::torrent::seal_descriptor(&magnet.secret, &self.descriptor)?;
                Ok(ResponsePayload::Descriptor {
                    blob,
                    // A content that is not discoverable never hands out its
                    // secret.
                    secret: if self.discoverable {
                        Some(magnet.secret)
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
                // The route of a content is not a secret, so the chunks are
                // only served to a peer that proves that it holds the magnet
                // secret.  Every chunk of a batch carries its own proof.
                crate::node::serve_chunk_batch(
                    &self.secret,
                    &self.descriptor.info_hash,
                    self.descriptor.chunk_size,
                    &self.data,
                    *index,
                    proof,
                    extra,
                )
            }
            other => Err(Error::Unsupported(format!(
                "the QA provider does not handle {other:?}"
            ))),
        }
    }
}

fn qa_config(padded: bool) -> NodeConfig {
    NodeConfig {
        padding: if padded {
            PaddingPolicy::Fixed(crate::transport::DEFAULT_FRAME_SIZE)
        } else {
            PaddingPolicy::None
        },
        latency: LatencyPolicy::Immediate,
        safety_hops: 2,
        private_hops: 1,
        request_timeout: Duration::from_secs(4),
        allow_sender_disclosure: true, // QA uses a simulated network
        allow_relaying: true,          // QA uses a simulated network
        allow_answering: true,         // QA uses a simulated network
        // The count of the frames of a session is the invariant of the
        // scenario of the padding, so the sessions are not filled up.
        cover_frames: 0,
        // The simulated overlay answers over a reply path: the client of the
        // QA is a node of a network that the directory does not serve boxes
        // for, and the scenarios count the packets of that path.
        concealed_reply: false,
    }
}

/// Scenario 1: Sybil and eclipse resistance.
pub fn scenario_sybil_eclipse() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([11u8; 32], 24, qa_config(true))?;
    // 30 % of the nodes are sybil nodes that swallow every packet.  The
    // directory, the provider and the client are never attacked, they are
    // the endpoints of the test.
    let essential = [
        overlay.directory.identity.node_id,
        overlay.provider.identity.node_id,
        overlay.client.identity.node_id,
    ];
    let mut eligible: Vec<&Arc<Node>> = overlay
        .nodes
        .iter()
        .filter(|node| !essential.contains(&node.identity.node_id))
        .collect();
    eligible.sort_by_key(|node| node.identity.node_id);
    let mut malicious: HashSet<NodeId> = HashSet::new();
    for (index, node) in eligible.iter().enumerate() {
        if index % 10 < 3 {
            overlay.network.set_endpoint(
                &node.identity.info.addr,
                crate::net::EndpointState {
                    alive: false,
                    ..Default::default()
                },
            );
            malicious.insert(node.identity.node_id);
        }
    }

    let mut attempts = 0usize;
    let mut successes = 0usize;
    let mut used_hops: HashSet<NodeId> = HashSet::new();
    let mut honest_success = false;
    // The client tries several *disjoint* candidate paths, exactly like the
    // disjoint lookup paths of a hardened DHT.  A dead relay of the private
    // route is handled by asking the receiver for a fresh route.
    for round in 0..12u8 {
        let private = match overlay.fetch_provider_route(&overlay.client) {
            Ok(route) => route,
            Err(_) => continue,
        };
        // The sender allocates a safety route from the nodes it knows and
        // that it did not use for a previous attempt.
        let candidates = overlay.client.routing_table();
        let mut pool: Vec<NodeInfo> = candidates
            .into_iter()
            .filter(|info| !used_hops.contains(&info.node_id))
            .filter(|info| !essential.contains(&info.node_id))
            .filter(|info| {
                !private
                    .hops
                    .iter()
                    .any(|hop| hop.node_id == info.node_id)
            })
            .collect();
        let mut rng = crate::crypto::SeededRng::from_seed([round; 32]);
        rng.shuffle(&mut pool);
        let safety: Vec<crate::transport::RouteHop> = pool
            .into_iter()
            .take(1)
            .map(|info| crate::transport::RouteHop::from(&info))
            .collect();
        if safety.is_empty() {
            break;
        }
        for hop in &safety {
            used_hops.insert(hop.node_id);
        }
        let compiled = overlay
            .client
            .build_compiled_route_with_safety(&private, safety.clone());
        let hops = compiled.hops();
        attempts += 1;
        match overlay.fetch_descriptor(
            &overlay.client,
            Some(hops.clone()),
            Some(private.clone()),
        ) {
            Ok(_) => {
                successes += 1;
                if !hops
                    .iter()
                    .any(|hop| malicious.contains(&hop.node_id))
                {
                    honest_success = true;
                }
            }
            Err(_) => continue,
        }
    }

    let passed = successes > 0 && honest_success;
    Ok(ScenarioResult {
        id: "sybil_eclipse".into(),
        title: "Sybil and eclipse resistance".into(),
        passed,
        summary: if passed {
            format!(
                "the descriptor was resolved over {successes} of {attempts} disjoint paths, at least one of them contained only honest nodes"
            )
        } else {
            format!(
                "the descriptor could not be resolved over an honest path ({successes}/{attempts})"
            )
        },
        metrics: serde_json::json!({
            "malicious_nodes": malicious.len(),
            "attempts": attempts,
            "successful_paths": successes,
            "honest_path_found": honest_success,
        }),
    })
}

/// Scenario 2: disk forensics audit.
pub fn scenario_disk_forensics() -> Result<ScenarioResult> {
    // The browser build has no file system (`std::env::temp_dir` panics
    // there), the store keeps its bytes in memory instead.  The blinding
    // invariants are the same in both cases.
    #[cfg(target_arch = "wasm32")]
    let (store, directory): (BlindedStore, Option<std::path::PathBuf>) =
        (BlindedStore::in_memory()?, None);
    #[cfg(not(target_arch = "wasm32"))]
    let (store, directory): (BlindedStore, Option<std::path::PathBuf>) = {
        let directory = std::env::temp_dir().join(format!("blackbox-qa-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        (BlindedStore::open(&directory)?, Some(directory))
    };
    let key = crate::storage::storage_key(&[7u8; 20]);
    let other_key = crate::storage::storage_key(&[9u8; 20]);

    let secret_title = "BlackBox Confidential Documentary 2026".to_string();
    let mut payload = Vec::with_capacity(40 * 1024);
    let mut block = crate::crypto::sha3_512(b"qa-payload");
    while payload.len() < 40 * 1024 {
        payload.extend_from_slice(&block);
        block = crate::crypto::sha3_512(&block);
    }
    payload.truncate(40 * 1024);
    let chunk_size = 8 * 1024usize;
    let mut hashes = Vec::new();
    let mut entries = Vec::new();
    for (index, chunk) in payload.chunks(chunk_size).enumerate() {
        let entry = store.put_chunk(&key, index as u64, chunk)?;
        hashes.push(entry.hash);
        entries.push(entry);
    }

    // The pool of masks is shared between the contents: a second content
    // must not make it grow, otherwise the size of the pool would reveal
    // how many chunks a content has.
    let pool_after_first = store.stats()?.pool_blocks;
    let second = store.put_chunk(&other_key, 0, &payload[..chunk_size])?;
    let pool_after_second = store.stats()?.pool_blocks;

    // The two masks of a chunk are different blocks, otherwise they would
    // cancel each other out and the plaintext would reach the disk.
    let masks_differ = entries
        .iter()
        .all(|entry| entry.mask_a.path != entry.mask_b.path);

    // The effective mask of every chunk is different.  The blocks of the
    // pool are shared, so two chunks can pick the same pair of blocks; the
    // keystream of the chunk is what keeps the masks apart.  A known
    // plaintext would otherwise reveal the mask of every other chunk of the
    // same pair.
    let mut effective = Vec::new();
    for entry in &entries {
        let mask_a = store.read_raw(&entry.mask_a.path)?;
        let mask_b = store.read_raw(&entry.mask_b.path)?;
        let len = entry.len as usize;
        let keystream = crate::storage::chunk_keystream(&key, &entry.nonce, entry.index, len);
        let mask: Vec<u8> = (0..len)
            .map(|index| mask_a[index] ^ mask_b[index] ^ keystream[index])
            .collect();
        effective.push(mask);
    }
    let unique_masks = effective
        .iter()
        .enumerate()
        .all(|(index, mask)| !effective[index + 1..].iter().any(|other| other == mask));

    // An attacker who owns the pool of the masks must not be able to
    // confirm a suspected plaintext: the pool is in the clear on the disk,
    // so the attacker can try every pair of blocks.  The remainder of such
    // a try is the keystream of the chunk, which is derived from the
    // secret of the content and therefore unknown.  A short repeating nonce
    // would be recognisable here, and the attacker would be able to read
    // the file.
    let pool: Vec<String> = store
        .list_files()?
        .into_iter()
        .filter(|path| path.starts_with("pool/"))
        .collect();
    let suspected = &payload[..chunk_size];
    let blinded = store.read_raw(&entries[0].block.path)?;
    let mut confirmed = false;
    for first in &pool {
        for second in &pool {
            if first == second {
                continue;
            }
            let block_a = store.read_raw(first)?;
            let block_b = store.read_raw(second)?;
            let remainder: Vec<u8> = (0..suspected.len())
                .map(|index| {
                    blinded[index] ^ block_a[index] ^ block_b[index] ^ suspected[index]
                })
                .collect();
            // The keystream is a pseudo random stream: it does not repeat.
            if crate::storage::has_short_period(&remainder, 12) {
                confirmed = true;
            }
        }
    }

    // Simulate a crash with a torn write: the last block file is truncated.
    let torn = entries.last().expect("chunks").block.path.clone();
    let data = store.read_raw(&torn)?;
    store.write_raw(&torn, &data[..data.len() / 2])?;

    let report = store.audit(&hashes, std::slice::from_ref(&secret_title))?;
    // The torn write must be detected: the store either refuses the chunk
    // because it is shorter than the plan, or it hands out one that does
    // not match the hash of the plan.
    let torn_detected = match store.get_chunk(&key, entries.last().expect("chunks")) {
        Ok(restored) => crate::crypto::sha3_512(&restored) != *hashes.last().expect("hashes"),
        Err(_) => true,
    };

    let pool_shared = pool_after_first == pool_after_second;
    let passed =
        report.clean && torn_detected && masks_differ && unique_masks && pool_shared && !confirmed;
    if let Some(directory) = directory {
        let _ = std::fs::remove_dir_all(directory);
    }
    Ok(ScenarioResult {
        id: "disk_forensics".into(),
        title: "Disk forensics audit".into(),
        passed,
        summary: if passed {
            format!(
                "{} files scanned, no plaintext chunk and no readable name on disk, the torn write was detected, the pool of {} masks is shared, every chunk has its own mask and the pool does not confirm a suspected plaintext",
                report.files_scanned, pool_after_second
            )
        } else {
            format!(
                "the audit found {} plaintext leaks and {} name leaks (pool shared: {}, masks differ: {}, masks unique: {}, suspected plaintext confirmed: {})",
                report.plaintext_leaks, report.name_leaks, pool_shared, masks_differ, unique_masks, confirmed
            )
        },
        metrics: serde_json::json!({
            "files_scanned": report.files_scanned,
            "plaintext_leaks": report.plaintext_leaks,
            "name_leaks": report.name_leaks,
            "min_entropy_bits_per_byte": report.min_entropy,
            "torn_write_detected": torn_detected,
            "pool_blocks": pool_after_second,
            "pool_shared_between_contents": pool_shared,
            "masks_of_a_chunk_differ": masks_differ,
            "mask_of_every_chunk_unique": unique_masks,
            "suspected_plaintext_confirmed": confirmed,
            "second_content_key_differs": second.block.path != entries[0].block.path,
        }),
    })
}

/// Whether the log of the simulator holds every packet of the scenario.
///
/// The log only keeps the most recent packets, so a scenario that inspects
/// it must not claim a result when the log was truncated: a violation that
/// fell out of the log would go unnoticed.
fn log_is_complete(network: &crate::net::SimNetwork) -> bool {
    network.recorded_packets() as usize == network.log().len()
}

/// Scenario 3: liveness ping leak.
pub fn scenario_liveness_leak() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([31u8; 32], 8, qa_config(true))?;
    overlay.network.clear_log();

    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();
    let _ = overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()))?;

    let log = overlay.network.log();
    let client_addr = overlay.client.identity.info.addr.clone();
    let private_hop_addrs: Vec<_> = private
        .hops
        .iter()
        .map(|hop| hop.addr.clone())
        .collect();
    let destination_addr = overlay.provider.identity.info.addr.clone();

    let mut direct_to_private_hop = 0usize;
    let mut direct_to_destination = 0usize;
    for record in &log {
        if record.from != client_addr {
            continue;
        }
        if private_hop_addrs.contains(&record.to) {
            direct_to_private_hop += 1;
        }
        if record.to == destination_addr {
            direct_to_destination += 1;
        }
    }
    // The client may only talk to the first hop of the safety route.
    let safety_first_hop = compiled
        .safety
        .hops
        .first()
        .map(|hop| hop.addr.clone())
        .unwrap_or_default();

    let passed = log_is_complete(&overlay.network)
        && direct_to_private_hop == 0
        && direct_to_destination == 0;
    Ok(ScenarioResult {
        id: "liveness_leak".into(),
        title: "Liveness ping leak".into(),
        passed,
        summary: if passed {
            format!(
                "the client contacted {} packets, none of them directly towards a private route hop or the destination",
                log.iter().filter(|record| record.from == client_addr).count()
            )
        } else {
            format!(
                "{direct_to_private_hop} direct packets to a private route hop and {direct_to_destination} to the destination"
            )
        },
        metrics: serde_json::json!({
            "packets_observed": log.len(),
            "direct_packets_to_private_hops": direct_to_private_hop,
            "direct_packets_to_destination": direct_to_destination,
            "safety_route_first_hop": safety_first_hop.to_string(),
        }),
    })
}

/// Scenario 4: padding and frame inspection.
pub fn scenario_padding_frames() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([41u8; 32], 8, qa_config(true))?;
    overlay.network.clear_log();

    // Transfers of very different sizes.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();
    for _ in 0..3 {
        let _ = overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()))?;
    }

    let mut sizes: Vec<usize> = Vec::new();
    let mut frames = 0u64;
    for node in &overlay.nodes {
        let stats = node.stats();
        frames += stats.emitted_frames;
        for size in stats.emitted_frame_sizes {
            sizes.push(size);
        }
    }
    let distinct: HashSet<usize> = sizes.iter().copied().collect();
    let packets: HashSet<usize> = overlay.network.log().iter().map(|record| record.size).collect();

    let constant = distinct.len() == 1;
    let expected = crate::transport::DEFAULT_FRAME_SIZE;
    // The sample of the sizes has to cover every frame of this scenario,
    // otherwise the invariant would only be checked for a part of them.
    let covered = sizes.len() as u64 == frames;
    let passed = constant
        && distinct.contains(&expected)
        && covered
        && log_is_complete(&overlay.network);
    Ok(ScenarioResult {
        id: "padding_frames".into(),
        title: "Padding and frame inspection".into(),
        passed,
        summary: if passed {
            format!(
                "all {frames} tunnel frames have exactly {expected} bytes, {} distinct packet sizes on the wire",
                packets.len()
            )
        } else {
            format!(
                "the tunnel produced {} distinct frame sizes: {:?}",
                distinct.len(),
                distinct
            )
        },
        metrics: serde_json::json!({
            "frames_emitted": frames,
            "frames_inspected": sizes.len(),
            "distinct_frame_sizes": distinct.len(),
            "expected_frame_size": expected,
            "distinct_packet_sizes": packets.len(),
        }),
    })
}

/// Scenario 5: descriptor substitution by a malicious provider.
pub fn scenario_descriptor_substitution() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([53u8; 32], 8, qa_config(true))?;

    // The honest provider is accepted.  This is the positive control of the
    // scenario: a client that rejects everything would pass the negative
    // checks below without ever talking to a provider.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();
    let honest_accepted = overlay
        .fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()))
        .is_ok();

    // The provider now serves a *valid* descriptor of a different content.
    // The blob is sealed with the secret of the requested content, so the
    // client decrypts it without an error and every structural check
    // passes: only the binding between the descriptor and the content id
    // can reject the substitution.
    let other_payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 241) as u8).collect();
    let other = TorrentDescriptor::from_bytes(
        "BlackBox Unrelated Documentary",
        &other_payload,
        16 * 1024,
    );
    overlay.substitute_descriptor(other.clone());
    let substitution =
        overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()));
    let substitution_rejected = substitution.is_err();
    let substitution_reason = substitution
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();

    // A descriptor that does not match its own content id is rejected as
    // well: the chunk list was swapped behind the back of the hash.
    let mut forged = other.clone();
    forged.chunks[0].hash = crate::crypto::sha3_512(b"a different chunk");
    overlay.substitute_descriptor(forged);
    let forgery =
        overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()));
    let forgery_rejected = forgery.is_err();
    let forgery_reason = forgery.err().map(|error| error.to_string()).unwrap_or_default();

    // A descriptor whose chunk lengths were changed is rejected as well: the
    // content id binds the whole plan of the content, not only its hashes.
    // The plan stays consistent here — the last chunk is shorter and the
    // size follows — so only the content id can reject it.  A provider
    // that could change the lengths would hand out a file that does not
    // match the content id.
    let mut resized = overlay.descriptor.clone();
    let last = resized.chunks.len() - 1;
    resized.chunks[last].len -= 1;
    resized.size -= 1;
    // The provider even recomputes the content id of the descriptor, so
    // the descriptor is coherent on its own.  Only the content id of the
    // magnet link does not match any more.
    let info_hash = resized.compute_info_hash();
    resized.info_hash = info_hash;
    overlay.substitute_descriptor(resized);
    let resize = overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private.clone()));
    let resize_rejected = resize.is_err();
    let resize_reason = resize.err().map(|error| error.to_string()).unwrap_or_default();

    let passed = honest_accepted
        && substitution_rejected
        && forgery_rejected
        && resize_rejected;
    Ok(ScenarioResult {
        id: "descriptor_substitution".into(),
        title: "Descriptor substitution by a malicious provider".into(),
        passed,
        summary: if passed {
            "the honest descriptor was accepted, the descriptor of another content, a forged descriptor and a descriptor with changed chunk lengths were all rejected".to_string()
        } else {
            format!(
                "honest descriptor accepted: {honest_accepted}, substituted descriptor rejected: {substitution_rejected}, forged descriptor rejected: {forgery_rejected}, resized descriptor rejected: {resize_rejected}"
            )
        },
        metrics: serde_json::json!({
            "honest_descriptor_accepted": honest_accepted,
            "substituted_descriptor_rejected": substitution_rejected,
            "substitution_error": substitution_reason,
            "forged_descriptor_rejected": forgery_rejected,
            "forgery_error": forgery_reason,
            "resized_descriptor_rejected": resize_rejected,
            "resize_error": resize_reason,
            "requested_content_id": hex::encode(overlay.content_id),
            "substituted_content_id": hex::encode(other.info_hash),
        }),
    })
}

/// Scenario 6: a publisher that floods the directory.
pub fn scenario_route_flood() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([67u8; 32], 8, qa_config(true))?;

    // The provider publishes route after route.  The directory accepts a
    // route from anybody who can seal it, so the registry has to stay
    // inside its bounds: one publisher may not fill it.
    let mut accepted = 0usize;
    for _ in 0..(crate::node::MAX_ROUTES_PER_PUBLISHER + 8) {
        if overlay
            .provider
            .publish_private_route(overlay.private_hops)
            .is_ok()
        {
            accepted += 1;
        }
    }

    let flood_publisher = overlay.provider.identity.keys.public();
    let (routes, bytes, flood_routes) = {
        let registry = crate::guard::lock(&overlay.directory.directory_routes);
        let bytes: usize = registry.values().map(|route| route.blob.len()).sum();
        let flood_routes = registry
            .values()
            .filter(|route| route.publisher == flood_publisher)
            .count();
        (registry.len(), bytes, flood_routes)
    };

    // The flood did not lock out the other publishers: the client can still
    // publish a route of its own.
    let honest_accepted = overlay
        .client
        .publish_private_route(overlay.private_hops)
        .is_ok();

    let publisher_bounded = flood_routes <= crate::node::MAX_ROUTES_PER_PUBLISHER;
    let bytes_bounded = bytes <= crate::node::MAX_DIRECTORY_ROUTE_BYTES;
    let passed =
        accepted > 0 && publisher_bounded && bytes_bounded && honest_accepted;
    Ok(ScenarioResult {
        id: "route_flood".into(),
        title: "A publisher that floods the directory".into(),
        passed,
        summary: if passed {
            format!(
                "the publisher tried to fill the directory, the registry kept {flood_routes} routes at {bytes} bytes and another publisher was not locked out"
            )
        } else {
            format!(
                "accepted: {accepted}, routes of the flood publisher: {flood_routes}, bytes: {bytes}, other publisher accepted: {honest_accepted}"
            )
        },
        metrics: serde_json::json!({
            "routes_accepted_before_the_limit": accepted,
            "routes_in_the_registry": routes,
            "routes_of_the_flood_publisher": flood_routes,
            "bytes_in_the_registry": bytes,
            "routes_per_publisher_limit": crate::node::MAX_ROUTES_PER_PUBLISHER,
            "byte_limit": crate::node::MAX_DIRECTORY_ROUTE_BYTES,
            "other_publisher_still_accepted": honest_accepted,
        }),
    })
}

/// Scenario 7: a peer that knows the route but not the secret.
pub fn scenario_chunk_access() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([83u8; 32], 8, qa_config(true))?;

    // The content is not discoverable: the provider does not hand out its
    // secret, so a peer that only knows the route id cannot even decrypt
    // the descriptor.
    overlay.close_the_content();

    // The client fetches the route of the provider.  The route is not a
    // secret: the directory stores it and the index knows its identifier.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();

    // A peer that holds the secret of the content proves it and gets the
    // chunk.
    let proof = crate::torrent::chunk_proof(&overlay.secret, &overlay.content_id, 0);
    let granted = overlay.client.request(
        &hops,
        RequestPayload::Chunk {
            index: 0,
            proof,
            extra: Vec::new(),
        },
        Duration::from_secs(4),
    );
    let served = matches!(
        granted,
        Ok(Message::Response {
            payload: ResponsePayload::Chunk { .. },
            ..
        })
    );

    // A peer that only knows the route id does not know the secret: its
    // proof is wrong and the provider refuses the chunk.
    let denied = overlay.client.request(
        &hops,
        RequestPayload::Chunk {
            index: 0,
            proof: [0u8; 32],
            extra: Vec::new(),
        },
        Duration::from_secs(4),
    );
    let refused = match denied {
        Ok(Message::Error { message, .. }) => message.contains("does not prove"),
        Ok(_) => false,
        Err(_) => false,
    };

    // A proof for another chunk does not open this one.
    let wrong_index = crate::torrent::chunk_proof(&overlay.secret, &overlay.content_id, 1);
    let crossed = overlay.client.request(
        &hops,
        RequestPayload::Chunk {
            index: 0,
            proof: wrong_index,
            extra: Vec::new(),
        },
        Duration::from_secs(4),
    );
    let bound = match crossed {
        Ok(Message::Error { message, .. }) => message.contains("does not prove"),
        Ok(_) => false,
        Err(_) => false,
    };

    // The descriptor of a content that is not discoverable does not carry
    // the secret, so a blind peer cannot decrypt it.
    let blind = overlay.fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private));
    let secret_withheld = blind.is_err();

    let passed = served && refused && bound && secret_withheld;
    Ok(ScenarioResult {
        id: "chunk_access".into(),
        title: "A peer that knows the route but not the secret".into(),
        passed,
        summary: if passed {
            "the peer that proved the knowledge of the secret got the chunk, the peer that only knew the route id did not, and the descriptor does not carry the secret".to_string()
        } else {
            format!(
                "served: {served}, refused: {refused}, bound to the chunk index: {bound}, secret withheld: {secret_withheld}"
            )
        },
        metrics: serde_json::json!({
            "chunk_served_with_a_valid_proof": served,
            "chunk_refused_without_the_secret": refused,
            "proof_is_bound_to_the_chunk_index": bound,
            "secret_is_not_handed_out": secret_withheld,
        }),
    })
}

/// Scenario 8: a peer that floods a node with a huge reply path.
pub fn scenario_reply_path_flood() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([97u8; 32], 8, qa_config(false))?;

    // The client fetches the route of the provider, so that the request
    // reaches it over a private route.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();

    // The peer asks for a reply path of thousands of hops.  The answer
    // would need one onion layer per hop and every layer copies the whole
    // onion, so the provider would be busy for minutes and the first hop
    // of the reply path is a host of the choice of the peer.
    let flood_hops = 5_000usize;
    let reply_path: Vec<NodeInfo> = (0..flood_hops)
        .map(|index| {
            let mut public = [0u8; 32];
            public[0] = index as u8;
            public[1] = (index >> 8) as u8;
            NodeInfo {
                node_id: NodeId::from_public_key(&public),
                public_key: public,
                addr: NodeAddr::new("127.0.0.1", 4000 + (index % 1000) as u16),
            }
        })
        .collect();
    let message = Message::Request {
        session_pub: overlay.client.identity.keys.public(),
        reply_path,
        // An id of its own, so that the answer of the provider can never be
        // mixed up with the answer of a request of the client.
        request_id: 0xF1_0D_F1_0D,
        payload: RequestPayload::Descriptor {
            descriptor_id: overlay.descriptor_id,
        },
        // The peer of the first protocol version does not know the compact
        // format, the answer stays a JSON document.
        wire_version: 0,
        reply_box: None,
    };
    let payload = serde_json::to_vec(&message)?;
    let mut mux = Mux::new();
    let frames = mux.encode_frames(CONTROL_CHANNEL, FrameKind::Control, &payload, None)?;
    let frame_count = frames.len();
    for frame in &frames {
        let onion = wrap_onion(&hops, frame)?;
        overlay.client.net.send(&hops[0].addr, &onion);
    }

    // The request arrives at the provider, it has to be refused there.
    let received_before = overlay.provider.stats().packets_received;
    let sent_before = overlay.provider.stats().packets_sent;
    for _ in 0..256 {
        for node in &overlay.nodes {
            node.poll_once();
        }
    }
    let received = overlay
        .provider
        .stats()
        .packets_received
        .saturating_sub(received_before);
    let answered = overlay
        .provider
        .stats()
        .packets_sent
        .saturating_sub(sent_before);

    // The provider still answers a normal request.
    let served = overlay
        .fetch_descriptor(&overlay.client, Some(hops.clone()), Some(private))
        .is_ok();

    let passed = received > 0 && answered == 0 && served;
    Ok(ScenarioResult {
        id: "reply_path_flood".into(),
        title: "A peer that asks for a huge reply path".into(),
        passed,
        summary: if passed {
            format!(
                "the request with {} reply hops arrived, the provider built no onion for it and still answers a normal request",
                flood_hops
            )
        } else {
            format!(
                "packets received: {received}, packets sent: {answered}, still serving: {served}"
            )
        },
        metrics: serde_json::json!({
            "reply_path_hops": flood_hops,
            "reply_path_limit": crate::node::MAX_REPLY_PATH,
            "frames_of_the_flood": frame_count,
            "packets_received_by_the_provider": received,
            "packets_sent_by_the_provider": answered,
            "the_provider_still_answers": served,
        }),
    })
}

/// Scenario 9: a relay that is used to reach a host of the network.
///
/// A relay of the overlay forwards to the nodes of its own routing table.
///
/// The attacker builds a layer for a relay of the overlay.  The header of
/// the layer names a host that is not a node of the network: the relay
/// that unwraps the layer would forward the packet to it, and the relay
/// could therefore be used to reach a host of the choice of the attacker.
///
/// The invariant is that the relay drops the packet and counts the drop,
/// that no packet of the overlay ever reaches the host of the attacker,
/// and that the overlay still serves its content afterwards.
pub fn scenario_relay_to_a_stranger() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([103u8; 32], 8, qa_config(false))?;

    // The relay that is attacked.  It is a node of the overlay and not
    // the client, so that the counters of the scenario are its own.
    let relay = overlay.nodes[2].clone();
    // The host of the attacker: it is not a node of the network and
    // nothing of the overlay has ever heard of it.
    let stranger = NodeAddr::new("127.0.0.1", 9);
    let stranger_id = NodeId::from_public_key(&[0xA5u8; 32]);
    let hop = RouteHop::from(&relay.identity.info);
    // The inner payload looks like an onion, so that the relay treats
    // the packet as a packet that it has to forward and not as a packet
    // that is addressed to itself.
    let mut inner = crate::transport::ONION_MAGIC.to_vec();
    inner.extend_from_slice(&[0u8; 64]);
    let layer = crate::transport::wrap_layer(&hop, &stranger, stranger_id, &inner)?;

    let dropped_before = relay.stats().packets_dropped;
    let relayed_before = relay.stats().packets_relayed;
    overlay.network.clear_log();
    relay.net.send(&relay.identity.info.addr, &layer);
    for _ in 0..64 {
        for node in &overlay.nodes {
            node.poll_once();
        }
    }
    let dropped = relay.stats().packets_dropped.saturating_sub(dropped_before);
    let relayed = relay.stats().packets_relayed.saturating_sub(relayed_before);
    let to_the_stranger = overlay
        .network
        .log()
        .iter()
        .filter(|record| record.to == stranger)
        .count();

    // The overlay still serves its content: the relay that refused the
    // packet is still a relay of the routes.
    let served = overlay.fetch_descriptor(&overlay.client, None, None).is_ok();

    let passed = dropped > 0 && relayed == 0 && to_the_stranger == 0 && served;
    Ok(ScenarioResult {
        id: "relay_to_a_stranger".into(),
        title: "A relay that is used to reach a host of the network".into(),
        passed,
        summary: if passed {
            format!(
                "the relay dropped the packet, forwarded nothing and no packet of the overlay \
                 reached the host of the attacker; the overlay still serves its content: {served}"
            )
        } else {
            format!(
                "dropped: {dropped}, forwarded: {relayed}, packets to the host of the attacker: \
                 {to_the_stranger}, still serving: {served}"
            )
        },
        metrics: serde_json::json!({
            "packets_dropped_by_the_relay": dropped,
            "packets_relayed_by_the_relay": relayed,
            "packets_to_the_host_of_the_attacker": to_the_stranger,
            "the_overlay_still_serves": served,
        }),
    })
}

/// Scenario 10: a reply path that starts at a host that is not a node of
/// the network.
///
/// The reply path is part of the request, so the peer decides where the
/// answer starts.  A peer that announces a host that is not a node of the
/// network would use the receiver to send a packet to an arbitrary
/// address.  The receiver looks the first hop up in its own routing table
/// and refuses the request when it does not know it.
pub fn scenario_reply_path_to_a_stranger() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([107u8; 32], 8, qa_config(false))?;

    // The client fetches the route of the provider, so that the request
    // reaches it over a private route.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();

    // The reply path of the attacker: its first hop is a host that is not
    // a node of the network.
    let stranger = NodeAddr::new("127.0.0.1", 9);
    let mut public = [0u8; 32];
    public[0] = 0xB6;
    let message = Message::Request {
        session_pub: overlay.client.identity.keys.public(),
        reply_path: vec![NodeInfo {
            node_id: NodeId::from_public_key(&public),
            public_key: public,
            addr: stranger.clone(),
        }],
        // An id of its own, so that the answer of the provider can never be
        // mixed up with the answer of a request of the client.
        request_id: 0xF1_0D_F1_0E,
        payload: RequestPayload::Descriptor {
            descriptor_id: overlay.descriptor_id,
        },
        // The peer of the first protocol version does not know the compact
        // format, the answer stays a JSON document.
        wire_version: 0,
        reply_box: None,
    };
    let payload = serde_json::to_vec(&message)?;
    let mut mux = Mux::new();
    let frames = mux.encode_frames(CONTROL_CHANNEL, FrameKind::Control, &payload, None)?;
    let frame_count = frames.len();
    overlay.network.clear_log();
    for frame in &frames {
        let onion = wrap_onion(&hops, frame)?;
        overlay.client.net.send(&hops[0].addr, &onion);
    }

    // The provider refuses the request: it does not send a packet to the
    // host of the attacker.
    let received_before = overlay.provider.stats().packets_received;
    let sent_before = overlay.provider.stats().packets_sent;
    let refused_before = overlay.provider.stats().reply_paths_refused;
    for _ in 0..256 {
        for node in &overlay.nodes {
            node.poll_once();
        }
    }
    let received = overlay
        .provider
        .stats()
        .packets_received
        .saturating_sub(received_before);
    let sent = overlay
        .provider
        .stats()
        .packets_sent
        .saturating_sub(sent_before);
    let refused = overlay
        .provider
        .stats()
        .reply_paths_refused
        .saturating_sub(refused_before);
    let to_the_stranger = overlay
        .network
        .log()
        .iter()
        .filter(|record| record.to == stranger)
        .count();

    // The provider still answers a normal request.
    let served = overlay.fetch_descriptor(&overlay.client, None, None).is_ok();

    let passed = received > 0 && refused > 0 && sent == 0 && to_the_stranger == 0 && served;
    Ok(ScenarioResult {
        id: "reply_path_to_a_stranger".into(),
        title: "A peer that names a host of the attacker in the reply path".into(),
        passed,
        summary: if passed {
            format!(
                "the request arrived, the provider refused it {refused} time and sent no packet \
                 to the host of the attacker, and it still answers a normal request: {served}"
            )
        } else {
            format!(
                "packets received by the provider: {received}, refusals: {refused}, packets sent \
                 by the provider: {sent}, packets to the host of the attacker: \
                 {to_the_stranger}, still serving: {served}"
            )
        },
        metrics: serde_json::json!({
            "frames_of_the_request": frame_count,
            "packets_received_by_the_provider": received,
            "requests_refused_by_the_provider": refused,
            "packets_sent_by_the_provider": sent,
            "packets_to_the_host_of_the_attacker": to_the_stranger,
            "the_provider_still_answers": served,
        }),
    })
}

/// Every adversarial scenario of the self test.
///
/// The list is the one place that knows the scenarios: the self test runs
/// them and the number of them is read from the same list, so that a
/// scenario that is added cannot drift away from the count that is
/// published.
/// Scenario 11: the count of the packets of a transfer.
///
/// The frames are padded and the packets of a tunnel have a fixed size, but
/// the *number* of them still described a transfer: every chunk was one
/// message.  Item 2.4 answers that with cover frames that fill a session up
/// to a level of the operator.
///
/// The scenario makes three transfers of a different size and counts the
/// frames that the client emitted.  Without cover traffic the count follows
/// the transfer.  With cover the count lands on the grid of the session: the
/// two transfers that fit into one session produce **the same count**, and
/// the third one lands on the next session.
///
/// The level of the session is not a number of the scenario, it is twice the
/// measured cost of one chunk.  A constant would encode what one chunk costs
/// in the code of the scenario and would rot the moment a request grows a
/// field; the measurement keeps the scenario about the mechanism.
///
/// The scenario counts the frames that the **client** emits, because the
/// client is the side that can open and close a session: a provider cannot
/// know where a round of a client starts, so its answers are frames of their
/// own.  That limit is named here and in the summary of the scenario.
///
/// The scenario names what the mechanism buys and what it does not: the grid
/// is a multiple, not a constant, so a transfer that outgrows a session is
/// still wider than one that fits into it, and the grid is only as fine as
/// the level of the session - a transfer of one chunk and one of two chunks
/// are the same count, but the width of the grid still says roughly how much
/// traffic the session carried.
pub fn scenario_packet_count() -> Result<ScenarioResult> {
    let bare = TestOverlay::build(
        [73u8; 32],
        8,
        NodeConfig {
            cover_frames: 0,
            ..qa_config(true)
        },
    )?;
    // One chunk and two chunks fit into one session of the calibrated level;
    // the whole content is wider than one session whatever a chunk costs.
    let without: Vec<usize> = [1u64, 2, 4]
        .into_iter()
        .map(|chunks| frames_of_a_transfer(&bare, chunks))
        .collect::<Result<Vec<_>>>()?;
    bare.shutdown();
    // The cost of one chunk is the measurement that the scenario already
    // has: a session that holds two of them is a level, not a constant.
    let unit = without[0];
    if unit == 0 {
        return Err(Error::InvalidArgument(
            "the transfer of one chunk emitted no frame".into(),
        ));
    }
    let session = unit * 2;
    let covered_overlay = TestOverlay::build(
        [73u8; 32],
        8,
        NodeConfig {
            cover_frames: session,
            ..qa_config(true)
        },
    )?;
    let covered: Vec<usize> = [1u64, 2, 4]
        .into_iter()
        .map(|chunks| frames_of_a_transfer(&covered_overlay, chunks))
        .collect::<Result<Vec<_>>>()?;
    covered_overlay.shutdown();

    // Without cover every transfer has its own count, and the bigger the
    // transfer the more frames it needs.
    let follows = without[0] < without[1] && without[1] < without[2];
    // With cover the two transfers of the first session share their count,
    // and the count of every one of them is a multiple of the session.
    let one_session = covered[0] == covered[1];
    let on_the_grid = covered.iter().all(|frames| frames % session == 0);
    let wider = covered[2] > covered[1];
    // Two chunks cost exactly twice as much as one, whatever one costs.
    let linear = without[1] == 2 * without[0];
    let passed = follows && linear && one_session && on_the_grid && wider;
    Ok(ScenarioResult {
        id: "packet_count".into(),
        title: "The count of the packets of a transfer".into(),
        passed,
        summary: if passed {
            format!(
                "without cover the three transfers need {without:?} frames; \
                 with a session of {session} - twice the cost of one chunk - the \
                 first two need {:?}, the same count, and the third one {}, which \
                 is the next session",
                &covered[..2],
                covered[2]
            )
        } else {
            format!(
                "without cover: {without:?}; with a session of {session}: {covered:?}; \
                 the count follows the transfer: {follows}, one session for the two \
                 small transfers: {one_session}, every count on the grid: \
                 {on_the_grid}, the third transfer is wider: {wider}"
            )
        },
        metrics: serde_json::json!({
            "session": session,
            "chunk_cost": unit,
            "frames_without_cover": without,
            "frames_with_cover": covered,
            "count_follows_the_transfer_without_cover": follows,
            "two_transfers_share_one_count": one_session,
            "every_count_is_a_multiple_of_the_session": on_the_grid,
            "the_third_transfer_is_wider": wider,
            "the_cost_of_a_chunk_is_linear": linear,
        }),
    })
}

/// The number of the frames that the client of an overlay emitted for one
/// transfer of `chunks` chunks.
///
/// The transfer asks for one chunk after the other - the worst case for the
/// count, because every chunk is a message of its own - and closes the
/// session at the end.  The count is the one of the client: the answers of
/// the provider are its own frames and would be counted by an observer of
/// the wire as well, which is exactly the limit that the scenario names.
///
/// The session of the overlay starts at the beginning of the call, so that
/// the setup above and the transfer before it are not part of the count.
fn frames_of_a_transfer(overlay: &TestOverlay, chunks: u64) -> Result<usize> {
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();
    let available = overlay.descriptor.chunk_count();
    if chunks > available {
        return Err(Error::InvalidArgument(format!(
            "the content has {available} chunks, the scenario asked for {chunks}"
        )));
    }
    // The session of the round is the one of the client: it opens it before
    // the first frame and closes it after the last one.  The answers of the
    // provider are frames of their own and are not levelled - a node that
    // answers cannot know where a round starts -, and the scenario says so
    // instead of counting both sides and calling the count levelled.
    overlay.client.begin_session();
    let before = overlay.client.stats().emitted_frames;
    for index in 0..chunks {
        let proof = crate::torrent::chunk_proof(&overlay.secret, &overlay.content_id, index);
        let response = overlay.client.request(
            &hops,
            RequestPayload::Chunk {
                index,
                proof,
                extra: Vec::new(),
            },
            Duration::from_secs(4),
        )?;
        match response {
            Message::Response {
                payload: ResponsePayload::Chunk { .. } | ResponsePayload::Chunks { .. },
                ..
            } => {}
            Message::Error { message, .. } => return Err(Error::Protocol(message)),
            _ => return Err(Error::Protocol("unexpected answer of the provider".into())),
        }
    }
    // The end of the session: the rest of it is cover traffic.
    overlay.client.close_session(&hops)?;
    let frames = overlay.client.stats().emitted_frames - before;
    Ok(frames as usize)
}

/// Scenario 12: the route of a content ends at a relay (roadmap item 1.1).
///
/// The private route is sealed to the publisher and to the directory, and the
/// directory opens it to hand it out to a sender.  The exit of the route *is*
/// the receiver: the sender is handed the node id and the key of the machine
/// that holds the content, and it used to be handed its address as well, which
/// meant that every sender knew where every seeder lives.
///
/// The scenario measures both halves of that.  It fetches the route the way a
/// client fetches it, and reads: whether the route carries the address of the
/// receiver, and how many packets of the client go to that address.  It then
/// asks for a chunk over the route and checks that the content is served - the
/// relay in front of the receiver resolves the address out of the table that
/// the directory writes, so the request arrives all the same.
///
/// The scenario passes when the sender is **not** handed the address, no packet
/// of the client reaches it, and the content is served.  What it does not
/// measure is the second half of the item: the directory still opens the route
/// and still knows the machine that serves the content, and the metric
/// `the_route_carries_the_address_of_the_receiver` is where that stays
/// visible.
///
/// The snapshot of the closed half is `sim::tests::the_sender_is_not_handed_the_address_of_the_receiver`,
/// which fails when a build puts the address back into the route of a sender.
pub fn scenario_receiver_of_a_route() -> Result<ScenarioResult> {
    let overlay = TestOverlay::build([109u8; 32], 8, qa_config(false))?;
    let receiver = overlay.provider.identity.info.addr.clone();

    // The link of the content, as a client receives it from the directory:
    // the route of the provider is fetched the way a client fetches it.
    let private = overlay.fetch_provider_route(&overlay.client)?;
    let exit = private.exit.addr.clone();
    // Roadmap item 1.1: the route that a sender receives names the receiver
    // and not the address of it.  The address is what the relay in front of the
    // receiver resolves, out of the table that the directory writes.
    let exit_is_the_receiver = !exit.host.is_empty() && exit == receiver;

    // The client asks for a chunk over the route it was handed, and the
    // network is watched for the address of the receiver.
    let compiled = overlay.client.build_compiled_route(&private);
    let hops = compiled.hops();
    let proof = crate::torrent::chunk_proof(&overlay.secret, &overlay.content_id, 0);
    overlay.network.clear_log();
    let answer = overlay.client.request(
        &hops,
        RequestPayload::Chunk {
            index: 0,
            proof,
            extra: Vec::new(),
        },
        Duration::from_secs(4),
    );
    let served = match answer {
        Ok(Message::Response {
            payload: ResponsePayload::Chunk { .. } | ResponsePayload::Chunks { .. },
            ..
        }) => true,
        _ => false,
    };
    for _ in 0..64 {
        for node in &overlay.nodes {
            node.poll_once();
        }
    }
    // Only the packets of the *client* count.  The relay in front of the
    // receiver sends the last layer to it, and that is the one packet the item
    // allows: the receiver still shares its address with the relay that the
    // directory named for it, and with nobody else.
    let client_addr = overlay.client.identity.info.addr.clone();
    let to_the_receiver = overlay
        .network
        .log()
        .iter()
        .filter(|record| record.from == client_addr && record.to == receiver)
        .count();

    // The scenario passes when the sender is *not* handed the address of the
    // receiver and its packets do not reach it, and the content is served all
    // the same.  The old half - the exit of the route is the receiver - stays
    // in the metrics, because the directory still opens the route and still
    // learns the machine that serves the content: that is the second half of
    // the item and it is not closed here.
    let passed = !exit_is_the_receiver && to_the_receiver == 0 && served;
    Ok(ScenarioResult {
        id: "receiver_of_a_route".into(),
        title: "The route stops at a relay and not at the receiver".into(),
        passed,
        summary: if passed {
            format!(
                "the route that a sender receives names the receiver and not its address \
                 ({receiver} is not in it), no packet of the client goes to the receiver \
                 ({to_the_receiver} of them), and the content is served: {served}"
            )
        } else {
            format!(
                "the exit of the route is the receiver: {exit_is_the_receiver}, packets to the \
                 receiver: {to_the_receiver}, the content was served: {served}"
            )
        },
        metrics: serde_json::json!({
            "the_route_carries_the_address_of_the_receiver": exit_is_the_receiver,
            "packets_of_the_client_to_the_receiver": to_the_receiver,
            "the_content_was_served": served,
        }),
    })
}

const SCENARIOS: [fn() -> Result<ScenarioResult>; 12] = [
    scenario_sybil_eclipse,
    scenario_disk_forensics,
    scenario_liveness_leak,
    scenario_padding_frames,
    scenario_descriptor_substitution,
    scenario_route_flood,
    scenario_chunk_access,
    scenario_reply_path_flood,
    scenario_relay_to_a_stranger,
    scenario_reply_path_to_a_stranger,
    scenario_packet_count,
    scenario_receiver_of_a_route,
];

/// Run every adversarial scenario.
pub fn run_self_test() -> SelfTestReport {
    let mut scenarios = Vec::new();
    for scenario in SCENARIOS {
        let result = match scenario() {
            Ok(result) => result,
            Err(error) => ScenarioResult {
                id: "unknown".into(),
                title: "unknown".into(),
                passed: false,
                summary: format!("the scenario failed: {error}"),
                metrics: serde_json::json!({}),
            },
        };
        scenarios.push(result);
    }
    let passed = scenarios.iter().all(|scenario| scenario.passed);
    SelfTestReport { passed, scenarios }
}

/// Helper for the CLI: the number of scenarios.
pub fn scenario_count() -> usize {
    SCENARIOS.len()
}

/// Guard against unused imports in release builds.
#[allow(dead_code)]
fn _unused(_: &Mutex<u8>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sender_is_not_handed_the_address_of_the_receiver() {
        // Roadmap item 1.1, the half that is closed: a sender used to receive
        // the address of the machine that holds the content with the route of
        // it, and it had to address that machine.  The route now names the
        // receiver and not the address of it, the last relay of the route
        // resolves the address out of the table that the directory writes, and
        // no packet of the sender addresses the receiver.
        //
        // The test is the tripwire for the other direction: a build that puts
        // the address back into the route of a sender fails here with the
        // metrics of the scenario, and that is the sign that the item moved
        // backwards.
        let result = scenario_receiver_of_a_route().expect("the scenario runs");
        assert!(
            result.passed,
            "the sender of a route still learns where the receiver lives: {}",
            result.summary
        );
        let metrics = &result.metrics;
        assert_eq!(
            metrics["the_route_carries_the_address_of_the_receiver"], false,
            "the route that a sender receives carries the address of the receiver: {metrics}"
        );
        assert_eq!(
            metrics["packets_of_the_client_to_the_receiver"]
                .as_u64()
                .unwrap_or(1),
            0,
            "the packets of a sender reach the machine of the receiver: {metrics}"
        );
        assert_eq!(
            metrics["the_content_was_served"], true,
            "the content is still served over the route: {metrics}"
        );
    }

    #[test]
    fn every_scenario_of_the_self_test_runs_and_names_itself() {
        // The report is what the console and the application show, so the
        // number of the scenarios and the identifier of every one of them
        // have to agree with the list that is run.
        let report = run_self_test();
        assert_eq!(
            report.scenarios.len(),
            scenario_count(),
            "the report has one entry per scenario"
        );
        for scenario in &report.scenarios {
            assert_ne!(scenario.id, "unknown", "a scenario failed to run");
            assert!(
                scenario.passed,
                "the scenario {} failed: {}",
                scenario.id, scenario.summary
            );
        }
    }
}

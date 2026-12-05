//! Command line front end of the BlackBox core.
//!
//! ```text
//! blackbox-node demo                 run the full loopback demonstration
//! blackbox-node bench                measure the throughput of a transfer
//! blackbox-node selftest             run the adversarial QA scenarios
//! blackbox-node search ...           query two TCP shards after explicit IP exposure consent
//! blackbox-node index --port 9000    run an index shard
//! blackbox-node wipe [directory]     remove the blinded store of a directory
//! blackbox-node panic-probe          prove that the build unwinds a panic
//! blackbox-node info                 print version information
//! ```

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use blackbox_core::discovery::{
    DiscoveryClient, DiscoveryMode, IndexSlot, PirBackend, ShardDb, OP_BLIND_KEYWORD_QUERY,
    OP_BLIND_SLOT_QUERY, OP_DIRECTORY_COMMITMENT, OP_INDEX_PARAMETERS, OP_SLOT_COMMITMENT,
    OP_SLOT_COUNT,
};
use blackbox_core::engine::{Engine, EngineConfig, PrivacyLevel};
use blackbox_core::sim;
use blackbox_core::storage::BlindedStore;

/// Largest request that an index shard accepts.
const MAX_SHARD_REQUEST: usize = 16 * 1024 * 1024;

/// Number of the connections that an index shard serves at the same time.
///
/// The shard reads one request per connection and answers it, so the
/// number of the threads is the number of the connections that are open.
/// A client that opens a thousand connections must not be able to exhaust
/// the threads of the process, so the number is bounded and a connection
/// beyond the bound is closed without an answer.
const MAX_SHARD_CONNECTIONS: usize = 64;

// This is the direct TCP command, not the overlay search used by the app.
const DIRECT_SEARCH_WARNING: &str = "warning: direct TCP search exposes your source IP address to shards it reaches; it is not an anonymous overlay search. Hostnames may also be resolved locally.";
const DEMO_SEARCH_BANNER: &str = "-- blind search: the query reaches each shard through a relay, and the shard answers to a reply box - it reads a rendezvous, not your identity and address. The collection of that answer is a request of its own, whose reply path reveals your identity and address to the relays of the box --";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().cloned().unwrap_or_else(|| "demo".to_string());
    let result = match command.as_str() {
        "demo" => demo(&args[1..]),
        "bench" => bench(&args[1..]),
        "selftest" => selftest(&args[1..]),
        "search" => search(&args[1..]),
        "index" => index_server(&args[1..]),
        "wipe" => wipe(&args[1..]),
        "panic-probe" => panic_probe(&args[1..]),
        "info" => info(&args[1..]),
        other => Err(format!(
            "unknown command '{other}' (try demo, bench, selftest, search, index, wipe, panic-probe, info)"
        )),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

/// Print the version of the core and the layers it is made of.
fn info(args: &[String]) -> Result<(), String> {
    refuse_arguments("info", args)?;
    println!("blackbox-node {}", blackbox_core::VERSION);
    println!("layers:");
    println!("  1. zero knowledge discovery plane (split PIR over two shards)");
    println!("  2. embedded private transport plane (safety + private routes)");
    println!("  3. plausible deniability storage plane (XOR blinding)");
    println!("  4. adaptive mid latency mode (frame padding + jitter)");
    Ok(())
}

/// Refuse the arguments that a command does not understand.
///
/// A command that ignores an argument that was typed runs something that
/// the caller did not ask for, and the caller has no way of knowing that
/// the argument was dropped.
fn refuse_arguments(command: &str, args: &[String]) -> Result<(), String> {
    match args.first() {
        None => Ok(()),
        Some(argument) => Err(format!(
            "the {command} takes no argument, not '{argument}'"
        )),
    }
}

/// Prove that the build unwinds a panic.
///
/// The core is called through a foreign function interface: a panic that
/// unwinds out of a function of such an interface aborts the process of the
/// caller.  The boundary of the core catches the panics and turns them
/// into an ordinary error, and that only works when the build unwinds.
///
/// The command proves it for the build it belongs to.  A build that aborts
/// ends the process here, with the message of the panic instead of the
/// line that says that the panic was caught.
fn panic_probe(args: &[String]) -> Result<(), String> {
    refuse_arguments("panic-probe", args)?;
    let outcome = blackbox_core::guard::guard(|| -> blackbox_core::Result<()> {
        panic!("the probe panics on purpose");
    });
    match outcome {
        Err(error) => {
            println!("the build unwinds, the panic was caught: {error}");
            Ok(())
        }
        Ok(()) => Err("the panic was not caught, the build does not unwind".into()),
    }
}

/// Remove the blinded store of a directory.
///
/// The store of the engine outlives the engine: a restart of the client
/// leaves files behind that the engine does not know any more, and such a
/// file cannot be removed with the cancellation of a transfer.  The
/// command removes them.
fn wipe(args: &[String]) -> Result<(), String> {
    // The command erases one directory.  A second one is named instead of
    // being ignored: a caller who wrote two paths would erase the first
    // one and believe that both of them are gone.
    if args.len() > 1 {
        return Err(format!(
            "the wipe takes one directory, not '{}'",
            args[1]
        ));
    }
    let directory = args
        .first()
        .cloned()
        .unwrap_or_else(|| "blackbox-data".to_string());
    let root = std::path::Path::new(&directory).join("store");
    // The command erases, it does not create: a store that is not there is
    // reported as empty, and nothing is written to the disk.  A path that
    // was typed wrong must not leave a directory behind.
    if !root.exists() {
        println!("the store of {} was empty", root.display());
        return Ok(());
    }
    let store = BlindedStore::open(&root).map_err(|error| error.to_string())?;
    let stats = store.stats().map_err(|error| error.to_string())?;
    let files = stats.blocks + stats.pool_blocks + stats.descriptors + stats.journals;
    store.wipe().map_err(|error| error.to_string())?;
    if files == 0 {
        println!("the store of {} was empty", root.display());
    } else {
        println!(
            "removed {} byte(s) and {} file(s) from {}",
            stats.total_bytes,
            files,
            root.display()
        );
    }
    Ok(())
}

/// Remove the directory of a previous run.
///
/// The removal is reported when it fails: a store that is left behind
/// mixes the numbers of this run with the ones of the last one, and the
/// user would read them as the numbers of this run.
fn remove_previous_run(directory: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_dir_all(directory) {
        Ok(()) => Ok(()),
        // The directory is not there: there is nothing to remove and
        // nothing to report.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "the directory of the last run could not be removed ({}): {error}",
            directory.display()
        )),
    }
}

/// Run the loopback demonstration: search, download, audit.
fn demo(args: &[String]) -> Result<(), String> {
    refuse_arguments("demo", args)?;
    let data_dir = std::env::temp_dir().join("blackbox-demo");
    // The store of the last run is removed: a store that is left behind
    // would mix the numbers of this run with the ones of the last one.
    remove_previous_run(&data_dir)?;
    let config = EngineConfig {
        data_dir: data_dir.to_string_lossy().to_string(),
        privacy: PrivacyLevel::Balanced,
        background_threads: true,
        // A random seed: the blind queries and the reply paths must not be
        // reproducible for an outsider.  A system that cannot give one
        // stops the demonstration instead of running with a seed that
        // everybody knows.
        ..EngineConfig::randomised().map_err(|error| error.to_string())?
    };
    let engine = Engine::new(config).map_err(|error| error.to_string())?;
    println!("== blackbox demo ==");
    println!("node id      : {}", engine.node.identity.node_id);
    println!(
        "private route: {} hops",
        engine
            .node
            .private_route()
            .map(|route| route.hops.len())
            .unwrap_or(0)
    );

    // The immediate source is a relay, but the reply path discloses the
    // sender to the answering shard. This demonstration is simulated.
    println!("\n{DEMO_SEARCH_BANNER}");
    for query in ["ubuntu", "debian", "blackbox"] {
        match engine.search(query) {
            Ok(hits) => {
                for hit in hits {
                    println!(
                        "  '{query}' -> {} ({} bytes) via {}",
                        &hit.magnet[..16],
                        hit.size,
                        hit.source
                    );
                }
            }
            Err(error) => println!("  '{query}' -> {error}"),
        }
    }

    println!("\n-- transfer over a compiled private route --");
    let hits = engine
        .search("blackbox")
        .map_err(|error| error.to_string())?;
    if let Some(hit) = hits.first() {
        let status = engine
            .add_torrent(&hit.magnet_uri)
            .map_err(|error| error.to_string())?;
        println!("  added {} ({} bytes)", status.name, status.size);
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let torrents = engine.list_torrents();
            if let Some(current) = torrents.first() {
                if current.state == blackbox_core::engine::TorrentStateKind::Seeding {
                    break;
                }
            }
        }
        for torrent in engine.list_torrents() {
            println!(
                "  {} -> {}/{} chunks ({:?})",
                torrent.name, torrent.completed, torrent.chunk_count, torrent.state
            );
        }
    }

    println!("\n-- forensic audit of the blinded store --");
    let diagnostics = engine.diagnostics();
    println!("  {}", diagnostics.audit.summary);
    println!(
        "  {} blinded blocks, {} pool blocks, {} bytes on disk",
        diagnostics.store.blocks, diagnostics.store.pool_blocks, diagnostics.store.total_bytes
    );
    engine.shutdown();
    Ok(())
}

/// Measure the throughput of a transfer.
///
/// The measurement runs inside the simulator of the engine: no socket is
/// opened, so the numbers describe the protocol and not the machine.  The
/// privacy level is `fast`, so the numbers describe the protocol and
/// not the traffic analysis defence: the frames are not padded and the
/// sender does not wait.
///
/// The traffic moves a little from run to run: the seed of the run draws
/// the private route, and a route with more hops costs more onion layers
/// and more bytes on the wire.  The overhead stays far below the bound of
/// eight that the regression of the engine checks.
fn bench(args: &[String]) -> Result<(), String> {
    refuse_arguments("bench", args)?;
    let data_dir = std::env::temp_dir().join("blackbox-bench");
    // The store of the last run is removed: a store that is left behind
    // would mix the numbers of this run with the ones of the last one.
    remove_previous_run(&data_dir)?;
    let config = EngineConfig {
        data_dir: data_dir.to_string_lossy().to_string(),
        privacy: PrivacyLevel::Fast,
        background_threads: true,
        ..EngineConfig::randomised().map_err(|error| error.to_string())?
    };
    let engine = Engine::new(config).map_err(|error| error.to_string())?;
    let hits = engine
        .search("blackbox")
        .map_err(|error| error.to_string())?;
    let hit = hits
        .first()
        .ok_or_else(|| "the demo catalogue is empty".to_string())?;
    let status = engine
        .add_torrent(&hit.magnet_uri)
        .map_err(|error| error.to_string())?;

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_secs(120);
    let mut completed = 0u64;
    loop {
        if let Some(current) = engine.list_torrents().first() {
            completed = current.completed;
            if current.state == blackbox_core::engine::TorrentStateKind::Seeding {
                break;
            }
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let elapsed = started.elapsed();

    let traffic = engine.overlay_stats();
    engine.shutdown();
    let overhead = if status.size > 0 {
        traffic.bytes as f64 / status.size as f64
    } else {
        0.0
    };
    println!("== blackbox benchmark ==");
    println!(
        "  content           : {} bytes in {} chunks",
        status.size, status.chunk_count
    );
    println!("  chunks stored     : {completed}");
    println!("  messages sent     : {}", traffic.messages);
    println!("  packets sent      : {}", traffic.packets);
    println!("  packets relayed   : {}", traffic.relayed);
    println!(
        "  packets on the wire: {}",
        traffic.packets + traffic.relayed
    );
    println!("  onion layers      : {}", traffic.layers);
    println!("  bytes on the wire : {}", traffic.bytes);
    println!("  wire overhead     : {overhead:.3} of the payload");
    println!("  wall clock        : {:.3} s", elapsed.as_secs_f64());
    if completed < status.chunk_count {
        return Err("the transfer did not finish".into());
    }
    // The answer of a batch of chunks travels twice - over the private
    // route and over the reply path - so the payload is copied twice and
    // the overhead is above two.  The JSON document of the first protocol
    // version would spend five to seven bytes of the wire for every byte
    // of the content.
    const EXPECTED_OVERHEAD: f64 = 8.0;
    if overhead > EXPECTED_OVERHEAD {
        println!(
            "  warning           : the overhead is above {EXPECTED_OVERHEAD}, the wire format regressed"
        );
    }
    Ok(())
}

/// Run the adversarial QA scenarios.
fn selftest(args: &[String]) -> Result<(), String> {
    refuse_arguments("selftest", args)?;
    let report = sim::run_self_test();
    println!("== adversarial self test ==");
    for scenario in &report.scenarios {
        println!(
            "  [{}] {:<32} {}",
            if scenario.passed { "PASS" } else { "FAIL" },
            scenario.id,
            scenario.summary
        );
    }
    println!(
        "\nresult: {}",
        if report.passed {
            "all invariants hold"
        } else {
            "at least one invariant was violated"
        }
    );
    if report.passed {
        Ok(())
    } else {
        Err("the self test failed".into())
    }
}

/// Read the arguments of the search command.
///
/// The split PIR needs the addresses of at least two shards and the keyword
/// to look for. Direct TCP search requires explicit consent to IP exposure;
/// argument parsing itself does not resolve names or contact any shard.
/// An argument that is not understood is named instead of being ignored.
fn parse_search_args(args: &[String]) -> Result<(Vec<String>, String), String> {
    let mut shards: Vec<String> = Vec::new();
    let mut query = None;
    let mut allow_direct_ip_exposure = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--allow-direct-ip-exposure" => {
                if allow_direct_ip_exposure {
                    return Err("--allow-direct-ip-exposure must be specified only once".into());
                }
                allow_direct_ip_exposure = true;
            }
            "--shard" => {
                index += 1;
                // A shard without an address is a mistake of the caller: it
                // is named instead of being turned into an empty address
                // that fails later with a cryptic reason.
                let address = args.get(index).ok_or_else(|| {
                    "--shard needs the address of a shard (host:port)".to_string()
                })?;
                if address.trim().is_empty() || address.starts_with("--") {
                    return Err("--shard needs the address of a shard (host:port)".to_string());
                }
                shards.push(address.clone());
            }
            // An argument that is not understood is a mistake of the caller:
            // it is named instead of being taken for the keyword.
            other if other.starts_with("--") => {
                return Err(format!(
                    "unknown argument '{other}' (the search takes --allow-direct-ip-exposure, --shard host:port and a keyword)"
                ));
            }
            other => {
                // Only one keyword is searched for: a second one would
                // replace the first in silence.
                if query.is_some() {
                    return Err("only one keyword can be searched for".into());
                }
                query = Some(other.to_string());
            }
        }
        index += 1;
    }
    if shards.len() < 2 {
        return Err("the split PIR needs at least two shards (--shard host:port)".into());
    }
    let query = query.ok_or_else(|| "a search query is required".to_string())?;
    if !allow_direct_ip_exposure {
        return Err("direct TCP search exposes your source IP address to shards it reaches and may resolve hostnames locally; no network connection was attempted. To proceed, pass --allow-direct-ip-exposure".into());
    }
    Ok((shards, query))
}

/// Query a split PIR index.
fn search(args: &[String]) -> Result<(), String> {
    let (shards, query) = parse_search_args(args)?;
    // DiscoveryClient::new may contact the shards. Warn before constructing
    // it or resolving any shard hostnames, not after the first connection.
    eprintln!("{DIRECT_SEARCH_WARNING}");
    let backends: Vec<std::sync::Arc<dyn PirBackend>> = shards
        .iter()
        .map(|address| {
            std::sync::Arc::new(
                blackbox_core::discovery::TcpShard::new_allowing_direct_ip_exposure(address.clone()),
            )
                as std::sync::Arc<dyn PirBackend>
        })
        .collect();
    // The seed of the blind queries must not be predictable: a fixed seed
    // would let an operator recognise a query and link it to the ones
    // before it.  A system that cannot draw one is told so instead of
    // searching with a seed that everybody knows.
    let mut seed = [0u8; 32];
    blackbox_core::crypto::fill_random(&mut seed)
        .map_err(|error| format!("the search needs a random seed: {error}"))?;
    let client = DiscoveryClient::new(DiscoveryMode::SplitPir, backends, seed)
        .map_err(|error| error.to_string())?;
    match client.resolve_keyword(&query) {
        Ok(slot) => {
            println!("content id : {}", hex_encode(&slot.magnet));
            println!("descriptor : {}", hex_encode(&slot.descriptor_id));
            println!("size       : {} bytes", slot.size);
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Read the arguments of the index command.
///
/// The shard listens on a port of the loopback interface.  A port that is
/// not a number is a mistake of the caller, and it is named instead of
/// being turned into the default port.
fn parse_index_args(args: &[String]) -> Result<u16, String> {
    let mut port = 9000u16;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--port" {
            index += 1;
            let value = args
                .get(index)
                .ok_or_else(|| "--port needs a port number".to_string())?;
            port = value
                .parse()
                .map_err(|_| format!("--port needs a port number, not '{value}'"))?;
        } else {
            // An argument that is not understood is a mistake of the caller:
            // it is named instead of being ignored.  A caller who typed
            // `--prot 9100` would otherwise get the default port and think
            // that the shard listens on the port it asked for.
            return Err(format!(
                "unknown argument '{}' (the index shard takes --port <number>)",
                args[index]
            ));
        }
        index += 1;
    }
    Ok(port)
}

/// Run an index shard that speaks the shard protocol over TCP.
fn index_server(args: &[String]) -> Result<(), String> {
    let port = parse_index_args(args)?;
    let db = demo_shard_db();
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|error| error.to_string())?;
    // The port that is announced is the port that is really open: a client
    // that asked for the port zero got a free one from the system, and
    // the address of the shard is what it needs to know.
    let address = listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    println!(
        "index shard listening on {address} with {} slots",
        db.slot_count()
    );
    // The number of the connections that are served at the same time is
    // bounded: every connection costs a thread, and a client that opens
    // thousands of them must not be able to exhaust the process.
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let served = connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if served >= MAX_SHARD_CONNECTIONS {
            // The bound is reached: the connection is closed without an
            // answer.
            connections.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            continue;
        }
        let db = db.clone();
        let connections = connections.clone();
        std::thread::spawn(move || {
            let _ = handle_shard_client(stream, db);
            connections.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
    Ok(())
}

fn handle_shard_client(mut stream: TcpStream, db: std::sync::Arc<ShardDb>) -> std::io::Result<()> {
    // A client that stalls must not hold a thread of the shard forever.
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let mut header = [0u8; 9];
    stream.read_exact(&mut header)?;
    if &header[0..4] != blackbox_core::discovery::SHARD_MAGIC {
        return Ok(());
    }
    let opcode = header[4];
    let len = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;
    // The length comes from the network, it must never be trusted: a client
    // that announces four gigabytes would empty the memory of the shard.
    if len > MAX_SHARD_REQUEST {
        return Ok(());
    }
    // The body is read in pieces instead of being reserved: a client that
    // announces sixteen megabytes and sends nine bytes must not make the
    // shard hold sixteen megabytes of memory.
    let payload = blackbox_core::discovery::read_framed_body(&mut stream, len)?;
    let body = match opcode {
        OP_SLOT_COUNT => (db.slot_count() as u32).to_le_bytes().to_vec(),
        OP_BLIND_SLOT_QUERY => db.answer(&payload).unwrap_or_default(),
        // The commitment of the slot vector: it lets a client see that the
        // shards hold the same index before it asks for anything.
        OP_SLOT_COMMITMENT => db.slot_digest().to_vec(),
        // The public parameters of the keyword directory: the number of
        // buckets, the capacity of a bucket and the number of keywords.
        // They say nothing about the keywords themselves.
        OP_INDEX_PARAMETERS => {
            let mut body = Vec::with_capacity(12);
            body.extend_from_slice(&(db.bucket_count() as u32).to_le_bytes());
            body.extend_from_slice(&(db.bucket_capacity() as u32).to_le_bytes());
            body.extend_from_slice(&(db.keyword_count() as u32).to_le_bytes());
            body
        }
        // The commitment of the keyword directory: it lets a client see
        // that the shards hold the same directory before it asks for
        // anything, and it hands out no keyword.
        OP_DIRECTORY_COMMITMENT => db.directory_digest().to_vec(),
        // The blind query of the keyword directory: the answer is the
        // block of one bucket and nothing else.
        OP_BLIND_KEYWORD_QUERY => db.answer_buckets(&payload).unwrap_or_default(),
        // The operations 0x03 and 0x04 of the first version of the
        // protocol handed out the keyword directory and the slot of a
        // keyword hash.  They are gone: the catalogue of a private
        // overlay is not handed out, and a single operator does not learn
        // the hash of the keyword that is searched for.
        0x03 | 0x04 => Vec::new(),
        _ => Vec::new(),
    };
    let mut response = Vec::with_capacity(9 + body.len());
    response.extend_from_slice(b"WPIR");
    response.push(opcode);
    response.extend_from_slice(&(body.len() as u32).to_le_bytes());
    response.extend_from_slice(&body);
    stream.write_all(&response)?;
    stream.flush()
}

fn demo_shard_db() -> std::sync::Arc<ShardDb> {
    let entries = [
        ("ubuntu-24.04-desktop.iso", "Ubuntu 24.04 LTS Desktop Image"),
        ("debian-12-netinst.iso", "Debian 12 Netboot Installer"),
        ("blackbox-demo-archive.bin", "BlackBox Demonstration Archive"),
    ];
    let mut slots: Vec<IndexSlot> = Vec::new();
    let mut keywords: HashMap<String, u32> = HashMap::new();
    for (index, (file_name, title)) in entries.iter().enumerate() {
        let digest = blackbox_core::crypto::sha3_512(file_name.as_bytes());
        let mut magnet = [0u8; blackbox_core::torrent::CONTENT_ID_LEN];
        magnet.copy_from_slice(&digest);
        let mut descriptor_id = [0u8; 16];
        descriptor_id.copy_from_slice(&digest[..16]);
        slots.push(IndexSlot::new(
            magnet,
            descriptor_id,
            blackbox_core::transport::NodeId::from_public_key(&[index as u8; 32]),
            [index as u8; 32],
            1024 * 1024 * (index as u64 + 1),
            0,
        ));
        // The catalogue of the shard is indexed the way the catalogue of
        // the engine is indexed: the title, every word of the title and
        // the name of the file.  A shard that indexes the title alone
        // would not answer for the keyword that the user typed, and the
        // example of the documentation would not work.
        keywords.insert(
            blackbox_core::discovery::normalise_keyword(title),
            index as u32,
        );
        for token in title.split_whitespace() {
            keywords
                .entry(blackbox_core::discovery::normalise_keyword(token))
                .or_insert(index as u32);
        }
        keywords.insert(
            blackbox_core::discovery::normalise_keyword(file_name),
            index as u32,
        );
    }
    std::sync::Arc::new(ShardDb::build(slots, &keywords))
}

fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    /// Ask a shard for a keyword the way the client does: with a blind
    /// query over the buckets of the keyword directory.
    ///
    /// The test asks for the block of a single bucket, so the scalars of
    /// every other bucket are zero.  A client does not do that: it sends
    /// the same random vector to the two shards and flips the scalar of
    /// the bucket it wants in one of them.
    fn blind_lookup(db: &ShardDb, word: &str) -> Option<u32> {
        let hash = blackbox_core::discovery::keyword_hash(word);
        let bucket = blackbox_core::discovery::bucket_of(&hash, db.bucket_count());
        let mut scalars = vec![0u8; db.bucket_count()];
        scalars[bucket] = 1;
        let answer = db.answer_buckets(&scalars).ok()?;
        for entry in 0..db.bucket_capacity() {
            let start = entry * blackbox_core::discovery::KEYWORD_ENTRY_LEN;
            let mut candidate = [0u8; blackbox_core::discovery::KEYWORD_HASH_LEN];
            candidate.copy_from_slice(
                &answer[start..start + blackbox_core::discovery::KEYWORD_HASH_LEN],
            );
            if candidate == hash {
                let position = start + blackbox_core::discovery::KEYWORD_HASH_LEN;
                return Some(u32::from_le_bytes([
                    answer[position],
                    answer[position + 1],
                    answer[position + 2],
                    answer[position + 3],
                ]));
            }
        }
        None
    }

    #[test]
    fn the_catalogue_of_the_shard_answers_for_the_keywords_of_the_demo() {
        // The shard of the demonstration indexes the title, the words of
        // the title and the name of the file, like the catalogue of the
        // engine does.  A shard that indexes the title alone does not
        // answer for the keyword that the user typed, and the example of
        // the documentation would not work.
        let db = demo_shard_db();
        for word in [
            "ubuntu",
            "Ubuntu 24.04 LTS Desktop Image",
            "ubuntu-24.04-desktop.iso",
            "debian",
            "blackbox",
        ] {
            assert!(
                blind_lookup(&db, word).is_some(),
                "the shard does not answer for '{word}'"
            );
        }
    }

    #[test]
    fn the_shard_does_not_hand_out_the_catalogue_of_the_overlay() {
        // The operations 0x03 and 0x04 of the first version of the
        // protocol handed out the keyword directory and the slot of a
        // keyword hash.  The catalogue of a private overlay is not handed
        // out, and a client that asks for it gets nothing at all.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the listener binds");
        let address = listener.local_addr().expect("the address is known");
        let db = demo_shard_db();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let stream = stream.expect("a client connects");
                let _ = handle_shard_client(stream, db.clone());
            }
        });
        for opcode in [0x03u8, 0x04u8] {
            let mut stream = TcpStream::connect(address).expect("the client connects");
            let mut header = Vec::new();
            header.extend_from_slice(blackbox_core::discovery::SHARD_MAGIC);
            header.push(opcode);
            header.extend_from_slice(&0u32.to_le_bytes());
            stream.write_all(&header).expect("the header is sent");
            stream.flush().expect("the header is flushed");
            let mut response = [0u8; 9];
            stream.read_exact(&mut response).expect("the answer arrives");
            let len =
                u32::from_le_bytes([response[5], response[6], response[7], response[8]]) as usize;
            assert!(
                len == 0,
                "the shard answered the operation 0x{opcode:02x} with {len} bytes"
            );
        }
        server.join().expect("the server finishes");
    }

    #[test]
    fn privacy_messages_distinguish_direct_and_overlay_search() {
        assert!(DIRECT_SEARCH_WARNING.contains("direct TCP"));
        assert!(DIRECT_SEARCH_WARNING.contains("source IP address"));
        assert!(DEMO_SEARCH_BANNER.contains("reply box"));
        assert!(DEMO_SEARCH_BANNER.contains("reply path reveals"));
        assert!(DEMO_SEARCH_BANNER.contains("identity and address"));
    }

    #[test]
    fn the_shards_and_the_query_are_read() {
        let (shards, query) = parse_search_args(&args(&[
            "--allow-direct-ip-exposure",
            "--shard",
            "127.0.0.1:9000",
            "--shard",
            "127.0.0.1:9001",
            "ubuntu",
        ]))
        .expect("the arguments are read");
        assert_eq!(shards, vec!["127.0.0.1:9000", "127.0.0.1:9001"]);
        assert_eq!(query, "ubuntu");
    }

    #[test]
    fn direct_search_requires_explicit_unambiguous_consent() {
        let error = parse_search_args(&args(&[
            "--shard", "a:1", "--shard", "b:2", "ubuntu",
        ]))
        .expect_err("direct search requires consent");
        assert!(error.contains("--allow-direct-ip-exposure"));
        assert!(error.contains("source IP address"));
        let (shards, query) = parse_search_args(&args(&[
            "--shard", "a:1", "--shard", "b:2", "ubuntu", "--allow-direct-ip-exposure",
        ]))
        .expect("consent is accepted after the query as well");
        assert_eq!(shards.len(), 2);
        assert_eq!(query, "ubuntu");

        let error = parse_search_args(&args(&[
            "--shard", "--allow-direct-ip-exposure", "--shard", "b:2", "ubuntu",
        ]))
        .expect_err("a flag is not a shard address");
        assert!(error.contains("--shard"));

        let error = parse_search_args(&args(&[
            "--allow-direct-ip-exposure", "--allow-direct-ip-exposure",
            "--shard", "a:1", "--shard", "b:2", "ubuntu",
        ]))
        .expect_err("duplicate consent flags are refused");
        assert!(error.contains("only once"));
    }

    #[test]
    fn a_shard_without_an_address_is_refused() {
        // The mistake is named instead of being turned into an empty
        // address that fails later with a cryptic reason.
        let error = parse_search_args(&args(&["--shard", "a:1", "--shard"]))
            .expect_err("the shard has no address");
        assert!(error.contains("--shard"), "unexpected error: {error}");
        let error = parse_search_args(&args(&["--shard", "a:1", "--shard", "  "]))
            .expect_err("the address of the shard is empty");
        assert!(error.contains("--shard"), "unexpected error: {error}");
    }

    #[test]
    fn a_search_needs_two_shards_and_a_query() {
        // The split PIR is only private with two independent operators, and
        // a search without a keyword has nothing to look for.
        let error = parse_search_args(&args(&["--shard", "a:1", "ubuntu"]))
            .expect_err("one shard is not enough");
        assert!(error.contains("two shards"), "unexpected error: {error}");
        let error = parse_search_args(&args(&["--shard", "a:1", "--shard", "b:2"]))
            .expect_err("the query is missing");
        assert!(error.contains("query"), "unexpected error: {error}");
    }

    #[test]
    fn the_wipe_of_a_store_that_is_not_there_creates_nothing() {
        // The command erases, it does not create: a path that was typed
        // wrong must not leave a directory behind.
        let directory = std::env::temp_dir().join("blackbox-node-wipe-missing");
        let _ = std::fs::remove_dir_all(&directory);
        wipe(&[directory.to_string_lossy().to_string()]).expect("the wipe of an empty store works");
        assert!(
            !directory.exists(),
            "the wipe must not create the store it erases"
        );
        // A second directory is named instead of being ignored: the caller
        // would erase the first one and believe that both of them are
        // gone.
        let error = wipe(&[
            directory.to_string_lossy().to_string(),
            "/tmp/blackbox-node-wipe-second".to_string(),
        ])
        .expect_err("the wipe takes one directory");
        assert!(error.contains("one directory"), "unexpected error: {error}");
    }

    #[test]
    fn the_directory_of_the_last_run_is_removed() {
        // The store of the last run is removed before a demonstration or a
        // measurement: a store that is left behind would mix the numbers
        // of this run with the ones of the last one.
        let directory = std::env::temp_dir().join("blackbox-node-previous-run");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the directory is created");
        std::fs::write(directory.join("leftover"), b"the store of the last run")
            .expect("the file is written");
        remove_previous_run(&directory).expect("the directory is removed");
        assert!(
            !directory.exists(),
            "the store of the last run must not be there any more"
        );
        // A directory that is not there is not an error: there is nothing
        // to remove and nothing to report.
        remove_previous_run(&directory).expect("there is nothing to remove");
    }

    #[test]
    fn the_port_of_the_index_shard_is_read() {
        // The port that the shard listens on is the port that the caller
        // asked for, and a port that is not a number is named instead of
        // being turned into the default port.
        assert_eq!(
            parse_index_args(&args(&["--port", "9100"])).expect("the port is read"),
            9100
        );
        assert_eq!(
            parse_index_args(&args(&[])).expect("the default port is used"),
            9000
        );
        let error = parse_index_args(&args(&["--port", "not-a-port"]))
            .expect_err("the port is not a number");
        assert!(error.contains("--port"), "unexpected error: {error}");
        let error = parse_index_args(&args(&["--port"])).expect_err("the port is missing");
        assert!(error.contains("--port"), "unexpected error: {error}");
        // A port that does not fit into the port of a socket is refused as
        // well, and not silently turned into the default port.
        let error = parse_index_args(&args(&["--port", "70000"])).expect_err("the port is too big");
        assert!(error.contains("--port"), "unexpected error: {error}");
        // An argument that is not understood is named instead of being
        // ignored: a caller who typed `--prot 9100` would otherwise get the
        // default port and believe that the shard listens on the port it
        // asked for.
        let error = parse_index_args(&args(&["--prot", "9100"])).expect_err("the argument is not known");
        assert!(error.contains("--prot"), "unexpected error: {error}");
    }

    #[test]
    fn the_arguments_of_the_search_are_read() {
        // The search takes the addresses of the shards and one keyword.
        // An argument that is not understood is a mistake of the caller:
        // it is named instead of being taken for the keyword.
        let (shards, query) = parse_search_args(&args(&[
            "--allow-direct-ip-exposure",
            "--shard",
            "127.0.0.1:9000",
            "--shard",
            "127.0.0.1:9001",
            "ubuntu",
        ]))
        .expect("the arguments are read");
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0], "127.0.0.1:9000");
        assert_eq!(query, "ubuntu");

        // A shard without an address is named.
        let error = parse_search_args(&args(&["--shard"]))
            .expect_err("the address of the shard is missing");
        assert!(error.contains("--shard"), "unexpected error: {error}");

        // An unknown argument is named instead of being taken for the
        // keyword: a keyword that the caller did not write would be
        // searched for.
        let error = parse_search_args(&args(&[
            "--shard",
            "127.0.0.1:9000",
            "--shard",
            "127.0.0.1:9001",
            "--keyword",
            "ubuntu",
        ]))
        .expect_err("the argument is not understood");
        assert!(error.contains("--keyword"), "unexpected error: {error}");

        // Two keywords are refused: the second one would replace the first
        // in silence.
        let error = parse_search_args(&args(&[
            "--shard",
            "127.0.0.1:9000",
            "--shard",
            "127.0.0.1:9001",
            "ubuntu",
            "debian",
        ]))
        .expect_err("only one keyword is searched for");
        assert!(error.contains("keyword"), "unexpected error: {error}");

        // The split PIR needs two shards.
        let error =
            parse_search_args(&args(&["--shard", "127.0.0.1:9000", "ubuntu"]))
                .expect_err("one shard is not enough");
        assert!(error.contains("shards"), "unexpected error: {error}");
    }

    #[test]
    fn the_commands_that_take_no_argument_say_so() {
        // A command that ignores an argument that was typed runs something
        // that the caller did not ask for, and the caller has no way of
        // knowing that the argument was dropped.  The argument is named
        // instead.
        for command in ["demo", "bench", "selftest", "panic-probe", "info"] {
            let error = refuse_arguments(command, &args(&["--whatever"]))
                .expect_err("the argument is not understood");
            assert!(
                error.contains("--whatever"),
                "unexpected error of {command}: {error}"
            );
            // A command without an argument is fine.
            assert!(refuse_arguments(command, &[]).is_ok());
        }
    }
}

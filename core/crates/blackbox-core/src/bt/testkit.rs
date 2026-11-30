//! The tools that the tests of the standard protocol share.
//!
//! The tests of the standard protocol walk the way that a user walks:
//! a tracker names the peers, the peers talk to each other, and the
//! pieces change hands.  The tracker of this module is a real HTTP
//! server that collects the peers that announce themselves, so that the
//! tests do not have to believe their own wish.

#![cfg(test)]

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// A tracker that collects the peers that announce themselves.
///
/// The tracker is a real HTTP server: the client asks it with a
/// request and it answers with the peers that announced themselves.
/// The test therefore walks the whole way that a user walks: the
/// tracker names the peer, the client connects to it, and the pieces
/// change hands.
pub struct Tracker {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    /// The events that the clients announced.
    ///
    /// The tracker remembers the events of the clients: a test that
    /// wants to know that the client told the tracker that it is gone
    /// looks at them.
    events: Arc<Mutex<Vec<String>>>,
    /// The number of the announcements that the tracker received.
    announcements: Arc<Mutex<u64>>,
    /// The identifiers that the clients sent back.
    ///
    /// The tracker gives an identifier with its answer, and the client
    /// sends it back with the next announcement: the tracker uses it
    /// to know that the client that comes back is the client that was
    /// there before.
    tracker_ids: Arc<Mutex<Vec<String>>>,
    /// The numbers of the bytes that the clients still need.
    ///
    /// The tracker uses the number to know whether the client is a seed
    /// or a leecher: a client that needs nothing is a seed.
    lefts: Arc<Mutex<Vec<u64>>>,
    /// The number of the seconds that the tracker asks the client to
    /// wait.
    interval: u64,
    /// The flag that says that a request arrived.
    requested: Arc<std::sync::atomic::AtomicBool>,
    /// The flag that releases a tracker that hangs.
    release: Arc<std::sync::atomic::AtomicBool>,
    /// The smallest number of the seconds between two announcements.
    min_interval: Option<u64>,
    /// The identifier that the tracker gives to the clients.
    tracker_id: Option<String>,
}

/// The behaviour of a tracker of the tests.
///
/// The tracker of the tests can refuse the clients, can hang, can warn
/// them, can say how often the client has to come back and can say how
/// often the client must not come back.  The behaviour is written in
/// one place so that every tracker of the tests is built the same way.
struct Behaviour {
    /// The number of the seconds that the tracker asks the clients to
    /// wait.
    interval: u64,
    /// Whether the tracker answers with an error instead of with peers.
    refuse: bool,
    /// Whether the tracker keeps the connection open without answering.
    hang: bool,
    /// The warning that the tracker gives to the clients.
    warning: Option<String>,
    /// The number of the peers that have the whole content.
    complete: u64,
    /// The number of the peers that have a part of the content.
    incomplete: u64,
    /// The smallest number of the seconds between two announcements.
    min_interval: Option<u64>,
    /// The identifier that the tracker gives to the clients.
    tracker_id: Option<String>,
}

impl Behaviour {
    /// The behaviour of a tracker that works the way the trackers of the
    /// network work.
    fn ordinary(interval: u64) -> Behaviour {
        Behaviour {
            interval,
            refuse: false,
            hang: false,
            warning: None,
            complete: 0,
            incomplete: 0,
            min_interval: None,
            tracker_id: None,
        }
    }
}

impl Tracker {
    /// Start a tracker on a port of the local host.
    ///
    /// The tracker asks the clients to come back after the half of an
    /// hour, which is what the trackers of the network do.
    pub fn start() -> Tracker {
        Tracker::start_with_interval(1800)
    }

    /// Start a tracker that asks the clients to come back after the
    /// given number of seconds.
    pub fn start_with_interval(interval: u64) -> Tracker {
        Tracker::start_inner(Behaviour::ordinary(interval))
    }

    /// Start a tracker that says how often the client must not come
    /// back.
    ///
    /// The tracker says how often the client has to come back, and it
    /// may say how often the client must **not** come back: a client
    /// that comes back too often is a client that the tracker refuses.
    pub fn with_min_interval(interval: u64, min_interval: u64) -> Tracker {
        let mut behaviour = Behaviour::ordinary(interval);
        behaviour.min_interval = Some(min_interval);
        Tracker::start_inner(behaviour)
    }

    /// Start a tracker that gives an identifier to the clients.
    ///
    /// The identifier is sent back with the next announcement: the
    /// tracker uses it to know that the client that comes back is the
    /// client that was there before.
    pub fn with_tracker_id(identifier: &str) -> Tracker {
        let mut behaviour = Behaviour::ordinary(1800);
        behaviour.tracker_id = Some(identifier.to_string());
        Tracker::start_inner(behaviour)
    }

    /// Start a tracker that refuses every client.
    ///
    /// The tracker answers with an error instead of with peers: a test
    /// that wants to know that the client fails over to the next tier
    /// of the trackers puts one of these in the first tier.
    pub fn refusing() -> Tracker {
        let mut behaviour = Behaviour::ordinary(1800);
        behaviour.refuse = true;
        Tracker::start_inner(behaviour)
    }

    /// Start a tracker that never answers.
    ///
    /// The tracker reads the request of the client and keeps the
    /// connection open without answering it: a test that wants to know
    /// that a slow tracker does not hold the rest of the client back
    /// uses one of these.
    pub fn hanging() -> Tracker {
        let mut behaviour = Behaviour::ordinary(1800);
        behaviour.hang = true;
        Tracker::start_inner(behaviour)
    }

    /// Start a tracker that warns the clients and names the size of the
    /// swarm.
    ///
    /// The warning of a tracker is the only reason that the user gets
    /// when the tracker is not happy with the client, and the size of
    /// the swarm is what the tracker knows about it.
    pub fn warning(message: &str, seeders: u64, leechers: u64) -> Tracker {
        let mut behaviour = Behaviour::ordinary(1800);
        behaviour.warning = Some(message.to_string());
        behaviour.complete = seeders;
        behaviour.incomplete = leechers;
        Tracker::start_inner(behaviour)
    }

    /// Start the tracker with the given behaviour.
    fn start_inner(behaviour: Behaviour) -> Tracker {
        let Behaviour {
            interval,
            refuse,
            hang,
            warning,
            complete,
            incomplete,
            min_interval,
            tracker_id,
        } = behaviour;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = std::sync::Arc::clone(&stop);
        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let announcements: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
        let tracker_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let lefts: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let requested: Arc<std::sync::atomic::AtomicBool> =
            Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release: Arc<std::sync::atomic::AtomicBool> =
            Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_events = Arc::clone(&events);
        let thread_announcements = Arc::clone(&announcements);
        let thread_tracker_ids = Arc::clone(&tracker_ids);
        let thread_lefts = Arc::clone(&lefts);
        let thread_complete = complete;
        let thread_incomplete = incomplete;
        let thread_requested = Arc::clone(&requested);
        let thread_release = Arc::clone(&release);
        let thread_warning = warning;
        let thread_min_interval = min_interval;
        // The identifier is a text: the thread that answers and the
        // tracker that the test holds keep one each.
        let thread_tracker_id = tracker_id.clone();
        let handle = std::thread::spawn(move || {
            // The peers that announced themselves, by their address.
            let mut peers: Vec<[u8; 6]> = Vec::new();
            while !thread_stop.load(std::sync::atomic::Ordering::Relaxed) {
                let accepted = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    Err(_) => break,
                };
                let (mut stream, _) = accepted;
                // The socket that the listener takes over waits like
                // every other socket: the listener does not wait, and
                // the socket that it hands over does not have to wait
                // either.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                // The request of the client is read until the end of
                // its header.
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while request.len() < 8192 {
                    match stream.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => {
                            request.extend_from_slice(&buffer[..count]);
                            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&request).to_string();
                let peer = peer_of_the_request(&text);
                if let Some(peer) = peer {
                    if !peers.contains(&peer) {
                        peers.push(peer);
                    }
                }
                // The tracker remembers what the client told it.
                if let Ok(mut events) = thread_events.lock() {
                    events.push(event_of_the_request(&text));
                }
                // The identifier that the client sends back: the
                // tracker gave it with the answer of the last
                // announcement.
                if let Some(id) = tracker_id_of_the_request(&text) {
                    if let Ok(mut ids) = thread_tracker_ids.lock() {
                        ids.push(id);
                    }
                }
                // The number of the bytes that the client still needs.
                if let Some(left) = left_of_the_request(&text) {
                    if let Ok(mut numbers) = thread_lefts.lock() {
                        numbers.push(left);
                    }
                }
                if let Ok(mut count) = thread_announcements.lock() {
                    *count += 1;
                }
                if hang {
                    // The tracker keeps the connection open without
                    // answering it: the client waits for the answer
                    // until its own timeout.
                    thread_requested.store(true, std::sync::atomic::Ordering::Relaxed);
                    while !thread_release.load(std::sync::atomic::Ordering::Relaxed) {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    continue;
                }
                if refuse {
                    // The tracker refuses the client: the answer is an
                    // error and not a list of peers.
                    let answer =
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec();
                    let _ = stream.write_all(&answer);
                    continue;
                }
                // The answer names every peer but the one that asked.
                let others: Vec<[u8; 6]> = peers
                    .iter()
                    .copied()
                    .filter(|known| Some(*known) != peer)
                    .collect();
                // The keys of the dictionary of the answer are written
                // in the order of their bytes: the format asks for it.
                let mut body = Vec::new();
                body.push(b'd');
                // The size of the swarm: the number of the peers that
                // have the whole content and the number of the peers
                // that have a part of it.
                if thread_complete > 0 {
                    body.extend_from_slice(
                        format!("8:completei{thread_complete}e").as_bytes(),
                    );
                }
                if thread_incomplete > 0 {
                    body.extend_from_slice(
                        format!("10:incompletei{thread_incomplete}e").as_bytes(),
                    );
                }
                body.extend_from_slice(format!("8:intervali{interval}e").as_bytes());
                // The smallest number of the seconds between two
                // announcements: the tracker says how often the client
                // must not come back.
                if let Some(minimum) = thread_min_interval {
                    body.extend_from_slice(
                        format!("12:min intervali{minimum}e").as_bytes(),
                    );
                }
                body.extend_from_slice(format!("5:peers{}:", others.len() * 6).as_bytes());
                for known in &others {
                    body.extend_from_slice(known);
                }
                // The identifier that the tracker gives to the client:
                // the client sends it back with the next announcement.
                if let Some(identifier) = &thread_tracker_id {
                    body.extend_from_slice(
                        format!("10:tracker id{}:", identifier.len()).as_bytes(),
                    );
                    body.extend_from_slice(identifier.as_bytes());
                }
                // The warning of the tracker: the client has to show it
                // to the user.
                if let Some(warning) = &thread_warning {
                    body.extend_from_slice(
                        format!("15:warning message{}:", warning.len()).as_bytes(),
                    );
                    body.extend_from_slice(warning.as_bytes());
                }
                body.push(b'e');
                let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: ".to_vec();
                answer.extend_from_slice(body.len().to_string().as_bytes());
                answer.extend_from_slice(b"\r\n\r\n");
                answer.extend_from_slice(&body);
                let _ = stream.write_all(&answer);
            }
        });
        Tracker {
            port,
            stop,
            handle: Some(handle),
            events,
            announcements,
            tracker_ids,
            lefts,
            interval,
            requested,
            release,
            min_interval,
            tracker_id,
        }
    }

    /// The address of the tracker.
    pub fn announce(&self) -> String {
        format!("http://127.0.0.1:{}/announce", self.port)
    }

    /// The number of the seconds that the tracker asks the clients to
    /// wait.
    pub fn interval(&self) -> u64 {
        self.interval
    }

    /// The events that the clients announced.
    pub fn events(&self) -> Vec<String> {
        self.events.lock().map(|events| events.clone()).unwrap_or_default()
    }

    /// The number of the announcements that the tracker received.
    pub fn announcements(&self) -> u64 {
        match self.announcements.lock() {
            Ok(count) => *count,
            Err(_) => 0,
        }
    }

    /// The identifiers that the clients sent back.
    ///
    /// The first announcement carries no identifier: the client does
    /// not know it before the tracker gives it.
    pub fn tracker_ids(&self) -> Vec<String> {
        self.tracker_ids
            .lock()
            .map(|ids| ids.clone())
            .unwrap_or_default()
    }

    /// The numbers of the bytes that the clients still need.
    pub fn lefts(&self) -> Vec<u64> {
        self.lefts
            .lock()
            .map(|numbers| numbers.clone())
            .unwrap_or_default()
    }

    /// The smallest number of the seconds between two announcements.
    ///
    /// The tracker says how often the client must not come back: a
    /// client that comes back too often is a client that the tracker
    /// refuses.
    pub fn min_interval(&self) -> Option<u64> {
        self.min_interval
    }

    /// The identifier that the tracker gives to the clients.
    pub fn tracker_id(&self) -> Option<String> {
        self.tracker_id.clone()
    }

    /// Wait for the request of a client.
    ///
    /// The wait gives up after the given time: a tracker that hangs
    /// tells the test that the client asked it.
    pub fn wait_for_a_request(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.requested.load(std::sync::atomic::Ordering::Relaxed) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    }

    /// Let a tracker that hangs close the connection.
    ///
    /// The client reads the end of the connection and carries on.
    pub fn release(&self) {
        self.release.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// The address of the peer that sent the request.
///
/// The peers of the test are on the local host, and the client tells the
/// tracker the port that it listens on.
fn peer_of_the_request(request: &str) -> Option<[u8; 6]> {
    let port = request
        .split("&port=")
        .nth(1)?
        .split('&')
        .next()?
        .parse::<u16>()
        .ok()?;
    Some([127, 0, 0, 1, (port >> 8) as u8, (port & 0xff) as u8])
}

/// The event that the client told the tracker.
///
/// A client that says nothing is a client that is alive, and the
/// tracker remembers the events that it was told.
///
/// The event is the last parameter of the query, and the query is
/// followed by the version of the protocol: the value of the parameter
/// therefore ends at the first space as well as at the first sign of
/// the next parameter.
fn event_of_the_request(request: &str) -> String {
    request
        .split("&event=")
        .nth(1)
        .map(|value| {
            value
                .split(|character: char| character == '&' || character.is_whitespace())
                .next()
                .unwrap_or("none")
                .to_string()
        })
        .unwrap_or_else(|| "none".to_string())
}

/// The number of the bytes that the client still needs.
///
/// The tracker uses the number to know whether the client is a seed: a
/// client that needs nothing is a seed.
fn left_of_the_request(request: &str) -> Option<u64> {
    request
        .split("&left=")
        .nth(1)
        .and_then(|value| {
            value
                .split(|character: char| character == '&' || character.is_whitespace())
                .next()
        })
        .and_then(|value| value.parse::<u64>().ok())
}

/// The identifier that the client sent back.
///
/// The tracker gave the identifier with its answer, and the client
/// sends it back with the next announcement.
fn tracker_id_of_the_request(request: &str) -> Option<String> {
    request
        .split("&trackerid=")
        .nth(1)
        .map(|value| {
            value
                .split(|character: char| character == '&' || character.is_whitespace())
                .next()
                .unwrap_or("")
                .to_string()
        })
}

/// The document of a torrent of one file with the given pieces.
pub fn document_with(announce: &str, pieces: &[Vec<u8>], piece_length: u32) -> Vec<u8> {
    let mut info = Vec::new();
    info.push(b'd');
    info.extend_from_slice(b"6:lengthi");
    info.extend_from_slice((pieces.len() as u64 * piece_length as u64).to_string().as_bytes());
    info.push(b'e');
    info.extend_from_slice(b"4:name11:content.bin");
    info.extend_from_slice(b"12:piece lengthi");
    info.extend_from_slice(piece_length.to_string().as_bytes());
    info.push(b'e');
    info.extend_from_slice(format!("6:pieces{}:", pieces.len() * 20).as_bytes());
    for piece in pieces {
        info.extend_from_slice(&crate::bt::sha1::digest(piece));
    }
    info.push(b'e');
    let mut document = Vec::new();
    document.push(b'd');
    document.extend_from_slice(format!("8:announce{}:", announce.len()).as_bytes());
    document.extend_from_slice(announce.as_bytes());
    document.extend_from_slice(b"4:info");
    document.extend_from_slice(&info);
    document.push(b'e');
    document
}

/// The document of a torrent that names its trackers in tiers.
///
/// The document is the one of [`document_with`] with the trackers of
/// the tiers added to it: the first tier holds the trackers that are
/// asked first, and the client asks the next tier only when the
/// trackers of the tier that is in use do not answer.
pub fn document_with_tiers(
    tiers: &[Vec<String>],
    pieces: &[Vec<u8>],
    piece_length: u32,
) -> Vec<u8> {
    let document = document_with(&tiers[0][0], pieces, piece_length);
    // The list of the tiers is written before the plan of the content:
    // the order of the keys of a dictionary does not matter.
    let mut list = Vec::new();
    list.push(b'l');
    for tier in tiers {
        list.push(b'l');
        for url in tier {
            list.extend_from_slice(format!("{}:", url.len()).as_bytes());
            list.extend_from_slice(url.as_bytes());
        }
        list.push(b'e');
    }
    list.push(b'e');
    let mut with_tiers = Vec::new();
    with_tiers.push(b'd');
    with_tiers.extend_from_slice(b"13:announce-list");
    with_tiers.extend_from_slice(&list);
    with_tiers.extend_from_slice(&document[1..]);
    with_tiers
}

/// The content of two pieces of sixteen kilobytes.
///
/// The bytes of the two pieces are different, so that a piece that is
/// mixed up with the other one is caught by the hash of the plan.
pub fn sample_content() -> (Vec<u8>, Vec<u8>) {
    let piece_length = 16 * 1024u32;
    let first: Vec<u8> = (0..piece_length).map(|byte| byte as u8).collect();
    let second: Vec<u8> = (0..piece_length).map(|byte| (byte as u8).wrapping_add(7)).collect();
    (first, second)
}

/// The length of a piece of the content of [`sample_content`].
pub const SAMPLE_PIECE_LENGTH: u32 = 16 * 1024;

/// A seed that has the content of the sample on the disk.
///
/// The files of the content lie in the given directory, and the client
/// finds the pieces that are there.
pub fn seed_with_content(
    directory: &std::path::Path,
    document: &[u8],
    first: &[u8],
    second: &[u8],
) -> [u8; 20] {
    let _ = std::fs::remove_dir_all(directory);
    let metainfo = crate::bt::metainfo::parse(document).unwrap();
    let hash = metainfo.info_hash;
    let plan = crate::bt::client::document_info_bytes(document).unwrap();
    let root = directory.join(hex::encode(&hash[..]));
    let store = crate::bt::store::PieceStore::open(&root, &metainfo, &plan).unwrap();
    store.create_files().unwrap();
    assert!(store.write_piece(0, first).unwrap());
    assert!(store.write_piece(1, second).unwrap());
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tracker_asks_the_clients_to_come_back_after_half_an_hour() {
        // The tracker of the network asks the clients to come back after
        // the half of an hour, and the client that asks more often is a
        // client that the tracker refuses.
        let tracker = Tracker::start();
        assert_eq!(tracker.interval(), 1800);
        assert!(tracker.announce().starts_with("http://127.0.0.1:"));
    }
}

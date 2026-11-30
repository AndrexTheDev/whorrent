//! The tools that the tests of the standard protocol share.
//!
//! The tests of the standard protocol walk the way that a user walks:
//! a tracker names the peers, the peers talk to each other, and the
//! pieces change hands.  The tracker of this module is a real HTTP
//! server that collects the peers that announce themselves, so that the
//! tests do not have to believe their own wish.

#![cfg(test)]

use std::io::{Read, Write};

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
}

impl Tracker {
    /// Start a tracker on a port of the local host.
    pub fn start() -> Tracker {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = std::sync::Arc::clone(&stop);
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
                // The answer names every peer but the one that asked.
                let others: Vec<[u8; 6]> = peers
                    .iter()
                    .copied()
                    .filter(|known| Some(*known) != peer)
                    .collect();
                let mut body = Vec::new();
                body.push(b'd');
                body.extend_from_slice(b"8:intervali1800e");
                body.extend_from_slice(format!("5:peers{}:", others.len() * 6).as_bytes());
                for known in &others {
                    body.extend_from_slice(known);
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
        }
    }

    /// The address of the tracker.
    pub fn announce(&self) -> String {
        format!("http://127.0.0.1:{}/announce", self.port)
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
/// The peers of the test are on the local host, and the client tells
/// the tracker the port that it listens on.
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

/// The content of two pieces of sixteen kilobytes.
///
/// The bytes of the two pieces are different, so that a piece that is
/// mixed up with the other one is caught by the hash of the plan.
pub fn sample_content() -> (Vec<u8>, Vec<u8>) {
    let piece_length = 16 * 1024u32;
    let first: Vec<u8> = (0..piece_length).map(|byte| byte as u8).collect();
    let second: Vec<u8> = (0..piece_length)
        .map(|byte| (byte as u8).wrapping_add(7))
        .collect();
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

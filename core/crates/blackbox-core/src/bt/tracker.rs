//! The trackers of a torrent.
//!
//! A tracker is the directory of a swarm: it answers the question "which
//! peers have this content" and it tells the client how often it has to
//! ask again.  A client that knows no tracker finds no peer, therefore a
//! magnet link that names no tracker is only useful with the distributed
//! hash table (see [`crate::bt::dht`]).
//!
//! Two kinds of tracker are spoken here:
//!
//! * the **HTTP tracker** of BEP 3: the client asks over HTTP and reads
//!   a bencoded answer;
//! * the **UDP tracker** of BEP 15: the client asks over UDP with two
//!   messages, one to open a connection and one to announce itself.
//!
//! The tracker is the part of the standard protocol that sees the
//! address of the client: a tracker that is asked over HTTP sees the
//! address of the client, and a tracker that is asked over UDP sees it
//! too.  A client that wants to stay anonymous does not use this
//! protocol at all and uses the private overlay of BlackBox instead.

use crate::bt::bencode;
use crate::error::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The largest answer of a tracker that the client reads.
pub const MAX_ANSWER_LEN: usize = 1024 * 1024;

/// The number of the peers that a tracker announces at most.
///
/// The client asks for a bounded number of peers: a tracker that answers
/// with a hundred thousand peers would fill the memory of the client for
/// no gain, because the client talks to a few of them at a time.
pub const MAX_PEERS: usize = 200;

/// The interval that the client waits at least between two announcements.
pub const MIN_INTERVAL_SECS: u64 = 60;

/// The interval that the client waits at most between two announcements.
pub const MAX_INTERVAL_SECS: u64 = 3600;

/// A peer that a tracker announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The address of the peer.
    pub address: SocketAddr,
    /// The identifier of the peer, if the tracker announced one.
    pub peer_id: Option<[u8; 20]>,
}

impl Peer {
    /// A peer at the given address.
    pub fn new(address: SocketAddr) -> Peer {
        Peer {
            address,
            peer_id: None,
        }
    }
}

/// The answer of a tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerResponse {
    /// The peers that the tracker announced.
    pub peers: Vec<Peer>,
    /// The number of the seconds that the client has to wait before it
    /// announces itself again.
    pub interval: u64,
    /// The number of the peers that have the whole content.
    pub complete: u64,
    /// The number of the peers that have a part of the content.
    pub incomplete: u64,
    /// The reason that the tracker gave, if it gave one.
    ///
    /// A tracker that refuses the announcement answers with a message
    /// instead of with peers, and the user has to know why the client
    /// found nobody.
    pub warning: Option<String>,
    /// The smallest number of the seconds between two announcements.
    ///
    /// The tracker says how often the client has to come back, and it
    /// may say how often the client must **not** come back: a client
    /// that comes back too often is a client that the tracker refuses.
    /// The field is `None` when the tracker did not say.
    pub min_interval: Option<u64>,
    /// The identifier that the tracker gave to the client.
    ///
    /// The client sends it back with the next announcement: the
    /// tracker uses it to know that the client that comes back is the
    /// client that was there before, even when the address of the
    /// client has changed.
    pub tracker_id: Option<String>,
}

/// The state of a session with a tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerKind {
    /// The tracker answers over HTTP (BEP 3).
    Http,
    /// The tracker answers over HTTPS.
    ///
    /// The client speaks plain HTTP: a tracker that asks for TLS is
    /// refused instead of being asked with a plaintext that it cannot
    /// read.  The kind is named so that the client can say why the
    /// tracker did not answer.
    Https,
    /// The tracker answers over UDP (BEP 15).
    Udp,
}

/// Read the answer of an HTTP tracker.
///
/// The answer is a bencoded dictionary with the peers and the interval.
/// A tracker may write the peers in two ways: as a list of dictionaries
/// (the old form) or as a string of six bytes per peer (the compact
/// form).  Both are read.
pub fn parse_http_answer(data: &[u8]) -> Result<TrackerResponse> {
    if data.len() > MAX_ANSWER_LEN {
        return Err(Error::Protocol(
            "the answer of the tracker is longer than the bound".into(),
        ));
    }
    let value = bencode::decode(data)?;
    let entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the answer of the tracker is not a dictionary".into()))?;
    let failure = entries
        .iter()
        .find(|entry| entry.has_key(b"failure reason"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    if let Some(reason) = failure {
        return Err(Error::Protocol(format!(
            "the tracker refused the announcement: {reason}"
        )));
    }
    let warning = entries
        .iter()
        .find(|entry| entry.has_key(b"warning message"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

    let interval = entries
        .iter()
        .find(|entry| entry.has_key(b"interval"))
        .and_then(|entry| entry.value.as_int())
        .filter(|value| *value > 0)
        .map(|value| value as u64)
        .unwrap_or(MIN_INTERVAL_SECS);

    // The smallest interval of the tracker: the client must not come
    // back more often than this.  A tracker that says nothing leaves
    // the client free to come back as often as the interval allows.
    //
    // The number is bounded like the ordinary interval: a tracker that
    // asks the client to wait for years would keep the client from
    // asking again at all, and a client that never asks again finds
    // nobody.
    let min_interval = entries
        .iter()
        .find(|entry| entry.has_key(b"min interval"))
        .and_then(|entry| entry.value.as_int())
        .filter(|value| *value > 0)
        .map(|value| (value as u64).min(MAX_INTERVAL_SECS));

    // The identifier of the tracker: the client sends it back with the
    // next announcement.
    let tracker_id = entries
        .iter()
        .find(|entry| entry.has_key(b"tracker id"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

    let mut peers = Vec::new();
    if let Some(list) = entries
        .iter()
        .find(|entry| entry.has_key(b"peers"))
        .and_then(|entry| entry.value.as_list())
    {
        for item in list {
            let fields = item
                .as_dict()
                .ok_or_else(|| Error::Protocol("a peer of the tracker is not a dictionary".into()))?;
            let ip = read_address(fields, b"ip")?;
            let port = read_port(fields, b"port")?;
            let peer_id = fields
                .iter()
                .find(|entry| entry.has_key(b"peer id"))
                .and_then(|entry| entry.value.as_bytes())
                .filter(|bytes| bytes.len() == 20)
                .map(|bytes| {
                    let mut id = [0u8; 20];
                    id.copy_from_slice(bytes);
                    id
                });
            peers.push(Peer {
                address: SocketAddr::new(ip, port),
                peer_id,
            });
        }
    } else if let Some(bytes) = entries
        .iter()
        .find(|entry| entry.has_key(b"peers"))
        .and_then(|entry| entry.value.as_bytes())
    {
        peers = parse_compact_peers(bytes)?;
    }
    if peers.len() > MAX_PEERS {
        peers.truncate(MAX_PEERS);
    }
    let complete = entries
        .iter()
        .find(|entry| entry.has_key(b"complete"))
        .and_then(|entry| entry.value.as_int())
        .filter(|value| *value >= 0)
        .map(|value| value as u64)
        .unwrap_or(0);
    let incomplete = entries
        .iter()
        .find(|entry| entry.has_key(b"incomplete"))
        .and_then(|entry| entry.value.as_int())
        .filter(|value| *value >= 0)
        .map(|value| value as u64)
        .unwrap_or(0);
    Ok(TrackerResponse {
        peers,
        interval: interval.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS),
        complete,
        incomplete,
        warning,
        min_interval,
        tracker_id,
    })
}

/// Read the peers of the compact form: six bytes per peer.
///
/// The first four bytes are the address of the peer and the last two are
/// the port, both in big endian.
pub fn parse_compact_peers(data: &[u8]) -> Result<Vec<Peer>> {
    if data.len() % 6 != 0 {
        return Err(Error::Protocol(
            "the compact list of the peers of the tracker is not whole".into(),
        ));
    }
    let mut peers = Vec::with_capacity(data.len() / 6);
    for chunk in data.chunks_exact(6) {
        let address = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        peers.push(Peer::new(SocketAddr::new(IpAddr::V4(address), port)));
    }
    Ok(peers)
}

/// Read the address of a peer of the old form of the tracker.
fn read_address(entries: &[bencode::Entry], key: &[u8]) -> Result<IpAddr> {
    let text = entries
        .iter()
        .find(|entry| entry.has_key(key))
        .and_then(|entry| entry.value.as_bytes())
        .ok_or_else(|| Error::Protocol("a peer of the tracker has no address".into()))?;
    let text = std::str::from_utf8(text)
        .map_err(|_| Error::Protocol("the address of a peer is not text".into()))?;
    Ok(crate::net::resolve(text)?)
}

/// Read the port of a peer of the old form of the tracker.
fn read_port(entries: &[bencode::Entry], key: &[u8]) -> Result<u16> {
    let port = entries
        .iter()
        .find(|entry| entry.has_key(key))
        .and_then(|entry| entry.value.as_int())
        .ok_or_else(|| Error::Protocol("a peer of the tracker has no port".into()))?;
    if !(0..=65535).contains(&port) {
        return Err(Error::Protocol("the port of a peer is out of range".into()));
    }
    Ok(port as u16)
}

/// The request that the client sends to a tracker over UDP (BEP 15).
///
/// The protocol has two messages: the first one opens a connection and
/// the second one announces the client.  The connection is a number that
/// the tracker hands out and that the client uses in the second message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpRequest {
    /// The number that the tracker gave when the connection was opened.
    pub connection_id: u64,
    /// The number that the client chose for the message.
    ///
    /// The tracker answers with the same number, so the client can tell
    /// the answer of its own message from the answer of another one.
    pub transaction_id: u32,
    /// The identifier of the content.
    pub info_hash: [u8; 20],
    /// The identifier of the client.
    pub peer_id: [u8; 20],
    /// The number of the bytes that the client has already sent.
    pub uploaded: u64,
    /// The number of the bytes that the client has already received.
    pub downloaded: u64,
    /// The number of the bytes that the client still wants.
    pub left: u64,
    /// The event of the announcement.
    pub event: UdpEvent,
    /// The address that the client announces.
    pub address: Option<SocketAddr>,
    /// The number of the peers that the client wants.
    pub num_want: u32,
    /// The port on which the client listens.
    pub port: u16,
}

/// The event of an announcement over UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpEvent {
    /// The client is alive and has nothing new to say.
    ///
    /// The event is the one of the announcement that follows the first
    /// one: a tracker that is told that the client starts again and
    /// again does not know whether the client is a new one.
    None,
    /// The client announces itself for the first time.
    Started,
    /// The client has the content.
    Completed,
    /// The client is gone.
    Stopped,
}

impl UdpEvent {
    /// The number of the event, as the protocol writes it.
    pub fn code(self) -> u32 {
        match self {
            UdpEvent::None => 0,
            UdpEvent::Completed => 1,
            UdpEvent::Started => 2,
            UdpEvent::Stopped => 3,
        }
    }
}

/// The protocol that the UDP tracker speaks.
pub const UDP_PROTOCOL_ID: u64 = 0x4172_7101_9800;

/// The action that opens a connection with a UDP tracker.
pub const UDP_ACTION_CONNECT: u32 = 0;

/// The action that announces the client to a UDP tracker.
pub const UDP_ACTION_ANNOUNCE: u32 = 1;

/// The action of the answer of a UDP tracker.
pub const UDP_ACTION_SCRAPE: u32 = 2;

/// The action of an error of a UDP tracker.
pub const UDP_ACTION_ERROR: u32 = 3;

/// The bytes that open a connection with a UDP tracker.
pub fn udp_connect_request(transaction_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&UDP_PROTOCOL_ID.to_be_bytes());
    out.extend_from_slice(&UDP_ACTION_CONNECT.to_be_bytes());
    out.extend_from_slice(&transaction_id.to_be_bytes());
    out
}

/// The bytes that announce the client to a UDP tracker.
pub fn udp_announce_request(request: &UdpRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(98);
    out.extend_from_slice(&request.connection_id.to_be_bytes());
    out.extend_from_slice(&UDP_ACTION_ANNOUNCE.to_be_bytes());
    out.extend_from_slice(&request.transaction_id.to_be_bytes());
    out.extend_from_slice(&request.info_hash);
    out.extend_from_slice(&request.peer_id);
    out.extend_from_slice(&request.downloaded.to_be_bytes());
    out.extend_from_slice(&request.left.to_be_bytes());
    out.extend_from_slice(&request.uploaded.to_be_bytes());
    out.extend_from_slice(&request.event.code().to_be_bytes());
    // The address that the client announces is the one that it reaches
    // the tracker from; the client does not know it and announces zero.
    // The field holds four bytes: the protocol of the tracker has no
    // room for an address of six bytes.
    match request.address {
        Some(SocketAddr::V4(address)) => {
            out.extend_from_slice(&address.ip().octets());
        }
        _ => out.extend_from_slice(&[0u8; 4]),
    }
    // The key of the client: the tracker uses it to count the clients
    // that share an address.  The client has no key of its own.
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&request.num_want.to_be_bytes());
    out.extend_from_slice(&request.port.to_be_bytes());
    out
}

/// The answer of a UDP tracker to an announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpResponse {
    /// The number of the seconds that the client has to wait.
    pub interval: u32,
    /// The number of the peers that have the whole content.
    pub leechers: u32,
    /// The number of the peers that have a part of the content.
    pub seeders: u32,
    /// The peers that the tracker announced.
    pub peers: Vec<Peer>,
}

/// Read the answer of a UDP tracker to an announcement.
///
/// The answer of an announcement is twenty bytes long: the interval, the
/// number of the leechers, the number of the seeders and the peers.  The
/// peers follow the twenty bytes, six bytes each.
pub fn parse_udp_announce(data: &[u8], transaction_id: u32) -> Result<UdpResponse> {
    if data.len() < 8 {
        return Err(Error::Protocol(
            "the answer of the tracker is too short".into(),
        ));
    }
    let action = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let answer_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if action == UDP_ACTION_ERROR {
        return Err(Error::Protocol(
            "the tracker refused the announcement".into(),
        ));
    }
    if action != UDP_ACTION_ANNOUNCE {
        return Err(Error::Protocol(
            "the answer of the tracker is not the answer of an announcement".into(),
        ));
    }
    if answer_id != transaction_id {
        return Err(Error::Protocol(
            "the answer of the tracker answers another announcement".into(),
        ));
    }
    if data.len() < 20 {
        return Err(Error::Protocol(
            "the answer of the tracker is too short".into(),
        ));
    }
    let interval = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let leechers = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
    let seeders = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let mut peers = parse_compact_peers(&data[20..])?;
    if peers.len() > MAX_PEERS {
        peers.truncate(MAX_PEERS);
    }
    Ok(UdpResponse {
        interval: interval.clamp(MIN_INTERVAL_SECS as u32, MAX_INTERVAL_SECS as u32),
        leechers,
        seeders,
        peers,
    })
}

/// Read the answer of a UDP tracker that opens a connection.
///
/// The answer holds the number of the connection and the number of the
/// message.
pub fn parse_udp_connect(data: &[u8], transaction_id: u32) -> Result<u64> {
    if data.len() < 16 {
        return Err(Error::Protocol(
            "the answer of the tracker is too short".into(),
        ));
    }
    let action = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if action == UDP_ACTION_ERROR {
        return Err(Error::Protocol(
            "the tracker refused the connection".into(),
        ));
    }
    if action != UDP_ACTION_CONNECT {
        return Err(Error::Protocol(
            "the answer of the tracker is not the answer of a connection".into(),
        ));
    }
    let answer_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if answer_id != transaction_id {
        return Err(Error::Protocol(
            "the answer of the tracker answers another message".into(),
        ));
    }
    Ok(u64::from_be_bytes([
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
    ]))
}

/// The number of the peers that the client asks a tracker for.
///
/// The trackers of the network give fifty peers when the client says
/// nothing.  The client asks for the same number: a client that asks
/// for more makes the tracker work harder for a list that the client
/// cannot talk to anyway.
pub const NUM_WANT: u32 = 50;

/// The query of an announcement over HTTP.
///
/// The parameters are the ones that every tracker understands: the
/// identifier of the content, the identifier of the client, the port on
/// which the client listens and the announcement itself.
pub fn http_announce_query(
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    compact: bool,
    announce: &Announce,
) -> String {
    let mut query = String::with_capacity(256);
    query.push_str("info_hash=");
    query.push_str(&url_escape(&info_hash[..]));
    query.push_str("&peer_id=");
    query.push_str(&url_escape(&peer_id[..]));
    query.push_str(&format!(
        "&port={port}&uploaded={}&downloaded={}&left={}",
        announce.uploaded, announce.downloaded, announce.left
    ));
    query.push_str(if compact { "&compact=1" } else { "&compact=0" });
    query.push_str("&supportcrypto=0");
    query.push_str(&format!("&numwant={NUM_WANT}"));
    query.push_str("&event=");
    query.push_str(announce.event.name());
    // The identifier of the tracker is sent back: the tracker gave it
    // with the answer of the last announcement.
    if let Some(id) = &announce.tracker_id {
        query.push_str("&trackerid=");
        query.push_str(&url_escape(id.as_bytes()));
    }
    query
}

/// The event that the client tells an HTTP tracker about.
///
/// The client announces itself for the first time with the event
/// `started`.  The announcements that follow carry the event `none`:
/// the client is alive and it has nothing new to say.  A tracker that
/// is told that the client starts again and again does not know
/// whether the client is a new one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AnnounceEvent {
    /// The client is alive and has nothing new to say.
    None,
    /// The client announces itself for the first time.
    Started,
    /// The client has the content.
    Completed,
    /// The client is gone.
    Stopped,
}

impl From<AnnounceEvent> for UdpEvent {
    fn from(event: AnnounceEvent) -> UdpEvent {
        match event {
            AnnounceEvent::None => UdpEvent::None,
            AnnounceEvent::Started => UdpEvent::Started,
            AnnounceEvent::Completed => UdpEvent::Completed,
            AnnounceEvent::Stopped => UdpEvent::Stopped,
        }
    }
}

impl AnnounceEvent {
    /// The name of the event, as the protocol writes it.
    pub fn name(self) -> &'static str {
        match self {
            AnnounceEvent::None => "none",
            AnnounceEvent::Started => "started",
            AnnounceEvent::Completed => "completed",
            AnnounceEvent::Stopped => "stopped",
        }
    }
}

/// The announcement that the client sends to a tracker.
///
/// The announcement carries the numbers of the bytes that the client
/// has sent and received, the number of the bytes that it still needs,
/// the event that tells the tracker what happened, and the identifier
/// that the tracker gave to the client.
///
/// The numbers travel in one structure and not as many parameters: the
/// numbers are all of the same kind, and a client that gives them in
/// the wrong order sends a message that no tracker understands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announce {
    /// The number of the bytes that the client has sent.
    pub uploaded: u64,
    /// The number of the bytes that the client has received.
    pub downloaded: u64,
    /// The number of the bytes that the client still needs.
    pub left: u64,
    /// The event that the client tells the tracker about.
    pub event: AnnounceEvent,
    /// The identifier that the tracker gave to the client.
    ///
    /// The client sends it back with the next announcement: the tracker
    /// uses it to know that the client that comes back is the client
    /// that was there before.
    pub tracker_id: Option<String>,
}

/// The query of an announcement over HTTP for a later announcement.
///
/// The announcement that stops the client tells the tracker that the
/// client is gone, and it carries the same numbers as the last
/// announcement of the client.
pub fn http_announce_query_stopped(
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    announce: &Announce,
) -> String {
    let mut announce = announce.clone();
    announce.event = AnnounceEvent::Stopped;
    http_announce_query(info_hash, peer_id, port, true, &announce)
}

/// Escape the bytes of a parameter of a query.
///
/// The bytes of the identifier of the content are written in the form
/// that every tracker understands: the percent form of the raw bytes.
fn url_escape(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 3);
    for byte in data {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// The kind of a tracker, read from its address.
pub fn kind_of(url: &str) -> Result<TrackerKind> {
    let lowered = url.to_ascii_lowercase();
    if lowered.starts_with("udp://") {
        Ok(TrackerKind::Udp)
    } else if lowered.starts_with("https://") {
        Ok(TrackerKind::Https)
    } else if lowered.starts_with("http://") {
        Ok(TrackerKind::Http)
    } else {
        Err(Error::InvalidArgument(
            "the tracker is neither an HTTP tracker nor a UDP tracker".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tracker that answers with the compact form of the peers.
    fn compact_answer() -> Vec<u8> {
        let mut out = Vec::new();
        out.push(b'd');
        out.extend_from_slice(b"8:intervali1800e");
        // The peers are written in the compact form: six bytes for
        // every peer, and the string holds both of them.
        out.extend_from_slice(b"5:peers12:");
        out.extend_from_slice(&[192, 168, 1, 2, 0x1a, 0x0b]);
        out.extend_from_slice(&[10, 0, 0, 3, 0x00, 0x50]);
        out.extend_from_slice(b"8:completei3e");
        out.extend_from_slice(b"10:incompletei7e");
        out.push(b'e');
        out
    }

    #[test]
    fn the_compact_answer_of_a_tracker_is_read() {
        let response = parse_http_answer(&compact_answer()).unwrap();
        assert_eq!(response.peers.len(), 2);
        assert_eq!(
            response.peers[0].address,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 6667)
        );
        assert_eq!(
            response.peers[1].address,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 80)
        );
        assert_eq!(response.interval, 1800);
        assert_eq!(response.complete, 3);
        assert_eq!(response.incomplete, 7);
        assert!(response.warning.is_none());
    }

    #[test]
    fn the_old_answer_of_a_tracker_is_read() {
        let mut out = Vec::new();
        out.push(b'd');
        out.extend_from_slice(b"8:intervali900e");
        out.extend_from_slice(b"5:peersl");
        out.push(b'd');
        out.extend_from_slice(b"2:ip9:127.0.0.1");
        out.extend_from_slice(b"4:porti6881e");
        out.push(b'e');
        out.push(b'e');
        out.push(b'e');
        let response = parse_http_answer(&out).unwrap();
        assert_eq!(response.peers.len(), 1);
        assert_eq!(response.peers[0].address.port(), 6881);
        assert_eq!(response.interval, 900);
    }

    #[test]
    fn a_tracker_that_refuses_says_why() {
        let out = b"d14:failure reason21:content not availablee";
        let error = parse_http_answer(out).unwrap_err();
        assert!(error.to_string().contains("content not available"));
    }

    #[test]
    fn an_answer_that_is_not_a_dictionary_is_refused() {
        assert!(parse_http_answer(b"i1e").is_err());
        assert!(parse_http_answer(b"not bencode").is_err());
    }

    #[test]
    fn the_interval_of_a_tracker_is_bounded() {
        // A tracker that asks for a very short interval would make the
        // client talk to it too often.
        let mut out = Vec::new();
        out.push(b'd');
        out.extend_from_slice(b"8:intervali1e");
        out.push(b'e');
        let response = parse_http_answer(&out).unwrap();
        assert_eq!(response.interval, MIN_INTERVAL_SECS);
    }

    #[test]
    fn the_connection_with_a_udp_tracker_is_opened() {
        let bytes = udp_connect_request(7);
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[..8], &UDP_PROTOCOL_ID.to_be_bytes());
        assert_eq!(&bytes[8..12], &0u32.to_be_bytes());
        assert_eq!(&bytes[12..], &7u32.to_be_bytes());
    }

    #[test]
    fn the_announcement_of_a_udp_tracker_is_written() {
        let request = UdpRequest {
            connection_id: 0x0102_0304_0506_0708,
            transaction_id: 9,
            info_hash: [1u8; 20],
            peer_id: [2u8; 20],
            uploaded: 10,
            downloaded: 20,
            left: 30,
            event: UdpEvent::Started,
            address: None,
            num_want: 50,
            port: 6881,
        };
        let bytes = udp_announce_request(&request);
        assert_eq!(bytes.len(), 98);
        assert_eq!(&bytes[..8], &request.connection_id.to_be_bytes());
        assert_eq!(&bytes[8..12], &1u32.to_be_bytes());
        assert_eq!(&bytes[12..16], &9u32.to_be_bytes());
        assert_eq!(&bytes[16..36], &[1u8; 20]);
        assert_eq!(&bytes[36..56], &[2u8; 20]);
        // The number of the bytes that the client has received, the ones
        // that it still wants and the ones that it has sent, in this
        // order.
        assert_eq!(&bytes[56..64], &20u64.to_be_bytes());
        assert_eq!(&bytes[64..72], &30u64.to_be_bytes());
        assert_eq!(&bytes[72..80], &10u64.to_be_bytes());
        assert_eq!(&bytes[80..84], &2u32.to_be_bytes());
        assert_eq!(&bytes[92..96], &50u32.to_be_bytes());
        assert_eq!(&bytes[96..], &6881u16.to_be_bytes());
    }

    #[test]
    fn the_answer_of_a_udp_tracker_is_read() {
        let mut answer = Vec::new();
        answer.extend_from_slice(&1u32.to_be_bytes());
        answer.extend_from_slice(&9u32.to_be_bytes());
        answer.extend_from_slice(&1800u32.to_be_bytes());
        answer.extend_from_slice(&5u32.to_be_bytes());
        answer.extend_from_slice(&3u32.to_be_bytes());
        answer.extend_from_slice(&[192, 168, 1, 2, 0x1a, 0x0b]);
        let response = parse_udp_announce(&answer, 9).unwrap();
        assert_eq!(response.interval, 1800);
        assert_eq!(response.leechers, 5);
        assert_eq!(response.seeders, 3);
        assert_eq!(response.peers.len(), 1);
    }

    #[test]
    fn an_answer_that_answers_another_message_is_refused() {
        let mut answer = Vec::new();
        answer.extend_from_slice(&1u32.to_be_bytes());
        answer.extend_from_slice(&11u32.to_be_bytes());
        answer.extend_from_slice(&[0u8; 12]);
        assert!(parse_udp_announce(&answer, 9).is_err());
        // The answer of an error is refused as well.
        let mut answer = Vec::new();
        answer.extend_from_slice(&3u32.to_be_bytes());
        answer.extend_from_slice(&9u32.to_be_bytes());
        answer.extend_from_slice(&[0u8; 12]);
        assert!(parse_udp_announce(&answer, 9).is_err());
    }

    #[test]
    fn the_connection_of_a_udp_tracker_is_read() {
        let mut answer = Vec::new();
        answer.extend_from_slice(&0u32.to_be_bytes());
        answer.extend_from_slice(&3u32.to_be_bytes());
        answer.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        assert_eq!(parse_udp_connect(&answer, 3).unwrap(), 0x1122_3344_5566_7788);
    }

    #[test]
    fn the_kind_of_a_tracker_is_read() {
        assert_eq!(kind_of("udp://tracker.example:1337").unwrap(), TrackerKind::Udp);
        assert_eq!(
            kind_of("http://tracker.example/announce").unwrap(),
            TrackerKind::Http
        );
        // A tracker that asks for TLS is not the same tracker as one
        // that speaks plain HTTP: the client says which one it is.
        assert_eq!(
            kind_of("HTTPS://tracker.example/announce").unwrap(),
            TrackerKind::Https
        );
        assert!(kind_of("wss://tracker.example/announce").is_err());
        assert!(kind_of("tracker.example").is_err());
    }

    #[test]
    fn the_query_of_an_announcement_holds_the_identifier() {
        let query = http_announce_query(
            &[0xab; 20],
            &[0xcd; 20],
            6881,
            true,
            &Announce {
                uploaded: 0,
                downloaded: 0,
                left: 100,
                event: AnnounceEvent::Started,
                tracker_id: None,
            },
        );
        // The identifier of the content is twenty bytes long, and
        // every one of them is written as two hexadecimal digits.
        assert!(query.contains("info_hash=%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB%AB"));
        assert!(query.contains("peer_id=%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD%CD"));
        assert!(query.contains("port=6881"));
        assert!(query.contains("left=100"));
        assert!(query.contains("compact=1"));
        assert!(query.contains("event=started"));
        // The announcements that follow are not the first one: the
        // tracker is told that the client is alive.
        let query = http_announce_query(
            &[0xab; 20],
            &[0xcd; 20],
            6881,
            true,
            &Announce {
                uploaded: 0,
                downloaded: 0,
                left: 100,
                event: AnnounceEvent::None,
                tracker_id: None,
            },
        );
        assert!(query.contains("event=none"));
    }

    #[test]
    fn the_query_of_an_announcement_asks_for_the_peers_and_says_the_name_of_the_tracker() {
        // The tracker gives the client an identifier with its answer,
        // and the client sends it back with the next announcement: the
        // tracker uses it to know that the client that comes back is
        // the client that was there before.
        let query = http_announce_query(
            &[0xab; 20],
            &[0xcd; 20],
            6881,
            true,
            &Announce {
                uploaded: 0,
                downloaded: 0,
                left: 100,
                event: AnnounceEvent::None,
                tracker_id: Some("tracker id 1".to_string()),
            },
        );
        // The client asks for a fair number of peers: a client that
        // asks for none waits a long time for the swarm.
        assert!(
            query.contains("numwant=50"),
            "the announcement does not ask for the peers: {query}"
        );
        // The identifier travels with the query, and a space in it
        // does not break the query.
        assert!(
            query.contains("trackerid=tracker%20id%201"),
            "the identifier of the tracker did not travel with the query: {query}"
        );
        // The announcement that stops the client also says the name of
        // the tracker: the tracker has to know that the client that
        // goes away is the client that was there before.
        let query = http_announce_query_stopped(
            &[0xab; 20],
            &[0xcd; 20],
            6881,
            &Announce {
                uploaded: 0,
                downloaded: 0,
                left: 100,
                event: AnnounceEvent::None,
                tracker_id: Some("tracker id 1".to_string()),
            },
        );
        assert!(query.contains("event=stopped"));
        assert!(
            query.contains("trackerid=tracker%20id%201"),
            "the identifier of the tracker did not travel with the stopped query: {query}"
        );
    }

    #[test]
    fn the_answer_of_a_tracker_says_the_smallest_time_and_the_name_of_the_tracker() {
        // The tracker says how often the client has to come back, and it
        // says how often the client must not come back, and it gives
        // the client an identifier to send back.
        let answer = parse_http_answer(
            b"d8:completei5e10:downloadedi9e10:incompletei3e8:intervali1800e12:min intervali900e5:peers0:10:tracker id7:abc-123e",
        );
        let response = answer.expect("the answer of the tracker was not read");
        assert_eq!(response.interval, 1800);
        assert_eq!(
            response.min_interval,
            Some(900),
            "the smallest time of the tracker was not read"
        );
        assert_eq!(
            response.tracker_id.as_deref(),
            Some("abc-123"),
            "the name of the tracker was not read"
        );
        // A tracker that says nothing about the smallest time leaves
        // the client free to come back when it likes.
        let answer = parse_http_answer(
            b"d8:completei5e10:downloadedi9e10:incompletei3e8:intervali1800e5:peers0:e",
        );
        let response = answer.expect("the answer of the tracker was not read");
        assert_eq!(response.min_interval, None);
        assert_eq!(response.tracker_id, None);
    }
}

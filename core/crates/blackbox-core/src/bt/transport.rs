//! The connections of the standard protocol: the peers and the trackers.
//!
//! The connections are **not** blocking.  Every connection is a state
//! machine that the caller drives: it is polled, it reports what it read
//! and it takes what it has to write.  The client therefore never waits
//! for a peer that does not answer, and the same code runs in the
//! browser, where there are no threads and no sockets that work.
//!
//! The sockets of this module talk to the **public** internet.  A peer
//! of the standard protocol sees the address of the client and the
//! tracker sees it as well.  This is the reason why the standard
//! protocol and the private overlay of BlackBox are two separate
//! networks and why the client never mixes them.

use crate::bt::bencode;
use crate::bt::peer::{self, PeerMessage};
use crate::bt::tracker::{self, TrackerKind};
use crate::error::{Error, Result};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The time that a connection waits for the other side.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The time that the client waits for the rest of a message.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest answer of an HTTP tracker that the client keeps.
pub const MAX_HTTP_ANSWER: usize = 1024 * 1024;

/// The largest header of an HTTP answer that the client keeps.
pub const MAX_HTTP_HEADER: usize = 16 * 1024;

/// The number of the polls that a handshake may take.
///
/// The handshake of a peer that does not answer is given up after this
/// number of polls: a client that waits for ever on a peer that is gone
/// would never try another one.
pub const MAX_HANDSHAKE_POLLS: u32 = 600;

/// The number of the polls that an attempt to open a socket may take.
pub const MAX_CONNECT_POLLS: u32 = 600;

/// The state of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    /// The connection is being opened.
    Connecting,
    /// The connection is open and the handshake is not finished.
    Handshaking,
    /// The connection is ready for the messages of the protocol.
    Ready,
    /// The connection is closed.
    Closed,
}


/// The listener that waits for the peers of the swarm.
///
/// A client that only opens connections can download, but it cannot be
/// reached: the peers that it shares with cannot connect back to it and
/// the swarm loses it as soon as it stops.  The listener is the other
/// half of the protocol: the client tells the trackers and the table on
/// which port it waits.
pub struct PeerListener {
    /// The socket that waits for the peers.
    listener: TcpListener,
    /// The port on which the client waits.
    port: u16,
}

impl PeerListener {
    /// Open the listener on the given port.
    ///
    /// The port zero lets the system choose one.  The port that was
    /// chosen is the port that the client announces.
    pub fn bind(port: u16) -> Result<PeerListener> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        let port = listener.local_addr()?.port();
        Ok(PeerListener { listener, port })
    }

    /// The port on which the client waits for the peers.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Take a connection of a peer, if there is one.
    ///
    /// The socket is non-blocking: a peer that is not there does not
    /// stop the round of the swarm.
    pub fn accept(&self) -> Result<Option<(SocketAddr, TcpStream)>> {
        self.listener.set_nonblocking(true)?;
        match self.listener.accept() {
            Ok((stream, address)) => {
                stream.set_nonblocking(true)?;
                stream.set_read_timeout(Some(READ_TIMEOUT))?;
                stream.set_write_timeout(Some(READ_TIMEOUT))?;
                Ok(Some((address, stream)))
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(Error::Io(error)),
        }
    }
}

/// A connection to a peer of the swarm.
///
/// The connection reads the messages of the peer protocol and writes the
/// messages of the client.  It does not decide what the client asks
/// for: that is the work of [`crate::bt::swarm`].
pub struct PeerConnection {
    /// The address of the peer.
    pub address: SocketAddr,
    /// The state of the connection.
    pub state: ConnectionState,
    /// The identifier of the peer, when the handshake was read.
    pub peer_id: Option<[u8; 20]>,
    stream: Option<TcpStream>,
    incoming: Vec<u8>,
    outgoing: VecDeque<Vec<u8>>,
    /// The messages that the client wants to send and that it may not
    /// send yet.
    ///
    /// A peer that did not read the handshake does not read the
    /// messages either: the messages wait here until the handshake is
    /// done.
    pending: VecDeque<Vec<u8>>,
    messages: VecDeque<PeerMessage>,
    handshake: Vec<u8>,
    /// Whether the handshake of the client was written already.
    ///
    /// The handshake is written once: a peer that reads it twice reads
    /// the second one as a message and does not understand it.
    handshake_written: bool,
    /// Whether the peer opened the connection.
    ///
    /// A peer that opened the connection sends the handshake first: the
    /// client waits for it and answers it with a handshake of its own
    /// once it knows the content that the peer asked for.
    accepted: bool,
    /// The identifier of the client.
    ///
    /// The answer of a peer that opened the connection needs it: the
    /// handshake of the client names the content and the peer.
    local_peer_id: [u8; 20],
    /// The content that the client asked for, when it opened the
    /// connection.
    ///
    /// A peer that answers with another content is not a peer of this
    /// content: the answer is refused.
    expected_hash: Option<[u8; 20]>,
    /// The identifier of the content that the peer named in its
    /// handshake.
    remote_info_hash: Option<[u8; 20]>,
    /// Whether the peer speaks the extension protocol (BEP 10).
    ///
    /// The peer announces it in the reserved bytes of its handshake: a
    /// peer that does not speak it must not be sent the extended
    /// handshake of the client.
    remote_extensions: bool,
    /// Whether the client already sent its extended handshake.
    ///
    /// The handshake is sent once for every peer: a peer that receives
    /// it twice does not answer twice.
    extended_sent: bool,
    /// Whether the client already told the peer which pieces it has.
    ///
    /// The bitfield is sent once for every peer: a peer that knows the
    /// pieces of the client asks for the ones that it misses.
    bitfield_sent: bool,
    /// The attempt to open the socket.
    connector: Option<ConnectResult>,
    /// The number of the polls that the connection may take before it is
    /// given up.
    ///
    /// The browser has no clock, therefore the deadline is a number of
    /// polls and not a moment in the time.
    polls: u32,
}

/// The result of an attempt to open a connection.
type ConnectResult =
    std::sync::mpsc::Receiver<std::result::Result<TcpStream, std::io::Error>>;

impl PeerConnection {
    /// Start opening a connection to a peer.
    ///
    /// The socket is opened **in the background**: a peer that does not
    /// answer must not stop the client from talking to the other peers
    /// of the swarm.  The connection is in the state
    /// [`ConnectionState::Connecting`] and it becomes ready when it is
    /// polled and the socket is there.
    pub fn open(
        address: SocketAddr,
        info_hash: [u8; 20],
        peer_id: [u8; 20],
    ) -> Result<PeerConnection> {
        let handshake = peer::Handshake::new(info_hash, peer_id)
            .with_extensions()
            .with_dht()
            .encode();
        let (sender, receiver) = std::sync::mpsc::channel();
        #[cfg(not(target_arch = "wasm32"))]
        {
            // The thread that opens the socket ends when the socket is
            // open or when the attempt failed: it holds nothing else.
            std::thread::spawn(move || {
                let result = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).and_then(
                    |socket| {
                        socket.set_nonblocking(true)?;
                        socket.set_read_timeout(Some(READ_TIMEOUT))?;
                        socket.set_write_timeout(Some(READ_TIMEOUT))?;
                        Ok(socket)
                    },
                );
                let _ = sender.send(result);
            });
        }
        #[cfg(target_arch = "wasm32")]
        {
            // The browser has no threads and no sockets: the connection
            // stays in the state of connecting and is given up.
            let _ = sender.send(Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the browser has no sockets",
            )));
        }
        Ok(PeerConnection {
            address,
            state: ConnectionState::Connecting,
            peer_id: None,
            stream: None,
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
            pending: VecDeque::new(),
            messages: VecDeque::new(),
            handshake,
            handshake_written: false,
            accepted: false,
            local_peer_id: peer_id,
            expected_hash: Some(info_hash),
            remote_info_hash: None,
            remote_extensions: false,
            extended_sent: false,
            bitfield_sent: false,
            polls: 0,
            connector: Some(receiver),
        })
    }

    /// Take over a connection that a peer opened.
    ///
    /// The peer sends the handshake first, therefore the client waits
    /// for it: the handshake of the client names the content that the
    /// peer asked for, and the client does not know it before the peer
    /// says it.  The answer is written as soon as the handshake of the
    /// peer is read.  The socket is non-blocking: the client reads it in
    /// the round of the swarm.
    pub fn accept(
        stream: TcpStream,
        address: SocketAddr,
        peer_id: [u8; 20],
    ) -> Result<PeerConnection> {
        stream.set_nonblocking(true)?;
        Ok(PeerConnection {
            address,
            state: ConnectionState::Handshaking,
            peer_id: None,
            stream: Some(stream),
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
            pending: VecDeque::new(),
            messages: VecDeque::new(),
            handshake: Vec::new(),
            handshake_written: false,
            accepted: true,
            local_peer_id: peer_id,
            expected_hash: None,
            remote_info_hash: None,
            remote_extensions: false,
            extended_sent: false,
            bitfield_sent: false,
            polls: 0,
            connector: None,
        })
    }

    /// The identifier of the content that the peer named in its
    /// handshake.
    ///
    /// The identifier is `None` while the handshake was not read: a
    /// connection that says nothing about a content cannot be put into
    /// the swarm of one.
    pub fn remote_info_hash(&self) -> Option<[u8; 20]> {
        self.remote_info_hash
    }

    /// Whether the peer speaks the extension protocol (BEP 10).
    pub fn remote_supports_extensions(&self) -> bool {
        self.remote_extensions
    }

    /// Whether the client still has to send its extended handshake.
    ///
    /// The handshake is only sent to a peer that speaks the extension
    /// protocol, and it is only sent once.
    pub fn needs_extended_handshake(&self) -> bool {
        self.remote_extensions && !self.extended_sent
    }

    /// Whether the client still has to tell the peer which pieces it
    /// has.
    ///
    /// The bitfield is only sent once for every peer: a peer that
    /// knows the pieces of the client asks for the ones that it
    /// misses, and the pieces that the client gets later are asked
    /// for by the request of the peer.
    pub fn needs_bitfield(&self) -> bool {
        !self.bitfield_sent
    }

    /// The messages that the peer sent and that were not taken yet.
    pub fn take_messages(&mut self) -> Vec<PeerMessage> {
        self.messages.drain(..).collect()
    }

    /// Write a message to the peer.
    pub fn send(&mut self, message: &PeerMessage) -> Result<()> {
        if let PeerMessage::Extended { id, .. } = message {
            if *id == peer::EXTENDED_HANDSHAKE_ID {
                // The extended handshake is sent once: a peer that
                // receives it twice does not answer twice.
                self.extended_sent = true;
            }
        }
        if let PeerMessage::Bitfield { .. } = message {
            // The bitfield is sent once: a peer that knows the pieces
            // of the client asks for the ones that it misses.
            self.bitfield_sent = true;
        }
        let bytes = message.encode();
        if self.state == ConnectionState::Ready {
            self.outgoing.push_back(bytes);
        } else {
            // The handshake is not done yet: the message waits until it
            // is.  A peer that reads a message before the handshake
            // reads it as a handshake and does not understand it.
            self.pending.push_back(bytes);
        }
        Ok(())
    }

    /// Write the bytes to the peer.
    ///
    /// The bytes that the socket did not take are kept: a socket that is
    /// not ready throws them away otherwise.
    fn flush(&mut self) -> Result<()> {
        loop {
            // The bytes that are written are taken out of the queue
            // before they are written: a socket that takes only a part of
            // them puts the rest back into the queue.
            let bytes = match self.outgoing.pop_front() {
                Some(bytes) => bytes,
                None => return Ok(()),
            };
            let written = {
                let stream = match self.stream.as_mut() {
                    Some(stream) => stream,
                    None => return Err(Error::Io(std::io::Error::from(ErrorKind::BrokenPipe))),
                };
                match stream.write(&bytes) {
                    Ok(0) => return Err(Error::Io(std::io::Error::from(ErrorKind::WriteZero))),
                    Ok(written) => written,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        // The socket is not ready: the bytes stay in the
                        // queue and the next poll writes them.
                        self.outgoing.push_front(bytes);
                        return Ok(());
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => {
                        self.outgoing.push_front(bytes);
                        continue;
                    }
                    Err(error) => return Err(Error::Io(error)),
                }
            };
            if written < bytes.len() {
                self.outgoing.push_front(bytes[written..].to_vec());
                return Ok(());
            }
        }
    }

    /// Read the bytes that the peer sent.
    fn fill(&mut self) -> Result<()> {
        let stream = match self.stream.as_mut() {
            Some(stream) => stream,
            None => return Err(Error::Io(std::io::Error::from(ErrorKind::BrokenPipe))),
        };
        let mut buffer = [0u8; 8192];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => {
                    // The peer closed the connection.
                    self.state = ConnectionState::Closed;
                    return Ok(());
                }
                Ok(read) => {
                    self.incoming.extend_from_slice(&buffer[..read]);
                    if self.incoming.len() > peer::MAX_MESSAGE_LEN * 2 {
                        return Err(Error::Protocol(
                            "the peer sent more bytes than the protocol allows".into(),
                        ));
                    }
                    if read < buffer.len() {
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
    }

    /// Move the connection forward.
    ///
    /// The result is `Ok(true)` when the connection is ready and
    /// `Ok(false)` when it is not yet.  An error means that the
    /// connection is broken and that the peer has to be left.
    pub fn poll(&mut self) -> Result<bool> {
        if self.state == ConnectionState::Closed {
            return Ok(false);
        }
        if self.state == ConnectionState::Connecting {
            // The socket is not there yet: the thread that opens it is
            // still at work.
            if self.stream.is_none() {
                let socket = match self.connector.as_ref() {
                    Some(connector) => match connector.try_recv() {
                        Ok(result) => result.map_err(Error::Io)?,
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            self.polls += 1;
                            if self.polls > MAX_CONNECT_POLLS {
                                self.state = ConnectionState::Closed;
                                return Err(Error::Protocol(
                                    "the peer did not answer the connection in time".into(),
                                ));
                            }
                            return Ok(false);
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            return Err(Error::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "the connection attempt ended",
                            )))
                        }
                    },
                    None => {
                        return Err(Error::Io(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "the connection was not started",
                        )))
                    }
                };
                self.connector = None;
                self.stream = Some(socket);
                self.polls = 0;
            }
            // The socket is there: the handshake can be written.
            self.state = ConnectionState::Handshaking;
            return Ok(false);
        }
        if self.state == ConnectionState::Handshaking {
            if self.stream.is_none() {
                // The socket is not there yet.
                return Ok(false);
            }
            if !self.handshake_written && !self.accepted {
                // The handshake has not been written yet.  A peer that
                // opened the connection sends the handshake first.
                // The handshake stands before every other message: a
                // peer that reads another message first does not read
                // the handshake at all.
                self.outgoing.push_front(self.handshake.clone());
                self.handshake_written = true;
            }
            self.flush()?;
            self.fill()?;
            if self.incoming.len() < peer::HANDSHAKE_LEN {
                self.check_deadline()?;
                return Ok(false);
            }
            let handshake = peer::Handshake::decode(&self.incoming[..peer::HANDSHAKE_LEN])?;
            // A peer that answers with another content is not a peer of
            // this content: the client asked for one content and the
            // peer names another one.
            if let Some(expected) = self.expected_hash {
                if handshake.info_hash != expected {
                    self.state = ConnectionState::Closed;
                    return Err(Error::Protocol(
                        "the peer answered for another content".into(),
                    ));
                }
            }
            self.peer_id = Some(handshake.peer_id);
            self.remote_info_hash = Some(handshake.info_hash);
            // The peer announces the extensions that it speaks in the
            // reserved bytes of its handshake.
            self.remote_extensions = handshake.supports_extensions();
            self.incoming.drain(..peer::HANDSHAKE_LEN);
            // The client answers a peer that opened the connection: the
            // handshake is a dialogue, and a peer that waits for the
            // handshake of the client says nothing else.
            if self.accepted {
                let answer = peer::Handshake::new(handshake.info_hash, self.local_peer_id)
                    .with_extensions()
                    .with_dht()
                    .encode();
                self.outgoing.push_front(answer);
                self.handshake_written = true;
            }
            self.state = ConnectionState::Ready;
            // The messages that waited for the handshake go now: the
            // handshake stands before them.
            while let Some(bytes) = self.pending.pop_front() {
                self.outgoing.push_back(bytes);
            }
        }
        self.flush()?;
        self.fill()?;
        // The messages are read out of the buffer as long as there is a
        // whole one in it.
        while let Some((message, used)) = peer::decode(&self.incoming)? {
            self.incoming.drain(..used);
            self.messages.push_back(message);
        }
        Ok(self.state == ConnectionState::Ready)
    }

    /// Refuse the connection when it took too long.
    fn check_deadline(&mut self) -> Result<()> {
        self.polls += 1;
        if self.polls > MAX_HANDSHAKE_POLLS {
            self.state = ConnectionState::Closed;
            return Err(Error::Protocol(
                "the peer did not finish the handshake in time".into(),
            ));
        }
        Ok(())
    }

    /// Close the connection.
    pub fn close(&mut self) {
        self.state = ConnectionState::Closed;
        self.stream = None;
    }

    /// The number of the bytes that the peer sent and that were not read
    /// as a message yet.
    pub fn buffered(&self) -> usize {
        self.incoming.len()
    }
}

/// The answer of an HTTP tracker, read from the bytes of the answer.
///
/// The answer of a tracker is a message of HTTP whose body is a bencoded
/// dictionary.  The reader takes the status of the answer and the body
/// and refuses an answer that is not whole.
pub fn parse_http_answer(bytes: &[u8]) -> Result<(u16, Vec<u8>)> {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::Protocol("the answer of the tracker has no header".into()))?;
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| Error::Protocol("the header of the answer is not text".into()))?;
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::Protocol("the answer of the tracker is empty".into()))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| Error::Protocol("the answer of the tracker has no status".into()))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = match line.split_once(':') {
            Some(pair) => pair,
            None => continue,
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let body = &bytes[header_end + 4..];
    if chunked {
        return Err(Error::Protocol(
            "the tracker answers with a chunked body that the client does not read".into(),
        ));
    }
    match length {
        Some(length) => {
            if body.len() < length {
                return Err(Error::Protocol(
                    "the answer of the tracker is not whole yet".into(),
                ));
            }
            Ok((status, body[..length].to_vec()))
        }
        None => Ok((status, body.to_vec())),
    }
}

/// The bytes of the request of an HTTP tracker.
///
/// The tracker is asked with the address of the client in the query, so
/// that it can answer with the peers that are reachable.
pub fn http_request(host: &str, path: &str, query: &str) -> Vec<u8> {
    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: BlackBox/0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    request.into_bytes()
}

/// The address of a tracker, read from its URL.
///
/// The URL of a tracker names the scheme, the host, the port and the
/// path of the announcement.  The port has a default for every scheme.
pub fn tracker_address(url: &str) -> Result<(TrackerKind, String, u16, String)> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| Error::InvalidArgument("the tracker has no scheme".into()))?;
    let kind = match scheme.to_ascii_lowercase().as_str() {
        "udp" => TrackerKind::Udp,
        "http" => TrackerKind::Http,
        "https" => TrackerKind::Https,
        other => {
            return Err(Error::InvalidArgument(format!(
                "the tracker speaks the unknown scheme {other}"
            )))
        }
    };
    let (authority, path) = match rest.find('/') {
        Some(position) => (&rest[..position], &rest[position..]),
        None => (rest, "/"),
    };
    // The address of the tracker may hold a user name and a password,
    // which the client does not send: they are dropped.
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    let default_port = match kind {
        TrackerKind::Udp => 80,
        TrackerKind::Http => 80,
        TrackerKind::Https => 443,
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| Error::InvalidArgument("the port of the tracker is not a number".into()))?;
            (host.to_string(), port)
        }
        None => (authority.to_string(), default_port),
    };
    if host.is_empty() {
        return Err(Error::InvalidArgument("the tracker has no host".into()));
    }
    Ok((kind, host, port, path.to_string()))
}

/// The address of a peer, read from the text of an address.
pub fn peer_address(text: &str) -> Result<SocketAddr> {
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| Error::InvalidArgument("the address of the peer has no port".into()))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| Error::InvalidArgument("the port of the peer is not a number".into()))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let address = crate::net::resolve(host)?;
    Ok(SocketAddr::new(address, port))
}

/// The bytes of the answer of a peer, read as a bencoded dictionary.
///
/// The answer of the tracker is a dictionary; the reader is used by the
/// tests and by the tools that read the answers of a tracker.
pub fn decode_tracker_body(body: &[u8]) -> Result<bencode::Value> {
    bencode::decode(body)
}

/// Read the peers of an HTTP tracker out of its answer.
pub fn read_http_peers(body: &[u8]) -> Result<Vec<tracker::Peer>> {
    Ok(tracker::parse_http_answer(body)?.peers)
}

/// The address of a host, with the port that the tracker named.
pub fn resolve_with_port(host: &str, port: u16) -> Result<SocketAddr> {
    let address = crate::net::resolve(host)?;
    Ok(SocketAddr::new(address, port))
}

/// Connect to a host with a timeout.
///
/// The helper is used by the trackers and by the peers that are named by
/// a name and not by an address.
pub fn connect_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let mut last = Error::Io(std::io::Error::from(ErrorKind::AddrNotAvailable));
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Error::Io(error),
        }
    }
    Err(last)
}

/// Read the bytes that a stream holds, until it is closed or the limit
/// is reached.
///
/// The helper is used by the HTTP tracker: the answer of a tracker is
/// small and the client reads it whole.
pub fn read_to_end(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                out.extend_from_slice(&buffer[..read]);
                if out.len() > limit {
                    return Err(Error::Protocol(
                        "the answer of the peer is longer than the bound".into(),
                    ));
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(Error::Io(error)),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_of_a_tracker_is_read() {
        let body = b"d8:intervali1800e5:peers6:\x01\x02\x03\x04\x00\x50e";
        let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: ".to_vec();
        answer.extend_from_slice(body.len().to_string().as_bytes());
        answer.extend_from_slice(b"\r\n\r\n");
        answer.extend_from_slice(body);
        let (status, parsed) = parse_http_answer(&answer).unwrap();
        assert_eq!(status, 200);
        assert_eq!(parsed, body);
        let peers = read_http_peers(&parsed).unwrap();
        assert_eq!(peers.len(), 1);
    }

    #[test]
    fn an_answer_that_is_not_whole_is_refused() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
        assert!(parse_http_answer(answer).is_err());
        // An answer without a header is refused as well.
        assert!(parse_http_answer(b"nothing").is_err());
    }

    #[test]
    fn a_chunked_answer_is_refused() {
        let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(parse_http_answer(answer).is_err());
    }

    #[test]
    fn the_request_of_a_tracker_is_written() {
        let request = http_request("tracker.example", "/announce", "info_hash=aa");
        let text = String::from_utf8(request).unwrap();
        assert!(text.starts_with("GET /announce?info_hash=aa HTTP/1.1\r\n"));
        assert!(text.contains("Host: tracker.example\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn the_listener_waits_for_the_peers() {
        let listener = PeerListener::bind(0).unwrap();
        // The port zero lets the system choose one: the client tells
        // the trackers and the table on which port it waits.
        assert!(listener.port() > 0);
        // Nobody opened the door: there is nothing to take.
        assert!(listener.accept().unwrap().is_none());
    }

    #[test]
    fn a_peer_that_opens_a_connection_is_taken() {
        let listener = PeerListener::bind(0).unwrap();
        let port = listener.port();
        let peer = std::thread::spawn(move || {
            std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        });
        let mut taken = false;
        for _ in 0..100 {
            if listener.accept().unwrap().is_some() {
                taken = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(taken);
        let _ = peer.join();
    }

    #[test]
    fn a_peer_that_opens_a_connection_gets_a_handshake() {
        // The handshake is a dialogue: a peer that opens the connection
        // sends its handshake and waits for the one of the client.  A
        // client that does not answer leaves the peer waiting for ever.
        let listener = PeerListener::bind(0).unwrap();
        let port = listener.port();
        let peer = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .write_all(
                    &peer::Handshake::new([7u8; 20], [3u8; 20])
                        .encode(),
                )
                .unwrap();
            // The client answers with a handshake of its own.
            let mut answer = [0u8; peer::HANDSHAKE_LEN];
            socket.read_exact(&mut answer).unwrap();
            peer::Handshake::decode(&answer).unwrap()
        });
        let mut connection = None;
        for _ in 0..100 {
            if let Some((address, stream)) = listener.accept().unwrap() {
                connection = Some(PeerConnection::accept(stream, address, [9u8; 20]).unwrap());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut connection = connection.expect("the peer was taken");
        for _ in 0..100 {
            if connection.poll().unwrap() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // The content that the peer asked for is the content of the
        // answer.
        assert_eq!(connection.remote_info_hash(), Some([7u8; 20]));
        let answer = peer.join().unwrap();
        assert_eq!(answer.info_hash, [7u8; 20]);
        assert_eq!(answer.peer_id, [9u8; 20]);
    }

    #[test]
    fn the_handshake_stands_before_the_messages_of_the_client() {
        // A peer that opens the connection sends its handshake and waits
        // for the one of the client.  The messages of the client wait
        // for it: a peer that reads a message before the handshake
        // reads it as a handshake and does not understand it.
        let listener = PeerListener::bind(0).unwrap();
        let port = listener.port();
        let peer = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .write_all(&peer::Handshake::new([7u8; 20], [3u8; 20]).encode())
                .unwrap();
            // The handshake of the client comes first.
            let mut answer = [0u8; peer::HANDSHAKE_LEN];
            socket.read_exact(&mut answer).unwrap();
            peer::Handshake::decode(&answer).unwrap();
            // The message of the client stands behind it.  A handshake
            // that was written twice would be read here as a message.
            let mut frame = [0u8; 6];
            socket.read_exact(&mut frame).unwrap();
            frame
        });
        let mut connection = None;
        for _ in 0..100 {
            if let Some((address, stream)) = listener.accept().unwrap() {
                connection = Some(PeerConnection::accept(stream, address, [9u8; 20]).unwrap());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut connection = connection.expect("the peer was taken");
        // The client tells the peer which pieces it has before the
        // handshake is done: the message waits for it.
        connection
            .send(&peer::PeerMessage::Bitfield { bits: vec![0xff] })
            .unwrap();
        for _ in 0..100 {
            if connection.poll().unwrap() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let frame = peer.join().unwrap();
        // The frame is the length of the message, its number and its
        // bytes.
        assert_eq!(&frame[..4], &[0, 0, 0, 2]);
        assert_eq!(frame[4], 5);
        assert_eq!(frame[5], 0xff);
    }

    #[test]
    fn a_peer_that_speaks_the_extensions_is_told_that_the_client_speaks_them_too() {
        // A peer that announces the extension protocol expects the
        // extended handshake of the client: a peer that does not get it
        // does not send the plan of a magnet link.
        let listener = PeerListener::bind(0).unwrap();
        let port = listener.port();
        let handle = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .write_all(
                    &peer::Handshake::new([7u8; 20], [3u8; 20])
                        .with_extensions()
                        .encode(),
                )
                .unwrap();
            let mut answer = [0u8; peer::HANDSHAKE_LEN];
            socket.read_exact(&mut answer).unwrap();
        });
        let mut connection = None;
        for _ in 0..100 {
            if let Some((address, stream)) = listener.accept().unwrap() {
                connection = Some(PeerConnection::accept(stream, address, [9u8; 20]).unwrap());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut connection = connection.expect("the peer was taken");
        for _ in 0..100 {
            if connection.poll().unwrap() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // The peer speaks the extension protocol, therefore the client
        // has to send its extended handshake.
        assert!(connection.remote_supports_extensions());
        assert!(connection.needs_extended_handshake());
        connection
            .send(&peer::PeerMessage::Extended {
                id: peer::EXTENDED_HANDSHAKE_ID,
                payload: peer::encode_extended_handshake(None, peer::CLIENT_VERSION),
            })
            .unwrap();
        // The handshake is sent once for every peer.
        assert!(!connection.needs_extended_handshake());
        handle.join().unwrap();
    }

    #[test]
    fn a_peer_that_does_not_speak_the_extensions_is_not_asked_for_them() {
        // A peer that does not announce the extension protocol must not
        // receive the extended handshake of the client.
        let listener = PeerListener::bind(0).unwrap();
        let port = listener.port();
        let handle = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .write_all(&peer::Handshake::new([7u8; 20], [3u8; 20]).encode())
                .unwrap();
            let mut answer = [0u8; peer::HANDSHAKE_LEN];
            socket.read_exact(&mut answer).unwrap();
        });
        let mut connection = None;
        for _ in 0..100 {
            if let Some((address, stream)) = listener.accept().unwrap() {
                connection = Some(PeerConnection::accept(stream, address, [9u8; 20]).unwrap());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut connection = connection.expect("the peer was taken");
        for _ in 0..100 {
            if connection.poll().unwrap() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!connection.remote_supports_extensions());
        assert!(!connection.needs_extended_handshake());
        handle.join().unwrap();
    }

    #[test]
    fn the_address_of_a_tracker_is_read() {
        let (kind, host, port, path) =
            tracker_address("udp://tracker.example:1337/announce").unwrap();
        assert_eq!(kind, TrackerKind::Udp);
        assert_eq!(host, "tracker.example");
        assert_eq!(port, 1337);
        assert_eq!(path, "/announce");

        let (kind, host, port, path) = tracker_address("http://tracker.example/ann").unwrap();
        assert_eq!(kind, TrackerKind::Http);
        assert_eq!(host, "tracker.example");
        assert_eq!(port, 80);
        assert_eq!(path, "/ann");

        // A tracker without a path announces at the root.
        let (_, _, _, path) = tracker_address("http://tracker.example").unwrap();
        assert_eq!(path, "/");

        // A tracker that asks for TLS is told apart from one that speaks
        // plain HTTP, and its port is the one of TLS.
        let (kind, host, port, path) = tracker_address("https://tracker.example/ann").unwrap();
        assert_eq!(kind, TrackerKind::Https);
        assert_eq!(host, "tracker.example");
        assert_eq!(port, 443);
        assert_eq!(path, "/ann");

        // The scheme of a tracker that the client does not know is
        // refused.
        assert!(tracker_address("wss://tracker.example").is_err());
        assert!(tracker_address("tracker.example").is_err());
    }

    #[test]
    fn the_address_of_a_peer_is_read() {
        let address = peer_address("127.0.0.1:6881").unwrap();
        assert_eq!(address.port(), 6881);
        assert!(peer_address("127.0.0.1").is_err());
        assert!(peer_address("127.0.0.1:70000").is_err());
    }
}

//! The distributed hash table of BEP 5.
//!
//! The table is the second way to find the peers of a content: the
//! tracker knows every peer of a swarm, the table knows the peers that
//! announced a content and the nodes that are close to its identifier.
//!
//! The protocol of the table is the **key RPC**: a query is a bencoded
//! dictionary and the answer is a bencoded dictionary, both sent over
//! UDP.  The client asks a node for the peers of a content
//! (`get_peers`), for the nodes that are close to an identifier
//! (`find_node`) and it announces itself (`announce_peer`).
//!
//! The table is **not** anonymous: a node of the table sees the address
//! of the client and the identifier of the content that the client asks
//! for.  A client that wants to stay anonymous does not use the table.

use crate::bt::bencode::{self, Value};
use crate::bt::metainfo::INFO_HASH_LEN;
use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

/// The identifier of the node of the client.
pub const NODE_ID_LEN: usize = 20;

/// The address of a node of the table.
///
/// The node is not a tracker: the client does not announce itself to it
/// as if it were, and the table of the peers has its own list of the
/// nodes that it starts with.
pub const BOOTSTRAP_URL: &str = "dht://router.bittorrent.com:6881";

/// The nodes that the table of a client starts with.
///
/// The list is the one that the protocol names: a client that starts
/// with an empty table has nobody to ask.
pub const BOOTSTRAP_NODES: &[(&str, u16)] = &[
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
];

/// The kind of a query of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    /// The client asks for the peers of a content.
    GetPeers,
    /// The client asks for the nodes that are close to an identifier.
    FindNode,
    /// The client announces itself as a peer of a content.
    AnnouncePeer,
    /// The client asks for the nodes that are close to the identifier of
    /// the node itself.
    Ping,
}

impl QueryKind {
    /// The name of the query, as the protocol writes it.
    pub fn name(self) -> &'static str {
        match self {
            QueryKind::GetPeers => "get_peers",
            QueryKind::FindNode => "find_node",
            QueryKind::AnnouncePeer => "announce_peer",
            QueryKind::Ping => "ping",
        }
    }

    /// The name of the query of an answer.
    pub fn answer_name(self) -> &'static str {
        match self {
            QueryKind::GetPeers => "get_peers",
            QueryKind::FindNode => "find_node",
            QueryKind::AnnouncePeer => "announce_peer",
            QueryKind::Ping => "ping",
        }
    }
}

/// The query of the table that the client sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The kind of the query.
    pub kind: QueryKind,
    /// The number that the client chose for the query.
    ///
    /// The answer carries the same number, so that the client tells the
    /// answer of its own query from the answer of another one.
    pub transaction_id: u32,
    /// The identifier that the query is about.
    ///
    /// The identifier of the content for a question about the peers, the
    /// identifier that the client wants to be close to for a question
    /// about the nodes.
    pub info_hash: [u8; INFO_HASH_LEN],
    /// The identifier of the node of the client.
    pub node_id: [u8; NODE_ID_LEN],
    /// The port on which the client listens.
    pub port: u16,
    /// The token that the node gave to the client.
    ///
    /// The node has to be asked for the peers before the client may
    /// announce itself.
    pub token: Option<String>,
}

impl Query {
    /// The bytes of the query.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries = Vec::new();
        entries.push(entry(b"t", Value::Bytes(self.transaction_id.to_string().into_bytes())));
        entries.push(entry(b"y", Value::Bytes(self.kind.name().as_bytes().to_vec())));
        entries.push(entry(b"q", Value::Bytes(self.kind.name().as_bytes().to_vec())));
        match self.kind {
            QueryKind::GetPeers => {
                let mut arguments = Vec::new();
                arguments.push(entry(b"info_hash", Value::Bytes(self.info_hash.to_vec())));
                arguments.push(entry(b"node_id", Value::Bytes(self.node_id.to_vec())));
                entries.push(entry(b"a", Value::Dict(arguments)));
            }
            QueryKind::FindNode => {
                // The question of the nodes is about an identifier and
                // not about a content: the identifier is the target of
                // the question.
                let mut arguments = Vec::new();
                arguments.push(entry(b"target", Value::Bytes(self.info_hash.to_vec())));
                arguments.push(entry(b"node_id", Value::Bytes(self.node_id.to_vec())));
                entries.push(entry(b"a", Value::Dict(arguments)));
            }
            QueryKind::AnnouncePeer => {
                let mut arguments = Vec::new();
                arguments.push(entry(b"info_hash", Value::Bytes(self.info_hash.to_vec())));
                arguments.push(entry(b"port", Value::Int(self.port as i64)));
                arguments.push(entry(
                    b"token",
                    Value::Bytes(self.token.clone().unwrap_or_default().into_bytes()),
                ));
                arguments.push(entry(b"node_id", Value::Bytes(self.node_id.to_vec())));
                arguments.push(entry(b"implied_port", Value::Int(self.port as i64)));
                entries.push(entry(b"a", Value::Dict(arguments)));
            }
            QueryKind::Ping => {
                let mut arguments = Vec::new();
                arguments.push(entry(b"id", Value::Bytes(self.node_id.to_vec())));
                entries.push(entry(b"a", Value::Dict(arguments)));
            }
        }
        bencode::encode(&Value::Dict(entries))
    }
}

/// Build an entry of a dictionary.
fn entry(key: &[u8], value: Value) -> bencode::Entry {
    bencode::Entry {
        key: key.to_vec(),
        value,
        span: 0..0,
    }
}

/// The answer of the table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// The number of the query that the answer belongs to.
    pub transaction_id: String,
    /// The kind of the query that the answer belongs to.
    pub kind: String,
    /// The nodes that the answer names.
    pub nodes: Vec<Node>,
    /// The peers that the answer names.
    pub peers: Vec<SocketAddr>,
    /// The token that the answer carries.
    ///
    /// The client needs the token to announce itself to the node.
    pub token: Option<String>,
}

/// A node of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    /// The address of the node.
    pub address: SocketAddr,
    /// The identifier of the node.
    pub node_id: [u8; NODE_ID_LEN],
}

/// Read the answer of the table.
pub fn parse_answer(data: &[u8]) -> Result<Answer> {
    let value = bencode::decode(data)?;
    let entries = value
        .as_dict()
        .ok_or_else(|| Error::Protocol("the answer of the node is not a dictionary".into()))?;
    let transaction_id = entries
        .iter()
        .find(|entry| entry.has_key(b"t"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();
    let kind = entries
        .iter()
        .find(|entry| entry.has_key(b"y"))
        .and_then(|entry| entry.value.as_bytes())
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();
    let mut answer = Answer {
        transaction_id,
        kind,
        nodes: Vec::new(),
        peers: Vec::new(),
        token: None,
    };
    let body = entries
        .iter()
        .find(|entry| entry.has_key(b"r"))
        .and_then(|entry| entry.value.as_dict())
        .ok_or_else(|| Error::Protocol("the answer of the node has no body".into()))?;
    if let Some(token) = body
        .iter()
        .find(|entry| entry.has_key(b"token"))
        .and_then(|entry| entry.value.as_bytes())
    {
        answer.token = Some(String::from_utf8_lossy(token).into_owned());
    }
    if let Some(values) = body
        .iter()
        .find(|entry| entry.has_key(b"values"))
        .and_then(|entry| entry.value.as_list())
    {
        for value in values {
            if let Some(bytes) = value.as_bytes() {
                // The compact form of a peer is six bytes: the address
                // and the port.
                if bytes.len() == 6 {
                    let address = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                    let port = u16::from_be_bytes([bytes[4], bytes[5]]);
                    answer
                        .peers
                        .push(SocketAddr::new(address.into(), port));
                }
            }
        }
    }
    if let Some(values) = body
        .iter()
        .find(|entry| entry.has_key(b"nodes"))
        .and_then(|entry| entry.value.as_list())
    {
        for value in values {
            let bytes = match value.as_bytes() {
                Some(bytes) => bytes,
                None => continue,
            };
            // A node is twenty bytes of identifier and six bytes of
            // address.
            if bytes.len() < NODE_ID_LEN + 6 {
                continue;
            }
            let mut node_id = [0u8; NODE_ID_LEN];
            node_id.copy_from_slice(&bytes[..NODE_ID_LEN]);
            let offset = NODE_ID_LEN;
            let address = Ipv4Addr::new(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            );
            let port = u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]);
            answer.nodes.push(Node {
                address: SocketAddr::new(address.into(), port),
                node_id,
            });
        }
    }
    Ok(answer)
}

/// The bytes of an error of the table.
pub fn encode_error(code: u8, message: &str) -> Vec<u8> {
    let entries = vec![
        entry(b"t", Value::Bytes(b"".to_vec())),
        entry(b"y", Value::Bytes(b"e".to_vec())),
        entry(
            b"e",
            Value::List(vec![
                Value::Int(code as i64),
                Value::Bytes(message.as_bytes().to_vec()),
            ]),
        ),
    ];
    bencode::encode(&Value::Dict(entries))
}


/// The distance of two identifiers, as the protocol measures it.
///
/// The distance is the difference of the bytes of the two identifiers:
/// the identifiers that share their first bytes are close to each other,
/// and the identifiers that differ in their first byte are far.
pub fn xor_distance(left: &[u8; NODE_ID_LEN], right: &[u8; NODE_ID_LEN]) -> [u8; NODE_ID_LEN] {
    let mut out = [0u8; NODE_ID_LEN];
    for index in 0..NODE_ID_LEN {
        out[index] = left[index] ^ right[index];
    }
    out
}

/// Whether the first identifier is closer to the target than the second.
pub fn is_closer(
    left: &[u8; NODE_ID_LEN],
    right: &[u8; NODE_ID_LEN],
    target: &[u8; NODE_ID_LEN],
) -> bool {
    xor_distance(left, target) < xor_distance(right, target)
}

/// Whether an identifier is the one of a node that the client does not
/// know.
///
/// A node that is heard of in the question of a bootstrap does not name
/// its identifier: the client holds it with an identifier of zeros until
/// the node answers.  Such an identifier is not the distance of the
/// node: it is the distance of a node that does not exist.
pub fn is_unknown_id(id: &[u8; NODE_ID_LEN]) -> bool {
    id.iter().all(|byte| *byte == 0)
}

/// The number of the queries that the client sends for one content.
///
/// A client that walks the whole table asks every node of it: the
/// number of the queries is bounded, and the client stops at the nodes
/// that are close enough.
pub const MAX_QUERIES_PER_LOOKUP: u32 = 64;

/// The number of the nodes that the client asks for the peers of a
/// content at the same time.
pub const MAX_QUERIES_PER_TARGET: usize = 8;

/// The number of nodes that the table of the client holds.
///
/// The table is bounded: a client that keeps every node that it hears
/// of grows without an end and asks a table that is not close to the
/// content that it wants.
pub const MAX_NODES: usize = 128;

/// The number of the queries that the client waits for at the same time.
pub const MAX_PENDING: usize = 32;

/// The number of the peers that the client remembers for one content.
pub const MAX_PEERS_PER_CONTENT: usize = 64;

/// The number of the answers that the client reads in one round.
pub const MAX_ANSWERS_PER_ROUND: usize = 16;

/// A query that the client waits for.
#[derive(Clone, Debug)]
struct Pending {
    /// The number of the query.
    transaction_id: u32,
    /// The kind of the query.
    kind: QueryKind,
    /// The content that the query is about.
    info_hash: [u8; INFO_HASH_LEN],
    /// The number of the rounds that the client waited for the answer.
    age: u32,
    /// Whether the client wants the peers of the content afterwards.
    ///
    /// A question about the nodes that are close to a content is
    /// answered with nodes; the client asks those nodes for the peers
    /// of the content in a second question.
    wants_peers: bool,
    /// The identifier that the client looks for.
    target: [u8; NODE_ID_LEN],
    /// The identifier of the node that the client asked.
    ///
    /// A node that is closer to the target than this one is asked as
    /// well: the client walks the table towards the content.
    asked: [u8; NODE_ID_LEN],
}

/// The client of the distributed hash table.
///
/// The client keeps a small table of the nodes that it heard of, asks
/// them for the peers of a content and announces itself to them.  The
/// table is **not** anonymous: every node that the client talks to sees
/// its address and the identifier of the content that it asks for.
pub struct DhtClient {
    /// The identifier of the node of the client.
    node_id: [u8; NODE_ID_LEN],
    /// The port on which the client listens for the peers.
    port: u16,
    /// The socket that the queries travel through.
    socket: UdpSocket,
    /// The nodes that the client knows.
    nodes: Vec<Node>,
    /// The queries that the client waits for.
    pending: Vec<Pending>,
    /// The peers that the client found, by content.
    peers: BTreeMap<[u8; INFO_HASH_LEN], Vec<SocketAddr>>,
    /// The token that every node gave for every content.
    ///
    /// A token belongs to the node that gave it **and** to the content
    /// that it was given for: a token of one content is not a token of
    /// another one.
    tokens: BTreeMap<(SocketAddr, [u8; INFO_HASH_LEN]), String>,
    /// The number of the next query.
    transaction: u32,
    /// Whether the client already asked the nodes that it starts with.
    bootstrapped: bool,
    /// The identifier that the client looks for.
    ///
    /// The nodes of the table are ordered by their distance to it: the
    /// node that is the closest one is asked first.
    target: [u8; NODE_ID_LEN],
    /// The number of the queries that the client may still send for the
    /// identifier that it looks for.
    queries_left: u32,
}

impl DhtClient {
    /// Open the client of the table.
    ///
    /// The socket of the table is opened on the port that the client
    /// listens on for the peers: a node that is asked for the peers of
    /// a content wants to reach the client afterwards.
    pub fn new(port: u16) -> Result<DhtClient> {
        let socket = UdpSocket::bind(("0.0.0.0", port))?;
        let entropy = crate::crypto::os_entropy(NODE_ID_LEN)?;
        let mut node_id = [0u8; NODE_ID_LEN];
        node_id.copy_from_slice(&entropy);
        Ok(DhtClient {
            node_id,
            port,
            socket,
            nodes: Vec::new(),
            pending: Vec::new(),
            peers: BTreeMap::new(),
            tokens: BTreeMap::new(),
            transaction: 0,
            bootstrapped: false,
            target: [0u8; NODE_ID_LEN],
            queries_left: 0,
        })
    }

    /// The identifier of the node of the client.
    pub fn node_id(&self) -> [u8; NODE_ID_LEN] {
        self.node_id
    }

    /// The number of the nodes that the client knows.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// The number of the peers that the client found for the content.
    pub fn peer_count(&self, info_hash: &[u8; INFO_HASH_LEN]) -> usize {
        self.peers.get(info_hash).map(|list| list.len()).unwrap_or(0)
    }

    /// Ask the nodes that the client starts with whether they are there.
    ///
    /// A client that starts with an empty table has nobody to ask: the
    /// nodes that the protocol names are asked first.
    pub fn bootstrap(&mut self) -> Result<()> {
        if self.bootstrapped {
            return Ok(());
        }
        self.bootstrapped = true;
        // The walk over the table starts at the identifier of the
        // client itself: the budget of the queries is renewed for it.
        self.target = self.node_id;
        self.queries_left = MAX_QUERIES_PER_LOOKUP;
        for &(host, port) in BOOTSTRAP_NODES {
            let addresses = resolve(host, port)?;
            for address in addresses {
                self.remember_node(Node {
                    address,
                    node_id: [0u8; NODE_ID_LEN],
                });
                // The client asks for the nodes that are close to its
                // own identifier: the table grows around it.
                let query = self.query(QueryKind::FindNode, self.node_id, None);
                self.send(&query, address, false)?;
            }
        }
        Ok(())
    }

    /// Ask the nodes of the table for the peers of a content.
    ///
    /// The nodes of the table are asked twice: the peers of the content
    /// are asked for directly, and the nodes that are close to the
    /// content are asked for, so that the table grows around the
    /// content that the client wants.
    pub fn get_peers(&mut self, info_hash: [u8; INFO_HASH_LEN]) -> Result<()> {
        self.bootstrap()?;
        // The client looks for the content: the nodes of the table are
        // ordered by their distance to it, and the closest ones are
        // asked first.  The table is sorted again: the order of the
        // nodes of the last identifier says nothing about the order of
        // the nodes of this one.
        self.target = info_hash;
        self.sort_nodes();
        self.queries_left = MAX_QUERIES_PER_LOOKUP;
        let mut asked = 0usize;
        for node in self.nodes.clone() {
            if self.pending.len() >= MAX_PENDING || self.queries_left == 0 {
                break;
            }
            if asked >= MAX_QUERIES_PER_TARGET {
                break;
            }
            // Every node is asked for the peers of the content and for
            // the nodes that are close to it: the answer of the second
            // question names the nodes that the client asks next.
            let query = self.query(QueryKind::GetPeers, info_hash, None);
            self.send(&query, node.address, false)?;
            let query = self.query(QueryKind::FindNode, info_hash, None);
            self.send(&query, node.address, true)?;
            asked += 1;
        }
        Ok(())
    }

    /// Announce the client to the nodes that gave it a token.
    pub fn announce(&mut self, info_hash: [u8; INFO_HASH_LEN]) -> Result<()> {
        let targets: Vec<(SocketAddr, String)> = self
            .nodes
            .iter()
            .filter_map(|node| {
                self.tokens
                    .get(&(node.address, info_hash))
                    .map(|token| (node.address, token.clone()))
            })
            .take(MAX_PENDING)
            .collect();
        for (address, token) in targets {
            if self.pending.len() >= MAX_PENDING {
                break;
            }
            let query = self.query(QueryKind::AnnouncePeer, info_hash, Some(token));
            self.send(&query, address, false)?;
        }
        Ok(())
    }

    /// Read the answers that are there and forget the old queries.
    ///
    /// The client reads a bounded number of answers in one round: a node
    /// that floods the client must not be able to keep it busy for ever.
    pub fn poll(&mut self) -> Result<()> {
        self.socket.set_read_timeout(Some(std::time::Duration::from_millis(1)))?;
        let mut buffer = [0u8; 4096];
        let mut read = 0;
        while read < MAX_ANSWERS_PER_ROUND {
            match self.socket.recv_from(&mut buffer) {
                Ok((length, from)) => {
                    read += 1;
                    self.handle(&buffer[..length], from);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => break,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        // A query that nobody answered for a long time is forgotten: the
        // client does not wait for a node that is gone.
        for pending in self.pending.iter_mut() {
            pending.age += 1;
        }
        self.pending.retain(|pending| pending.age < 8);
        Ok(())
    }

    /// The peers that the client found for the content and forgets them.
    ///
    /// The peers are given to the swarm of the content, and the swarm
    /// keeps the ones that it does not know yet.
    pub fn take_peers(&mut self, info_hash: &[u8; INFO_HASH_LEN]) -> Vec<SocketAddr> {
        self.peers.remove(info_hash).unwrap_or_default()
    }

    /// Handle an answer of a node.
    fn handle(&mut self, data: &[u8], from: SocketAddr) {
        let Ok(answer) = parse_answer(data) else {
            return;
        };
        // The answer is only read when it belongs to a query that the
        // client is waiting for: a node that sends an answer out of the
        // blue does not fill the table of the client.
        let Ok(transaction) = answer.transaction_id.parse::<u32>() else {
            return;
        };
        let Some(index) = self
            .pending
            .iter()
            .position(|pending| pending.transaction_id == transaction)
        else {
            return;
        };
        let pending = self.pending.remove(index);
        // The node that answered is a node of the table, even when it
        // named no other node.
        self.remember_node(Node {
            address: from,
            node_id: [0u8; NODE_ID_LEN],
        });
        // The nodes are read by reference: the answer is read again
        // below, for the nodes that are closer to the content.
        for node in &answer.nodes {
            self.remember_node(*node);
        }
        if let Some(token) = answer.token {
            // The token belongs to the content that the question was
            // about: a token of one content is not a token of another
            // one.
            self.tokens.insert((from, pending.info_hash), token);
        }
        for peer in answer.peers {
            let list = self.peers.entry(pending.info_hash).or_default();
            if !list.contains(&peer) && list.len() < MAX_PEERS_PER_CONTENT {
                list.push(peer);
            }
        }
        // A node that answered a question about the nodes that are
        // close to a content knows the peers of that content: the client
        // asks it for them.
        if pending.wants_peers && pending.kind == QueryKind::FindNode {
            let query = self.query(QueryKind::GetPeers, pending.info_hash, None);
            let _ = self.send(&query, from, false);
        }
        // The nodes that the answer names are asked themselves: the
        // client does not stop at the node that it asked, it walks the
        // table towards the content.  A node that is closer to the
        // content than the node that was asked is asked first, and the
        // number of the queries is bounded, so that a node that names
        // the same node again does not keep the client busy.
        if pending.kind == QueryKind::FindNode {
            let mut closer: Vec<Node> = answer
                .nodes
                .iter()
                .copied()
                .filter(|node| is_closer(&node.node_id, &pending.asked, &pending.target))
                .collect();
            // The nodes that are the closest ones to the content are
            // asked first.
            let target = pending.target;
            closer.sort_by(|left, right| {
                xor_distance(&left.node_id, &target).cmp(&xor_distance(&right.node_id, &target))
            });
            for node in closer {
                if self.pending.len() >= MAX_PENDING || self.queries_left == 0 {
                    break;
                }
                let query = self.query(QueryKind::FindNode, pending.info_hash, None);
                if self.send(&query, node.address, true).is_err() {
                    continue;
                }
            }
        }
    }

    /// Remember a node of the table.
    ///
    /// The nodes are kept in the order of their distance to the
    /// identifier that the client looks for: the closest node is asked
    /// first, and the node that is the farthest one is the one that is
    /// forgotten when the table is full.
    fn remember_node(&mut self, node: Node) {
        // A node that the table already knows is not added again, but
        // its identifier may be learned later: a node that was heard of
        // in a bootstrap question has an identifier of zeros until it
        // answers, and a node whose identifier is of zeros sits at the
        // farthest end of the table.
        if let Some(index) = self.nodes.iter().position(|known| known.address == node.address) {
            if is_unknown_id(&self.nodes[index].node_id) && !is_unknown_id(&node.node_id) {
                self.nodes[index].node_id = node.node_id;
                self.sort_nodes();
            }
            return;
        }
        self.nodes.push(node);
        self.sort_nodes();
        if self.nodes.len() > MAX_NODES {
            // The node that is the farthest from the identifier is the
            // one that is forgotten.
            self.nodes.remove(self.nodes.len() - 1);
        }
    }

    /// Sort the nodes of the table by their distance to the identifier
    /// that the client looks for.
    ///
    /// The order of the table depends on the identifier: the nodes are
    /// asked for the content that the client wants, and the closest one
    /// is asked first.  The table is sorted again when the identifier
    /// changes, because the order of the nodes of the old identifier
    /// says nothing about the order of the nodes of the new one.
    fn sort_nodes(&mut self) {
        let target = self.target;
        self.nodes.sort_by(|left, right| {
            xor_distance(&left.node_id, &target).cmp(&xor_distance(&right.node_id, &target))
        });
    }

    /// Build a query with the next number of the client.
    fn query(
        &mut self,
        kind: QueryKind,
        info_hash: [u8; INFO_HASH_LEN],
        token: Option<String>,
    ) -> Query {
        self.transaction = self.transaction.wrapping_add(1);
        Query {
            kind,
            transaction_id: self.transaction,
            info_hash,
            node_id: self.node_id,
            port: self.port,
            token,
        }
    }

    /// Send a query to a node.
    fn send(
        &mut self,
        query: &Query,
        address: SocketAddr,
        wants_peers: bool,
    ) -> Result<()> {
        let bytes = query.encode();
        self.socket.send_to(&bytes, address)?;
        if self.pending.len() >= MAX_PENDING {
            self.pending.remove(0);
        }
        // The identifier of the node that is asked is the one of the
        // table: a node that the client does not know the identifier of
        // is asked with an identifier of zeros, and the client cannot
        // tell whether it is closer to the target than the node that it
        // asked before.
        let asked = self
            .nodes
            .iter()
            .find(|node| node.address == address)
            .map(|node| node.node_id)
            .unwrap_or([0u8; NODE_ID_LEN]);
        self.pending.push(Pending {
            transaction_id: query.transaction_id,
            kind: query.kind,
            info_hash: query.info_hash,
            age: 0,
            wants_peers,
            target: self.target,
            asked,
        });
        self.queries_left = self.queries_left.saturating_sub(1);
        Ok(())
    }
}

/// The addresses of a host of the table.
fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(Error::Io)?
        .filter(|address| address.is_ipv4())
        .collect::<Vec<SocketAddr>>();
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query of the table.
    fn query(kind: QueryKind) -> Query {
        Query {
            kind,
            transaction_id: 7,
            info_hash: [1u8; 20],
            node_id: [2u8; 20],
            port: 6881,
            token: None,
        }
    }

    #[test]
    fn a_query_of_the_table_is_written_and_read_back() {
        for kind in [
            QueryKind::GetPeers,
            QueryKind::FindNode,
            QueryKind::AnnouncePeer,
            QueryKind::Ping,
        ] {
            let bytes = query(kind).encode();
            let value = bencode::decode(&bytes).unwrap();
            let entries = value.as_dict().unwrap();
            let name = entries
                .iter()
                .find(|entry| entry.has_key(b"y"))
                .and_then(|entry| entry.value.as_bytes())
                .unwrap();
            assert_eq!(name, kind.name().as_bytes());
            // The number of the query travels with it.
            let transaction = entries
                .iter()
                .find(|entry| entry.has_key(b"t"))
                .and_then(|entry| entry.value.as_bytes())
                .unwrap();
            assert_eq!(transaction, b"7");
        }
    }

    #[test]
    fn the_answer_of_the_table_is_read() {
        // An answer that names a peer and a token.
        let mut answer = Vec::new();
        answer.push(b'd');
        answer.extend_from_slice(b"1:r");
        answer.push(b'd');
        answer.extend_from_slice(b"5:token6:abcdef");
        answer.extend_from_slice(b"6:valuesl");
        answer.extend_from_slice(b"6:\x01\x02\x03\x04\x00\x50");
        answer.push(b'e');
        answer.push(b'e');
        answer.extend_from_slice(b"1:t1:7");
        answer.extend_from_slice(b"1:y9:get_peers");
        answer.push(b'e');
        let parsed = parse_answer(&answer).unwrap();
        assert_eq!(parsed.transaction_id, "7");
        assert_eq!(parsed.kind, "get_peers");
        assert_eq!(parsed.token.as_deref(), Some("abcdef"));
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].port(), 80);
    }

    #[test]
    fn the_nodes_of_the_answer_are_read() {
        let mut node = vec![9u8; 20];
        node.extend_from_slice(&[192, 168, 0, 1, 0x1a, 0x0b]);
        let mut answer = Vec::new();
        answer.push(b'd');
        answer.extend_from_slice(b"1:r");
        answer.push(b'd');
        answer.extend_from_slice(b"5:nodesl");
        answer.extend_from_slice(node.len().to_string().as_bytes());
        answer.push(b':');
        answer.extend_from_slice(&node);
        answer.push(b'e');
        answer.push(b'e');
        answer.extend_from_slice(b"1:t1:1");
        answer.extend_from_slice(b"1:y9:find_node");
        answer.push(b'e');
        let parsed = parse_answer(&answer).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].address.port(), 6667);
        assert_eq!(parsed.nodes[0].node_id, [9u8; 20]);
    }

    #[test]
    fn the_client_of_the_table_opens_its_socket() {
        // The socket of the table is opened on a port that the system
        // chooses: the client of the table has an identifier of its own.
        let mut client = DhtClient::new(0).unwrap();
        assert_ne!([0u8; NODE_ID_LEN], client.node_id());
        assert_eq!(0, client.node_count());
        assert_eq!(0, client.peer_count(&[7u8; INFO_HASH_LEN]));
        assert!(client.take_peers(&[7u8; INFO_HASH_LEN]).is_empty());
        // Reading the answers of a table that nobody wrote to is not an
        // error: there is simply nothing there.
        client.poll().unwrap();
    }

    #[test]
    fn the_distance_of_two_identifiers_is_their_difference() {
        let mut left = [0u8; NODE_ID_LEN];
        let mut right = [0u8; NODE_ID_LEN];
        left[0] = 1;
        right[0] = 2;
        let distance = xor_distance(&left, &right);
        assert_eq!(distance[0], 3);
        // The distance of an identifier with itself is nothing.
        assert_eq!(xor_distance(&left, &left), [0u8; NODE_ID_LEN]);
        // The node that shares the first bytes of the target is the
        // closer one.
        let mut target = [0u8; NODE_ID_LEN];
        target[0] = 0;
        assert!(is_closer(&left, &right, &target));
        assert!(!is_closer(&right, &left, &target));
    }

    #[test]
    fn the_nodes_of_the_table_are_ordered_by_their_distance() {
        let mut client = DhtClient::new(0).unwrap();
        let target = [0u8; NODE_ID_LEN];
        client.target = target;
        // A node that is far from the target and a node that is close.
        let mut far = [0u8; NODE_ID_LEN];
        far[0] = 0xff;
        let mut close = [0u8; NODE_ID_LEN];
        close[0] = 0x01;
        client.remember_node(Node {
            address: "127.0.0.1:1".parse().unwrap(),
            node_id: far,
        });
        client.remember_node(Node {
            address: "127.0.0.1:2".parse().unwrap(),
            node_id: close,
        });
        // The closest node is the first one: the client asks it first.
        assert_eq!(client.nodes[0].node_id, close);
        assert_eq!(client.nodes[1].node_id, far);
    }

    #[test]
    fn an_answer_that_is_broken_is_refused() {
        assert!(parse_answer(b"not bencode").is_err());
        assert!(parse_answer(b"i1e").is_err());
        // An answer without a body is refused.
        assert!(parse_answer(b"d1:t1:11:y1:ae").is_err());
    }

    #[test]
    fn the_table_is_sorted_again_when_the_target_changes() {
        let mut client = DhtClient::new(0).unwrap();
        let mut first = [0u8; NODE_ID_LEN];
        first[0] = 0x01;
        let mut second = [0u8; NODE_ID_LEN];
        second[0] = 0x02;
        client.target = [0u8; NODE_ID_LEN];
        client.remember_node(Node {
            address: "127.0.0.1:1".parse().unwrap(),
            node_id: first,
        });
        client.remember_node(Node {
            address: "127.0.0.1:2".parse().unwrap(),
            node_id: second,
        });
        assert_eq!(client.nodes[0].node_id, first);
        // The client looks for another content: the table is sorted by
        // the distance to the new identifier, and the other node is
        // the closer one now.
        let mut target = [0u8; NODE_ID_LEN];
        target[0] = 0x03;
        client.target = target;
        client.sort_nodes();
        assert_eq!(client.nodes[0].node_id, second);
        assert_eq!(client.nodes[1].node_id, first);
    }

    #[test]
    fn a_node_that_is_learned_gets_its_identifier() {
        let mut client = DhtClient::new(0).unwrap();
        client.target = [0u8; NODE_ID_LEN];
        // The node is heard of in the question of a bootstrap: its
        // identifier is not known yet.
        client.remember_node(Node {
            address: "127.0.0.1:1".parse().unwrap(),
            node_id: [0u8; NODE_ID_LEN],
        });
        assert_eq!(client.nodes.len(), 1);
        assert!(is_unknown_id(&client.nodes[0].node_id));
        // The node answers: the table holds it once, and the answer
        // gives it the identifier that it has.
        let mut learned = [0u8; NODE_ID_LEN];
        learned[0] = 0x07;
        client.remember_node(Node {
            address: "127.0.0.1:1".parse().unwrap(),
            node_id: learned,
        });
        assert_eq!(client.nodes.len(), 1);
        assert_eq!(client.nodes[0].node_id, learned);
        // The identifier of a node is not replaced by another one.
        let mut other = [0u8; NODE_ID_LEN];
        other[0] = 0x09;
        client.remember_node(Node {
            address: "127.0.0.1:1".parse().unwrap(),
            node_id: other,
        });
        assert_eq!(client.nodes[0].node_id, learned);
    }
}

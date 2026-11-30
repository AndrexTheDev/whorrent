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
use std::net::{Ipv4Addr, SocketAddr};

/// The identifier of the node of the client.
pub const NODE_ID_LEN: usize = 20;

/// The address of a node of the table.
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
    /// The identifier of the content that the query is about.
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
        entries.push((b"t".to_vec(), Value::Bytes(self.transaction_id.to_string().into_bytes())));
        entries.push((b"y".to_vec(), Value::Bytes(self.kind.name().as_bytes().to_vec())));
        entries.push((b"q".to_vec(), Value::Bytes(self.kind.name().as_bytes().to_vec())));
        match self.kind {
            QueryKind::GetPeers | QueryKind::FindNode => {
                let mut arguments = Vec::new();
                arguments.push((
                    b"info_hash".to_vec(),
                    Value::Bytes(self.info_hash.to_vec()),
                ));
                arguments.push((b"node_id".to_vec(), Value::Bytes(self.node_id.to_vec())));
                entries.push((b"a".to_vec(), Value::Dict(arguments)));
            }
            QueryKind::AnnouncePeer => {
                let mut arguments = Vec::new();
                arguments.push((
                    b"info_hash".to_vec(),
                    Value::Bytes(self.info_hash.to_vec()),
                ));
                arguments.push((b"port".to_vec(), Value::Int(self.port as i64)));
                arguments.push((b"token".to_vec(), Value::Bytes(self.token.clone().unwrap_or_default().into_bytes())));
                arguments.push((b"node_id".to_vec(), Value::Bytes(self.node_id.to_vec())));
                arguments.push((
                    b"implied_port".to_vec(),
                    Value::Int(self.port as i64),
                ));
                entries.push((b"a".to_vec(), Value::Dict(arguments)));
            }
            QueryKind::Ping => {
                let mut arguments = Vec::new();
                arguments.push((b"id".to_vec(), Value::Bytes(self.node_id.to_vec())));
                entries.push((b"a".to_vec(), Value::Dict(arguments)));
            }
        }
        let value = Value::Dict(
            entries
                .into_iter()
                .map(|(key, value)| bencode::Entry {
                    key,
                    value,
                    span: 0..0,
                })
                .collect(),
        );
        bencode::encode(&value)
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
        bencode::Entry {
            key: b"t".to_vec(),
            value: Value::Bytes(b"".to_vec()),
            span: 0..0,
        },
        bencode::Entry {
            key: b"y".to_vec(),
            value: Value::Bytes(b"e".to_vec()),
            span: 0..0,
        },
        bencode::Entry {
            key: b"e".to_vec(),
            value: Value::List(vec![
                Value::Int(code as i64),
                Value::Bytes(message.as_bytes().to_vec()),
            ]),
            span: 0..0,
        },
    ];
    bencode::encode(&Value::Dict(entries))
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
    fn an_answer_that_is_broken_is_refused() {
        assert!(parse_answer(b"not bencode").is_err());
        assert!(parse_answer(b"i1e").is_err());
        // An answer without a body is refused.
        assert!(parse_answer(b"d1:t1:11:y1:ae").is_err());
    }
}

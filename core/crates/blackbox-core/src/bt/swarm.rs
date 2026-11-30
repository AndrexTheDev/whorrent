//! The swarm of a torrent: the peers, the requests and the pieces.
//!
//! This module holds the state of a download and the state of an upload.
//! It does not open a socket: the caller gives it the messages that a
//! peer sent and it answers with the messages that have to be sent.  The
//! socket lives outside, so that the same state works over a stream, over
//! a test and over the private overlay.
//!
//! The rules that the state follows are the ones of the protocol:
//!
//! * a client asks for a block only of a piece that the peer announced
//!   and only when the peer is not choking;
//! * a client asks for a piece that it does not have yet, and it prefers
//!   the piece that the fewest peers have, so that the swarm does not
//!   waste its capacity on a piece that everybody has;
//! * a block that arrives is kept until every block of its piece is
//!   there, and the piece is then checked against the hash of the plan;
//! * a block that arrives twice is dropped, and a block that belongs to
//!   a piece that the client already has is dropped as well.

use crate::bt::metainfo::Metainfo;
use crate::bt::peer::{Bitfield, PeerMessage};
use crate::bt::piece;
use crate::bt::sha1;
use crate::error::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The number of the blocks that a client asks for at the same time.
///
/// The protocol allows more, but a client that asks for too many at once
/// fills the buffer of the peer and the peers of the swarm slow down.
pub const MAX_OUTSTANDING: usize = 16;

/// The number of the requests of a peer that the client keeps.
pub const MAX_PEER_REQUESTS: usize = 32;

/// The number of the peers that a client talks to at the same time.
pub const MAX_PEERS: usize = 50;

/// The state of one peer of the swarm.
#[derive(Clone, Debug)]
pub struct SwarmPeer {
    /// The address of the peer.
    pub address: String,
    /// The identifier of the peer, if it announced one.
    pub peer_id: Option<[u8; 20]>,
    /// The pieces that the peer announced.
    pub available: Bitfield,
    /// Whether the peer is choking.
    pub choking: bool,
    /// Whether the peer is interested in the client.
    pub peer_interested: bool,
    /// Whether the client is interested in the peer.
    pub interested: bool,
    /// Whether the peer is choking the client.
    pub peer_choking: bool,
    /// The blocks that the client asked for and did not receive.
    pub outstanding: BTreeSet<(u32, u32)>,
    /// The number of the blocks that the peer asked for.
    pub requests: Vec<(u32, u32, u32)>,
    /// The number of the bytes that the client received from the peer.
    pub downloaded: u64,
    /// The number of the bytes that the client sent to the peer.
    pub uploaded: u64,
}

impl SwarmPeer {
    /// A peer that the client does not know anything about yet.
    pub fn new(address: impl Into<String>) -> SwarmPeer {
        SwarmPeer {
            address: address.into(),
            peer_id: None,
            available: Bitfield::new(0),
            choking: true,
            peer_interested: false,
            interested: false,
            peer_choking: true,
            outstanding: BTreeSet::new(),
            requests: Vec::new(),
            downloaded: 0,
            uploaded: 0,
        }
    }
}

/// The state of a download or of an upload.
#[derive(Clone, Debug)]
pub struct Swarm {
    /// The plan of the content.
    pub metainfo: Metainfo,
    /// The peers of the swarm, by their address.
    peers: BTreeMap<String, SwarmPeer>,
    /// The pieces that the client has, by their number.
    pub completed: BTreeSet<u64>,
    /// The blocks that arrived and wait for the rest of their piece.
    partial: BTreeMap<u64, BTreeMap<u32, Vec<u8>>>,
    /// The number of the peers that have each piece.
    availability: BTreeMap<u64, u32>,
    /// The blocks that the client asked for.
    pending: VecDeque<(String, u32, u32, u32)>,
    /// The number of the bytes that the client received.
    pub downloaded: u64,
    /// The number of the bytes that the client sent.
    pub uploaded: u64,
    /// The number of the pieces that were dropped because their hash was
    /// not the one of the plan.
    pub corrupt: u64,
    /// Whether the client shares the pieces that it has.
    ///
    /// A client that does not share does not let a peer download from
    /// it: it stays choked and it does not answer the requests of the
    /// peers.
    sharing: bool,
}

impl Swarm {
    /// A swarm for the given content.
    pub fn new(metainfo: Metainfo) -> Swarm {
        let piece_count = metainfo.piece_count();
        Swarm {
            metainfo,
            peers: BTreeMap::new(),
            completed: BTreeSet::new(),
            partial: BTreeMap::new(),
            availability: (0..piece_count).map(|index| (index, 0u32)).collect(),
            pending: VecDeque::new(),
            downloaded: 0,
            uploaded: 0,
            corrupt: 0,
            sharing: true,
        }
    }

    /// Say whether the client shares the pieces that it has.
    ///
    /// A client that does not share keeps every peer choked and refuses
    /// the requests of the peers: a peer that is unchoked and gets
    /// nothing is a peer that waits for nothing.
    pub fn set_sharing(&mut self, sharing: bool) {
        self.sharing = sharing;
        if !sharing {
            for peer in self.peers.values_mut() {
                peer.choking = true;
                peer.requests.clear();
            }
        }
    }

    /// Whether the client shares the pieces that it has.
    pub fn sharing(&self) -> bool {
        self.sharing
    }

    /// The number of the pieces of the content.
    pub fn piece_count(&self) -> u64 {
        self.metainfo.piece_count()
    }

    /// The number of the pieces that the client has.
    pub fn completed_count(&self) -> u64 {
        self.completed.len() as u64
    }

    /// Whether the client has the whole content.
    pub fn is_complete(&self) -> bool {
        self.completed.len() as u64 == self.piece_count()
    }

    /// The number of the peers of the swarm.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// The peers of the swarm.
    pub fn peers(&self) -> impl Iterator<Item = &SwarmPeer> {
        self.peers.values()
    }

    /// The pieces that the client is missing.
    pub fn missing(&self) -> Vec<u64> {
        (0..self.piece_count())
            .filter(|index| !self.completed.contains(index))
            .collect()
    }

    /// Add a peer to the swarm.
    ///
    /// A swarm holds a bounded number of peers: a client that talks to
    /// every peer of a swarm of ten thousand peers would spend all of its
    /// time on the handshakes.
    pub fn add_peer(&mut self, address: impl Into<String>, peer_id: Option<[u8; 20]>) -> bool {
        let address = address.into();
        if self.peers.contains_key(&address) {
            // The identifier of a peer is learned when its handshake is
            // read: a peer that was known by its address alone gets its
            // identifier here.
            if let Some(peer) = self.peers.get_mut(&address) {
                if peer.peer_id.is_none() {
                    peer.peer_id = peer_id;
                }
            }
            return false;
        }
        if self.peers.len() >= MAX_PEERS {
            return false;
        }
        let mut peer = SwarmPeer::new(address.clone());
        peer.peer_id = peer_id;
        peer.available = Bitfield::new(self.piece_count());
        self.peers.insert(address, peer);
        true
    }

    /// Tell the swarm the identifier of a peer.
    ///
    /// The tracker does not always name the peer: the identifier that
    /// the peer announced in its handshake is the one that the swarm
    /// knows.
    pub fn set_peer_id(&mut self, address: &str, peer_id: [u8; 20]) {
        if let Some(peer) = self.peers.get_mut(address) {
            peer.peer_id = Some(peer_id);
        }
    }

    /// Whether the swarm knows a peer with this identifier.
    ///
    /// The peer that opens the connection and the peer that the client
    /// connected to are often the same one: the client counts a piece
    /// twice when it does not know that, and it asks the same peer for
    /// the same block twice.
    pub fn knows_peer_id(&self, peer_id: &[u8; 20]) -> bool {
        self.peers
            .values()
            .any(|peer| peer.peer_id.as_ref() == Some(peer_id))
    }

    /// Remove a peer from the swarm.
    ///
    /// The blocks that the peer owed are given back, so that another peer
    /// can answer them.
    pub fn remove_peer(&mut self, address: &str) -> Option<SwarmPeer> {
        let peer = self.peers.remove(address)?;
        // The number of the peers that have a piece is counted once for
        // every piece and not once for every block: a piece that four
        // blocks were asked for is still one piece.
        let mut pieces = BTreeSet::new();
        for (index, _) in peer.outstanding.iter() {
            pieces.insert(*index as u64);
        }
        for index in pieces {
            if let Some(count) = self.availability.get_mut(&index) {
                *count = count.saturating_sub(1);
            }
        }
        // The blocks that the peer owed are given back, so that another
        // peer can answer them.
        self.pending.retain(|(pending, _, _, _)| pending != address);
        Some(peer)
    }

    /// Apply a message of a peer to the state of the swarm.
    ///
    /// The result holds the messages that the client has to send in
    /// answer: an interest that the client did not announce yet, a
    /// request that the client can answer, and nothing else.
    pub fn apply(&mut self, address: &str, message: &PeerMessage) -> Result<Vec<PeerMessage>> {
        let piece_count = self.piece_count();
        let mut out = Vec::new();
        {
            let peer = self
                .peers
                .get_mut(address)
                .ok_or_else(|| Error::NotFound("unknown peer".into()))?;
            match message {
                PeerMessage::Unchoke => {
                    peer.peer_choking = false;
                }
                PeerMessage::Choke => {
                    peer.peer_choking = true;
                    // The blocks that the client asked from the peer are
                    // given back: a choked peer does not answer them,
                    // and the blocks that wait for it keep the client
                    // from asking anybody else.
                    peer.outstanding.clear();
                    self.pending
                        .retain(|(pending, _, _, _)| pending != address);
                }
                PeerMessage::Interested => {
                    peer.peer_interested = true;
                }
                PeerMessage::NotInterested => {
                    peer.peer_interested = false;
                }
                PeerMessage::Have { index } => {
                    let index = *index as u64;
                    if index >= piece_count {
                        return Err(Error::Protocol(
                            "the peer announced a piece that does not exist".into(),
                        ));
                    }
                    if peer.available.pieces() != piece_count {
                        peer.available = Bitfield::new(piece_count);
                    }
                    if !peer.available.has(index) {
                        peer.available.set(index)?;
                        *self.availability.entry(index).or_insert(0) += 1;
                    }
                }
                PeerMessage::Bitfield { bits } => {
                    // The bitfield replaces the one that the peer sent
                    // before: the peer may have lost pieces in the
                    // meantime.
                    let fresh = Bitfield::from_bytes(bits, piece_count)?;
                    for index in 0..piece_count {
                        let had = peer.available.has(index);
                        let has = fresh.has(index);
                        if had != has {
                            let counter = self.availability.entry(index).or_insert(0);
                            if has {
                                *counter += 1;
                            } else {
                                *counter = counter.saturating_sub(1);
                            }
                        }
                    }
                    peer.available = fresh;
                }
                PeerMessage::Request {
                    index,
                    begin,
                    length,
                } => {
                    // The client answers the request only when it has the
                    // piece and the request is a block of it.
                    if *index as u64 >= piece_count {
                        return Err(Error::Protocol(
                            "the peer asked for a piece that does not exist".into(),
                        ));
                    }
                    if *length > piece::MAX_BLOCK_LEN {
                        return Err(Error::Protocol(
                            "the peer asked for a block that is too long".into(),
                        ));
                    }
                    // The queue of the requests of a peer is bounded: a
                    // peer that asks for a million blocks does not make
                    // the client keep them all in the memory.  A client
                    // that does not share does not keep them at all.
                    if self.sharing && peer.requests.len() < MAX_PEER_REQUESTS {
                        peer.requests.push((*index, *begin, *length));
                    }
                }
                PeerMessage::Cancel {
                    index,
                    begin,
                    length,
                } => {
                    peer.requests
                        .retain(|request| request != &(*index, *begin, *length));
                }
                PeerMessage::Piece {
                    index,
                    begin,
                    block,
                } => {
                    let index = *index;
                    let begin = *begin;
                    peer.downloaded += block.len() as u64;
                    peer.outstanding.remove(&(index, begin));
                    self.pending.retain(|(_, pending_index, pending_begin, _)| {
                        !(*pending_index == index && *pending_begin == begin)
                    });
                    self.downloaded += block.len() as u64;
                    if index as u64 >= piece_count {
                        return Err(Error::Protocol(
                            "the peer sent a piece that does not exist".into(),
                        ));
                    }
                    if self.completed.contains(&(index as u64)) {
                        // The piece is already there: the block is dropped.
                    } else {
                        let blocks = piece::block_length(
                            self.metainfo.piece_length,
                            index as u64,
                            self.metainfo.total_length,
                            begin,
                        )?;
                        if blocks as usize != block.len() {
                            return Err(Error::Protocol(
                                "the peer sent a block of the wrong length".into(),
                            ));
                        }
                        let entry = self.partial.entry(index as u64).or_default();
                        entry.entry(begin).or_insert_with(|| block.clone());
                    }
                }
                _ => {}
            }
        }
        // The client announces its interest when a peer has a piece that
        // the client does not have yet.
        if self.should_be_interested(address) {
            let peer = self.peers.get(address).expect("the peer is there");
            if !peer.interested {
                if let Some(peer) = self.peers.get_mut(address) {
                    peer.interested = true;
                }
                out.push(PeerMessage::Interested);
            }
        } else {
            // The client tells the peer that it does not want its pieces
            // any more: a peer that does not know that keeps sending
            // them, and a peer that keeps sending pieces that nobody
            // wants wastes the capacity of the swarm.
            let peer = self.peers.get(address).expect("the peer is there");
            if peer.interested {
                if let Some(peer) = self.peers.get_mut(address) {
                    peer.interested = false;
                }
                out.push(PeerMessage::NotInterested);
            }
            // A client that does not want the pieces of a peer does not
            // serve them: it chokes the peer, so that the blocks of the
            // peer wait in the queue of the peer.
            let peer = self.peers.get(address).expect("the peer is there");
            if !peer.choking {
                if let Some(peer) = self.peers.get_mut(address) {
                    peer.choking = true;
                }
                out.push(PeerMessage::Choke);
            }
        }
        // The client lets the peer download from it when the peer is
        // interested and the client has something to share.  A client
        // that chokes every peer that asks for a piece is a client that
        // the swarm loses.  A client that does not share keeps every
        // peer choked.
        if self.sharing && self.has_pieces_to_share() {
            let peer = self.peers.get(address).expect("the peer is there");
            if peer.peer_interested && peer.choking {
                if let Some(peer) = self.peers.get_mut(address) {
                    peer.choking = false;
                }
                out.push(PeerMessage::Unchoke);
            }
        }
        Ok(out)
    }

    /// Whether the client has pieces that it can share.
    fn has_pieces_to_share(&self) -> bool {
        !self.completed.is_empty()
    }

    /// Whether the client has to be interested in the peer.
    ///
    /// The interest does not wait for the peer to unchoke the client:
    /// the peer only unchokes the client when the client has announced
    /// that it is interested.  A client that waits for the unchoke
    /// before it announces its interest waits for ever.
    ///
    /// The choke of the peer holds the pieces back, and the request of
    /// a block waits for it: the interest itself says that the client
    /// wants the pieces of the peer.
    fn should_be_interested(&self, address: &str) -> bool {
        let peer = match self.peers.get(address) {
            Some(peer) => peer,
            None => return false,
        };
        (0..self.piece_count()).any(|index| {
            peer.available.has(index) && !self.completed.contains(&index)
        })
    }

    /// The bytes of the bitfield of the client.
    ///
    /// The bitfield names the pieces that the client has.  A peer that
    /// does not know them does not know which of them it should ask
    /// for, and it asks for none of them.
    pub fn bitfield(&self) -> Vec<u8> {
        let mut bits = Bitfield::new(self.piece_count());
        for index in &self.completed {
            // The index of a piece that the client has is always
            // inside of the content.
            let _ = bits.set(*index);
        }
        bits.to_bytes()
    }

    /// The requests of the peers that the client has to answer.
    ///
    /// A client that never shares its pieces is a client that the swarm
    /// loses: the requests are taken out of the queue and are answered
    /// by the client, which reads the piece out of its store.
    pub fn take_requests(&mut self) -> Vec<(String, u32, u32, u32)> {
        let mut out = Vec::new();
        for (address, peer) in self.peers.iter_mut() {
            if out.len() >= MAX_OUTSTANDING {
                break;
            }
            // A client that chokes a peer does not answer the requests
            // of that peer: the blocks of a choked peer stay in the
            // queue of the peer, and they are answered when the client
            // unchokes it.
            if peer.choking {
                continue;
            }
            // The requests that are not answered in this round stay in
            // the queue of the peer: a request that leaves the queue
            // without being answered is a request that the peer never
            // gets an answer for.
            let count = (MAX_OUTSTANDING - out.len()).min(peer.requests.len());
            for (index, begin, length) in peer.requests.drain(..count) {
                out.push((address.clone(), index, begin, length));
            }
        }
        out
    }

    /// The blocks that the client has to ask for.
    ///
    /// The blocks are chosen so that the swarm spreads over the pieces
    /// that are rare: the piece that the fewest peers have comes first.
    pub fn next_requests(&mut self) -> Vec<(String, u32, u32, u32)> {
        let mut out = Vec::new();
        if self.pending.len() >= MAX_OUTSTANDING {
            return out;
        }
        let piece_count = self.piece_count();
        // The pieces that are rare come first, the ones that are common
        // come last.
        let mut order: Vec<u64> = (0..piece_count)
            .filter(|index| !self.completed.contains(index))
            .collect();
        order.sort_by_key(|index| {
            (
                self.availability.get(index).copied().unwrap_or(0),
                *index,
            )
        });
        'outer: for index in order {
            let length = match piece::piece_length_of(
                self.metainfo.piece_length,
                index,
                self.metainfo.total_length,
            ) {
                Ok(length) => length,
                Err(_) => continue,
            };
            let mut begin = 0u32;
            while begin < length {
                let block = match piece::block_length(
                    self.metainfo.piece_length,
                    index,
                    self.metainfo.total_length,
                    begin,
                ) {
                    Ok(block) => block,
                    Err(_) => break,
                };
                // The block is asked for when a peer that is not choking
                // has the piece and does not owe the block already.
                let mut asked = false;
                for (address, peer) in self.peers.iter() {
                    if peer.peer_choking || !peer.available.has(index) {
                        continue;
                    }
                    if peer.outstanding.contains(&(index as u32, begin)) {
                        continue;
                    }
                    if self
                        .pending
                        .iter()
                        .any(|(_, pending_index, pending_begin, _)| {
                            *pending_index == index as u32 && *pending_begin == begin
                        })
                    {
                        continue;
                    }
                    out.push((address.clone(), index as u32, begin, block));
                    asked = true;
                    break;
                }
                if !asked {
                    begin += piece::BLOCK_SIZE;
                    continue;
                }
                if out.len() + self.pending.len() >= MAX_OUTSTANDING {
                    break 'outer;
                }
                begin += piece::BLOCK_SIZE;
            }
        }
        // The requests are remembered, so that the client does not ask
        // twice for the same block.
        for (address, index, begin, length) in &out {
            self.pending.push_back((address.clone(), *index, *begin, *length));
            if let Some(peer) = self.peers.get_mut(address) {
                peer.outstanding.insert((*index, *begin));
            }
        }
        out
    }

    /// The blocks that the client asked for and that did not arrive yet.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// The pieces that are whole and that the client has to write.
    ///
    /// The piece is checked against the hash that the plan names: a piece
    /// whose hash is not the one of the plan is dropped and the number of
    /// the broken pieces grows.
    pub fn take_finished_pieces(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        let ready: Vec<u64> = self
            .partial
            .iter()
            .filter(|(index, blocks)| {
                !self.completed.contains(index) && self.piece_is_whole(**index, blocks)
            })
            .map(|(index, _)| *index)
            .collect();
        for index in ready {
            let blocks = match self.partial.remove(&index) {
                Some(blocks) => blocks,
                None => continue,
            };
            let length = match piece::piece_length_of(
                self.metainfo.piece_length,
                index,
                self.metainfo.total_length,
            ) {
                Ok(length) => length as usize,
                Err(_) => continue,
            };
            let mut data = Vec::with_capacity(length);
            let mut begin = 0u32;
            while data.len() < length {
                let block = match blocks.get(&begin) {
                    Some(block) => block,
                    None => break,
                };
                data.extend_from_slice(block);
                begin += piece::BLOCK_SIZE;
            }
            if data.len() != length {
                continue;
            }
            let wanted = match self.metainfo.piece_hashes.get(index as usize) {
                Some(hash) => *hash,
                None => continue,
            };
            if sha1::digest(&data) != wanted {
                // The piece is not the one that the plan names: it is
                // dropped and the swarm asks for it again.
                self.corrupt += 1;
                continue;
            }
            self.completed.insert(index);
            out.push((index, data));
        }
        out
    }

    /// Whether the blocks that arrived fill the whole piece.
    fn piece_is_whole(&self, index: u64, blocks: &BTreeMap<u32, Vec<u8>>) -> bool {
        let length = match piece::piece_length_of(
            self.metainfo.piece_length,
            index,
            self.metainfo.total_length,
        ) {
            Ok(length) => length,
            Err(_) => return false,
        };
        let mut total = 0usize;
        let mut begin = 0u32;
        while begin < length {
            match blocks.get(&begin) {
                Some(block) => total += block.len(),
                None => return false,
            }
            begin += piece::BLOCK_SIZE;
        }
        total == length as usize
    }

    /// The number of the peers that have the piece with the given index.
    pub fn availability(&self, index: u64) -> u32 {
        self.availability.get(&index).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bt::metainfo::FileEntry;

    /// A metainfo of one file of 64 KiB with pieces of 16 KiB.
    fn sample() -> Metainfo {
        let files = vec![FileEntry {
            path: vec!["a.bin".to_string()],
            length: 64 * 1024,
        }];
        let piece_length = 16 * 1024u32;
        let count = piece::piece_count(piece_length, 64 * 1024).unwrap();
        Metainfo {
            info_hash: [0u8; 20],
            name: "sample".to_string(),
            piece_length,
            piece_hashes: vec![[0u8; 20]; count as usize],
            files,
            total_length: 64 * 1024,
            is_private: false,
            metadata_size: 0,
            trackers: crate::bt::metainfo::TrackerTiers::new(),
        }
    }

    #[test]
    fn a_peer_is_added_and_removed() {
        let mut swarm = Swarm::new(sample());
        assert!(swarm.add_peer("127.0.0.1:6881", None));
        // The same peer is not added twice.
        assert!(!swarm.add_peer("127.0.0.1:6881", None));
        assert_eq!(swarm.peer_count(), 1);
        assert!(swarm.remove_peer("127.0.0.1:6881").is_some());
        assert_eq!(swarm.peer_count(), 0);
    }

    #[test]
    fn the_identifier_of_a_peer_arrives_with_its_handshake() {
        let mut swarm = Swarm::new(sample());
        // The tracker announces a peer by its address only.
        assert!(swarm.add_peer("127.0.0.1:6881", None));
        // The handshake of the peer names it.
        assert!(!swarm.add_peer("127.0.0.1:6881", Some([7u8; 20])));
        let peer = swarm.peers().next().unwrap();
        assert_eq!(peer.peer_id, Some([7u8; 20]));
        // The identifier of a peer is not replaced by another one.
        assert!(!swarm.add_peer("127.0.0.1:6881", Some([9u8; 20])));
        let peer = swarm.peers().next().unwrap();
        assert_eq!(peer.peer_id, Some([7u8; 20]));
    }

    #[test]
    fn the_client_announces_its_interest_when_a_peer_has_a_piece() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        // The peer announces that it has the first piece and unchokes.
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Unchoke)
            .unwrap();
        let out = swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Have { index: 0 },
            )
            .unwrap();
        assert!(out.contains(&PeerMessage::Interested));
        // The interest is announced only once.
        let out = swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Have { index: 1 },
            )
            .unwrap();
        assert!(!out.contains(&PeerMessage::Interested));
    }

    #[test]
    fn the_client_tells_the_peer_that_it_does_not_want_its_pieces_any_more() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Unchoke)
            .unwrap();
        let out = swarm
            .apply("127.0.0.1:6881", &PeerMessage::Have { index: 0 })
            .unwrap();
        assert!(out.contains(&PeerMessage::Interested));
        // The client has every piece now, and it does not want the
        // pieces of the peer any more.  A peer that does not know that
        // keeps sending them.
        for index in 0..swarm.piece_count() {
            swarm.completed.insert(index);
        }
        let out = swarm
            .apply("127.0.0.1:6881", &PeerMessage::Have { index: 1 })
            .unwrap();
        assert!(out.contains(&PeerMessage::NotInterested));
        // The message is sent once.
        let out = swarm
            .apply("127.0.0.1:6881", &PeerMessage::Have { index: 2 })
            .unwrap();
        assert!(!out.contains(&PeerMessage::NotInterested));
    }

    #[test]
    fn a_piece_that_does_not_exist_is_refused() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        assert!(swarm
            .apply("127.0.0.1:6881", &PeerMessage::Have { index: 99 })
            .is_err());
    }

    #[test]
    fn the_client_asks_for_the_blocks_of_the_pieces_that_it_misses() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Unchoke)
            .unwrap();
        swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Bitfield {
                    // The bitfield of four pieces is one byte: the first
                    // four bits of it are the pieces that the peer has.
                    bits: vec![0xff],
                },
            )
            .unwrap();
        let requests = swarm.next_requests();
        // The peer has every piece: the client asks for the blocks of the
        // piece that is the rarest, and there is only one peer, so every
        // piece is equally rare.
        assert!(!requests.is_empty());
        assert!(requests.len() <= MAX_OUTSTANDING);
        for (address, index, begin, length) in &requests {
            assert_eq!(address, "127.0.0.1:6881");
            assert!(*begin < 16 * 1024);
            assert!(*length <= 16 * 1024);
            assert!(*index < 4);
        }
    }

    #[test]
    fn the_client_does_not_ask_a_choking_peer_for_anything() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Bitfield {
                    // The bitfield of four pieces is one byte: the first
                    // four bits of it are the pieces that the peer has.
                    bits: vec![0xff],
                },
            )
            .unwrap();
        // The peer is choking: no block is asked for.
        assert!(swarm.next_requests().is_empty());
    }

    #[test]
    fn a_piece_is_written_when_all_of_its_blocks_are_there() {
        // The piece of the test is one piece of sixty-four kilobytes:
        // it is made of four blocks of sixteen kilobytes, and the
        // blocks of a piece are the ones that the peer sends with the
        // number of that piece.
        let mut metainfo = sample();
        metainfo.piece_length = 64 * 1024;
        metainfo.piece_hashes = vec![[0u8; 20]; 1];
        let mut swarm = Swarm::new(metainfo);
        swarm.add_peer("127.0.0.1:6881", None);
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Unchoke)
            .unwrap();
        // The piece is filled with the blocks that the peer sends.
        for begin in [0u32, 16 * 1024, 32 * 1024, 48 * 1024] {
            swarm
                .apply(
                    "127.0.0.1:6881",
                    &PeerMessage::Piece {
                        index: 0,
                        begin,
                        block: vec![7u8; 16 * 1024],
                    },
                )
                .unwrap();
        }
        // The hash of the piece in the plan is not the hash of the bytes
        // that the peer sent: the piece is dropped.
        assert!(swarm.take_finished_pieces().is_empty());
        assert_eq!(swarm.corrupt, 1);
    }

    #[test]
    fn a_piece_that_matches_the_plan_is_written() {
        // The piece of the test is one piece of sixty-four kilobytes:
        // it is made of four blocks of sixteen kilobytes.
        let mut metainfo = sample();
        metainfo.piece_length = 64 * 1024;
        metainfo.piece_hashes = vec![[0u8; 20]; 1];
        let block = vec![7u8; 16 * 1024];
        let mut piece = Vec::new();
        for _ in 0..4 {
            piece.extend_from_slice(&block);
        }
        metainfo.piece_hashes[0] = sha1::digest(&piece);
        let mut swarm = Swarm::new(metainfo);
        swarm.add_peer("127.0.0.1:6881", None);
        for begin in [0u32, 16 * 1024, 32 * 1024, 48 * 1024] {
            swarm
                .apply(
                    "127.0.0.1:6881",
                    &PeerMessage::Piece {
                        index: 0,
                        begin,
                        block: block.clone(),
                    },
                )
                .unwrap();
        }
        let finished = swarm.take_finished_pieces();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].0, 0);
        assert_eq!(finished[0].1, piece);
        assert!(swarm.completed.contains(&0));
    }

    #[test]
    fn the_client_answers_the_requests_of_the_peers() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        // The client has a piece that it can share.
        swarm.completed.insert(0);
        // The peer says that it wants to download: the client lets it.
        let out = swarm
            .apply("127.0.0.1:6881", &PeerMessage::Interested)
            .unwrap();
        assert!(out.contains(&PeerMessage::Unchoke));
        // The peer asks for a block of the piece.
        swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Request {
                    index: 0,
                    begin: 0,
                    length: 1024,
                },
            )
            .unwrap();
        let requests = swarm.take_requests();
        assert_eq!(1, requests.len());
        assert_eq!("127.0.0.1:6881", requests[0].0);
        assert_eq!(0, requests[0].1);
        assert_eq!(0, requests[0].2);
        assert_eq!(1024, requests[0].3);
        // The request is answered once: a peer that asks again asks
        // again.
        assert!(swarm.take_requests().is_empty());
    }

    #[test]
    fn a_client_that_does_not_share_keeps_every_peer_choked() {
        let mut swarm = Swarm::new(sample());
        swarm.set_sharing(false);
        swarm.add_peer("127.0.0.1:6881", None);
        swarm.completed.insert(0);
        // The peer says that it wants to download: a client that does
        // not share does not let it.
        let out = swarm
            .apply("127.0.0.1:6881", &PeerMessage::Interested)
            .unwrap();
        assert!(!out.contains(&PeerMessage::Unchoke));
        // The peer asks for a block anyway: the request is not kept.
        swarm
            .apply(
                "127.0.0.1:6881",
                &PeerMessage::Request {
                    index: 0,
                    begin: 0,
                    length: 1024,
                },
            )
            .unwrap();
        assert!(swarm.take_requests().is_empty());
    }

    #[test]
    fn the_requests_of_a_peer_are_bounded() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        // The peer wants to download: the client lets it, and it does
        // not choke it any more.
        swarm.completed.insert(0);
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Interested)
            .unwrap();
        // A peer that asks for a million blocks does not make the client
        // keep them all in the memory.
        for _ in 0..(MAX_PEER_REQUESTS * 4) {
            swarm
                .apply(
                    "127.0.0.1:6881",
                    &PeerMessage::Request {
                        index: 0,
                        begin: 0,
                        length: 1024,
                    },
                )
                .unwrap();
        }
        // The client answers them in rounds, and the rounds together
        // hold every request that the peer sent and no more.
        let mut answered = 0;
        loop {
            let round = swarm.take_requests();
            if round.is_empty() {
                break;
            }
            answered += round.len();
        }
        assert_eq!(MAX_PEER_REQUESTS, answered);
    }

    #[test]
    fn the_blocks_of_a_choked_peer_are_given_back() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Unchoke)
            .unwrap();
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Have { index: 0 })
            .unwrap();
        // The client asks for the block of the piece.
        assert_eq!(swarm.next_requests().len(), 1);
        assert_eq!(swarm.pending_count(), 1);
        // The peer chokes the client: the block is given back, so that
        // another peer can answer it.
        swarm
            .apply("127.0.0.1:6881", &PeerMessage::Choke)
            .unwrap();
        assert_eq!(swarm.pending_count(), 0);
    }

    #[test]
    fn a_block_that_arrives_twice_is_kept_once() {
        let mut swarm = Swarm::new(sample());
        swarm.add_peer("127.0.0.1:6881", None);
        let message = PeerMessage::Piece {
            index: 0,
            begin: 0,
            block: vec![7u8; 16 * 1024],
        };
        swarm.apply("127.0.0.1:6881", &message).unwrap();
        swarm.apply("127.0.0.1:6881", &message).unwrap();
        // The piece is not whole: only one block of the four is there.
        assert!(swarm.take_finished_pieces().is_empty());
    }
}

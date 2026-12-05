//! The private routing node.
//!
//! This module implements the actual *Veilid style* routing behaviour:
//!
//! * a node publishes a **private route** (a chain of relays that ends in the
//!   node itself) in the directory,
//! * a sender allocates a **safety route** (a chain of random relays) and
//!   combines both into a **compiled route**,
//! * the payload is wrapped in an onion with one encrypted layer per hop,
//! * every request carries the reply path, so the answer travels back through
//!   relays instead of straight to the sender.  The reply path ends at the
//!   sender and travels inside the request, so the peer that answers reads
//!   the identity and the address of the sender.
//!
//! The node is deliberately transport agnostic: it only needs a [`Net`]
//! implementation, which makes it usable with the deterministic simulator as
//! well as with real UDP sockets.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{derive_key, fill_random, wipe_key_material, Aead, KeyPair, SeededRng};
use crate::error::{Error, Result};
use crate::net::Net;
use crate::transport::{
    wrap_onion, unwrap_onion, CompiledRoute, Frame, FrameKind, LatencyPolicy, Mux, NodeAddr,
    NodeId, NodeInfo, PaddingPolicy, PrivateRoute, RouteHop, SafetyRoute, DEFAULT_FRAME_SIZE,
};
use crate::wire;

/// Channel used for control frames.
pub const CONTROL_CHANNEL: u16 = 1;
/// Channel of a frame that carries no message.
///
/// The channel is never opened and no handler reads it: a receiver drops a
/// cover frame on the channel before it decodes anything.
pub const COVER_CHANNEL: u16 = 0xFFFF;
/// Tag that marks a response payload (the cleartext request id follows).
///
/// A request travels as a plain JSON message, a response carries the tag and
/// the request id in the clear so that the receiver can find the session key
/// without decrypting the payload first.  The tag keeps the two apart.
pub const RESPONSE_TAG: u8 = 0xA7;
/// Length of the cleartext response header (tag + request id).
pub const RESPONSE_HEADER_LEN: usize = 9;
/// Largest route blob that the directory accepts.
pub const MAX_ROUTE_BLOB: usize = 64 * 1024;
/// Largest number of routes that the directory keeps.
pub const MAX_DIRECTORY_ROUTES: usize = 4096;
/// Distinct challenges that a directory remembers at once.
///
/// A challenge is the work ticket of a publisher: it is handed out once, it
/// is stamped into the identifier of the route that uses it, and it is spent
/// with that route.  The directory cannot remember every ticket it ever
/// issued, so it keeps the most recent ones and drops the oldest.  A ticket
/// that fell out of the memory is not a valid ticket - a publisher asks for
/// a fresh one - so the bound costs a publisher one request, and it bounds
/// what a client can make the directory remember.
pub const MAX_ISSUED_CHALLENGES: usize = 4096;
/// Seconds for which a challenge of a directory is valid, at least.
///
/// A ticket has to survive the round trip of the request that uses it: a
/// publisher asks, works, and publishes.  A ticket that is older than this
/// is refused even if it is still remembered, so a captured ticket is not a
/// ticket for tomorrow.
pub const CHALLENGE_LIFETIME_SECS: u64 = 120;
/// How many times the expected number of tries a publisher may spend on the
/// work of one ticket.
///
/// The search for an identifier that carries `bits` zeros is geometric: half of
/// the searches find it on the first try, and one in a thousand needs ten times
/// the expectation.  A bound at the expectation would fail every second honest
/// publisher, so the bound is this much above it, and a publisher that runs into
/// the bound asks for another ticket rather than grinding forever.
pub const ROUTE_WORK_TRIES_FACTOR: u64 = 32;
/// Work that a publisher has to do for one new route, as a number of leading
/// zero bits of the hash of the identifier.
///
/// The work is per *route*, not per identity: an attacker that holds a
/// thousand identities pays a thousand times, and an honest publisher that
/// publishes one route pays once.  Twelve bits is a few thousand hashes - a
/// fraction of a second on a phone - and the memory of the directory is
/// bounded at a few thousand routes, so a flood of the whole registry costs
/// the attacker a few million hashes and its own time.
pub const ROUTE_WORK_BITS: u32 = 12;

/// Largest descriptor blob that the directory accepts.
///
/// A descriptor is the chunk plan of a content.  A plan of a large content
/// is a few kilobytes; the bound keeps a publisher from filling the
/// registry with one announcement.  The blob that travels is the plan
/// sealed to the magnet secret and padded up to the next step of
/// `torrent::DESCRIPTOR_PADDING_STEP`, so the bound has room for the
/// padding of the largest plan that it admits.
pub const MAX_DESCRIPTOR_BLOB: usize = 256 * 1024;
/// Largest number of descriptors that the directory holds.
pub const MAX_DESCRIPTORS: usize = 4096;
/// Largest number of descriptors that a single publisher may announce.
pub const MAX_DESCRIPTORS_PER_PUBLISHER: usize = 256;
/// Largest number of routes that a single publisher may keep.
///
/// The directory accepts a route from anybody who can seal it, so without
/// this limit one publisher could fill the whole registry and lock out
/// every other publisher.
pub const MAX_ROUTES_PER_PUBLISHER: usize = 64;
/// Largest number of bytes that the directory keeps for published routes.
///
/// The number of routes alone does not bound the memory of the directory: a
/// blob may be up to [`MAX_ROUTE_BLOB`] bytes large, so 4096 routes would
/// be 256 MiB.
pub const MAX_DIRECTORY_ROUTE_BYTES: usize = 8 * 1024 * 1024;
/// Largest number of seeds that the directory keeps for one content.
///
/// A seed is a route id, so the list is small: the number bounds the memory
/// of the directory and the length of an answer, and it is the number of
/// peers a client asks before it reports that a content cannot be had.  The
/// seeds are the peers that downloaded the content, so the number is
/// generous for the overlay that this version builds.
pub const MAX_SEEDS_PER_CONTENT: usize = 32;
/// Largest number of nodes in the routing table of a node.
///
/// A directory that answers with a huge node list must not be able to
/// exhaust the memory of the client.
pub const MAX_ROUTING_TABLE: usize = 512;
/// Largest number of nodes that the directory keeps in its registry.
///
/// The registry of the directory grows with every node that joins the
/// network.  Without a bound a directory would empty the memory of the
/// process, and the answer of a node list would grow with it.
pub const MAX_DIRECTORY_NODES: usize = 4096;
/// Largest number of frame sizes a node keeps for the padding inspection.
///
/// The counter of the emitted frames is exact, the list of the sizes is a
/// sample of the most recent frames.  A node that relays a lot of traffic
/// must not collect one entry per packet for the whole lifetime of the
/// process.
pub const MAX_EMITTED_FRAME_SIZES: usize = 1024;
/// Largest number of hops a reply path may have.
///
/// The reply path is chosen by the sender, but it reaches the receiver
/// through the network: every peer decides how long it is.  The answer is
/// wrapped into one onion layer per hop and every layer copies the whole
/// onion, so a reply path of thousands of hops would cost thousands of key
/// agreements and a quadratic amount of copying.  A real reply path has a
/// handful of relays, so a longer one is malformed and is dropped.
pub const MAX_REPLY_PATH: usize = 16;
/// Largest number of chunks that one request may ask for.
///
/// The chunks of a batch travel in a single message, so the number of
/// messages - and with it the number of delays of the mid latency shaping -
/// does not grow with the number of chunks.  The batch is bounded, so a
/// request cannot make the provider build an endless answer.
pub const MAX_CHUNK_BATCH: usize = 16;
/// Frames that one round of a transfer adds on top of its chunks.
///
/// The request of a round is a frame of its own and so is the answer, and
/// a round of the engine that collapsed both would be a session of one
/// frame - which is refused, because it makes every message a session.
/// The rounding up of [`crate::engine::RECOMMENDED_COVER_FRAMES`] needs the
/// number, and a session of a round is only level when it covers it.
pub const CHUNK_ROUND_MARGIN: usize = 2;

/// Largest number of bytes that the answer of a batched request may carry.
///
/// The bound keeps the answer of a batch inside the budget of the
/// reassembly buffer of the receiver.
pub const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

/// A reply box that a client deposited in the directory.
///
/// A client that does not want to hand its identity to the peer that answers
/// it deposits a box instead: the box names a few relays and a random
/// identifier, and nothing that points back to the client.  The peer answers
/// to the box, the first relay of the box picks a free slot of the ring and
/// stores the sealed answer there, and the client collects the answer from
/// the relay later.  The peer learns the relays of the box and the
/// identifier; it does not learn the node id or the address of the client.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplyBox {
    /// Relays that collect the answer, in the order of the ring.
    ///
    /// More than one, so that a relay that is dead or hostile does not take
    /// the answer with it.  The first one that receives the answer stores
    /// it; the client asks all of them.
    pub relays: Vec<NodeInfo>,
    /// Identifier of the box, chosen by the client.
    pub box_id: [u8; 32],
    /// A public key of the client for this box alone.
    ///
    /// The peer seals the answer to it, so the relay that stores the answer
    /// cannot read it.  It is not the key of the identity of the client, and
    /// it is forgotten with the box.
    pub reply_key: [u8; 32],
    /// When the box expires, in seconds since the epoch of the depositor.
    ///
    /// A relay drops a box at this point, so a box that was used once is
    /// not a permanent address of a client.
    pub expires_in: u32,
}

/// A work ticket that a directory handed out and that is still unspent.
#[derive(Clone, Debug)]
struct IssuedChallenge {
    /// The public key of the publisher that asked for the ticket.
    ///
    /// The ticket is bound to it, so the work of one publisher is not the work
    /// of another one, and a ticket that is captured off the wire is useless
    /// to anybody but its owner.
    publisher: [u8; 32],
    /// Number of leading zero bits that this ticket asks for.
    ///
    /// The ticket carries its own difficulty, so a directory that changes
    /// [`ROUTE_WORK_BITS`] does not invalidate the tickets it handed out a
    /// moment ago: each one is answered by the rule that was in force when it
    /// was drawn.
    bits: u32,
    /// When the ticket was issued, in milliseconds of the clock.
    issued_at: u64,
}

/// A route blob that a publisher deposited in the directory.
///
/// The publisher is remembered so that a route cannot be taken over by
/// somebody else.
#[derive(Clone, Debug)]
pub struct PublishedRoute {
    /// The public key of the publisher that sealed the blob.
    pub publisher: [u8; 32],
    /// The sealed route.
    pub blob: Vec<u8>,
}

/// An answer that a relay keeps until the box of the sender collects it.
///
/// The relay cannot read it: it was sealed by the peer that answered to the
/// key of the box, and the key never leaves the sender.
#[derive(Clone, Debug)]
struct Letter {
    /// The answer, sealed to the key of the box.
    body: Vec<u8>,
    /// When the letter was left, in milliseconds of the node clock.
    ///
    /// The clock of the node is the clock of the overlay: it orders the
    /// boxes of a relay and it is what [`LETTER_TTL_MS`] is measured
    /// against in a simulated network, where a test moves the clock.
    left_at: u64,
    /// When the letter was left, in milliseconds of a clock that does not
    /// jump.
    ///
    /// A letter left at a peer must not outlive [`LETTER_TTL_MS`] because
    /// the clock of somebody else says so.  The age of a letter is
    /// therefore measured by the relay itself, and the two clocks are
    /// separate fields: a relay that is never moved keeps no letter for
    /// ever, and a simulation that moves its clock does not decide how long
    /// a peer holds what a stranger left.
    left_at_monotonic: u64,
    /// When the box expires, in milliseconds of the node clock.
    ///
    /// The sender names the lifetime, but a relay does not trust it: the
    /// letter goes at the latest when [`LETTER_TTL_MS`] is over, whatever
    /// the sender asked for.
    expires_at: u64,
}

/// Largest number of boxes that a relay keeps at once.
///
/// A relay is not a mailbox for the network: a sender that deposits boxes
/// in a loop must not be able to empty its memory.  The oldest box makes
/// room for a new one.
const MAX_LETTERBOXES: usize = 256;
/// Largest size of one letter.
///
/// A letter carries one answer, the way a reply path carries one answer.
/// The bound is the bound of a batched answer, a seal and the framing of
/// the answer around it.
pub const MAX_LETTER_BYTES: usize = 1200 * 1024;
/// Largest number of bytes that the letters of one relay occupy at once.
///
/// The number and the size of the boxes are bounded each on its own, and
/// their product is a number of bytes that a relay must not reserve: a
/// request that is answered over a box does not pay for its own delivery.
///
/// The bound is on the relay and not on a sender: a bound per sender would
/// need the sender to be remembered, and remembering who left a letter is
/// what a box exists to avoid.  A relay that fills up is a relay that
/// everyone fills up, and the oldest box makes room - the same rule that
/// bounds the number of the boxes.
const MAX_LETTERBOX_BYTES: usize = 8 * 1024 * 1024;
/// Largest batch of chunks that a request over a reply box may ask for, in
/// bytes of chunk data.
///
/// The answer of a request over a box is a single letter, and a letter is
/// bounded by [`MAX_LETTER_BYTES`].  A batch that is as wide as
/// [`MAX_BATCH_BYTES`] does not fit: the frames of the answer, their
/// bundling and the seal of the letter around them need room on top of the
/// chunks.  The budget is therefore a little below the letter, and both
/// sides of the protocol read it - the client, which asks for fewer chunks,
/// and the peer, which refuses a letter that would not fit instead of
/// leaving the answer behind.
pub const MAX_CONCEALED_BATCH_BYTES: usize = 768 * 1024;
/// Largest lifetime that a sender may ask for, in seconds.
const MAX_BOX_LIFETIME_SECS: u32 = 600;
/// How long a letter stays in the box of a relay at most.
const LETTER_TTL_MS: u64 = 120_000;
/// Largest number of relays in one box.
const MAX_BOX_RELAYS: usize = 3;
/// How long a collection waits between two looks into its box.
///
/// The peer that answers needs one round trip of the overlay to leave the
/// letter, and a letter that is not there yet is not an error: the client
/// looks again.  The pause is the cost of every request that a client makes
/// over a box - a real one as well - so it is short, and the number of the
/// rounds is what bounds the wait.
const COLLECTION_ROUND_PAUSE: Duration = Duration::from_millis(25);
/// What a sweep of a box found, for the reason of a failure.
///
/// A collection that ends without a letter has to say what it saw: "there
/// was no letter" and "the relays could not be reached" are different faults
/// with different fixes, and a user who only reads "the box held no letter in
/// time" cannot tell them apart.
#[derive(Default)]
struct SweepReport {
    /// Relays of the box that answered the collection.
    asked: u32,
    /// Relays that held no letter for the box.
    empty: u32,
    /// Relays that could not be reached, or refused to speak.
    unreachable: u32,
    /// Letters that were handed over and did not open.
    unsealed: u32,
    /// The last thing a relay said instead of a letter.
    last_error: Option<String>,
}

/// How long a box relay may take to answer a collection.
///
/// The relay is a node that the client addresses directly, and it either
/// holds the letter or it does not.  A relay that does not answer within
/// this bound is treated as a relay that could not be asked, so that a box
/// whose relays are dead costs the client a few of these and not the budget
/// of the request.
const COLLECTION_RELAY_TIMEOUT: Duration = Duration::from_millis(300);

/// A descriptor that a publisher announced to the directory.
///
/// The blob is sealed to the secret of the magnet of the publisher, so the
/// directory holds it without being able to read it.  What the directory
/// does know is the content id that the descriptor belongs to and the
/// public alias that the publisher claims for it: that is what a claim can
/// be refused on.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishedDescriptor {
    /// The content id that the descriptor belongs to.
    #[serde(with = "crate::crypto::digest")]
    pub content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    /// The public alias that the publisher claims, when there is one.
    pub alias: Option<[u8; crate::torrent::ALIAS_LEN]>,
    /// The public key of the publisher that announced the descriptor.
    pub publisher: [u8; 32],
    /// The route under which the publisher serves the content.
    ///
    /// The route is the first source of the content, and the directory
    /// hands it out with the seeds.  A publisher that announced before it
    /// published a route announced a route of zeroes: the directory repeats
    /// it as it is, and a client that resolves such a content finds the
    /// seeds instead.
    #[serde(default)]
    pub provider_route: [u8; 32],
    /// The sealed descriptor.
    pub blob: Vec<u8>,
}

/// A chunk that is asked for.
///
/// Every chunk of a request carries its own proof, so a peer that may read
/// one chunk does not learn anything about the others.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkRequest {
    /// Index of the chunk.
    pub index: u64,
    /// Proof that the requester knows the secret of the content.
    pub proof: [u8; 32],
}

/// A chunk of the content that travels through the tunnel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkData {
    /// Index of the chunk.
    pub index: u64,
    /// Chunk payload.
    pub data: Vec<u8>,
}

/// Request payloads exchanged inside the tunnel.
/// The route of an announcement that names none.
///
/// Serde needs a function and not a value for a default, and an
/// announcement that was written before the field existed names no route.
fn zero_route_id() -> [u8; 32] {
    [0u8; 32]
}

/// What a node asks another node for.
///
/// The variant is the operation and the fields are its arguments.  A
/// request travels inside the envelope of a compiled route, so the peer
/// that reads it does not learn where it came from; the payload is wiped
/// on every path the request can take before it is released.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RequestPayload {
    /// Ask the directory for a published private route.
    FetchRoute {
        /// Route identifier.
        route_id: [u8; 32],
        /// Ephemeral public key of the requester.
        ephemeral_pub: [u8; 32],
    },
    /// Ask the directory for the ticket that a new route costs.
    ///
    /// The answer is a [`ResponsePayload::Challenge`]: a random challenge, the
    /// number of leading zero bits that the hash of a route id has to carry
    /// for it, and the moment it stops being valid.  The ticket is filed under
    /// the publisher that asked for it, so the work of one key cannot publish
    /// the route of another (roadmap item 1.2).
    RequestRouteChallenge {
        /// The public key of the publisher that will spend the ticket.
        publisher: [u8; 32],
    },
    /// Publish a private route in the directory.
    PublishRoute {
        /// Route identifier.
        route_id: [u8; 32],
        /// The ticket that the identifier answers.
        ///
        /// A route without a ticket of this directory is refused before the
        /// registry is read, so the identifier cannot be chosen freely: it has
        /// to carry the work that the ticket asks for (roadmap item 1.2).  A
        /// build before the item sends no ticket, and a directory refuses it.
        #[serde(default)]
        challenge: [u8; 32],
        /// Route blob, sealed to the directory.
        blob: Vec<u8>,
    },
    /// Announce the descriptor of a content to the directory.
    ///
    /// The descriptor is sealed to the secret of the magnet of the
    /// publisher, so the directory hands it out without being able to read
    /// it.  The announcement names the content id and, when the content has
    /// one, the public alias: a claim of an alias is checked here, before
    /// the announcement is stored.
    PublishDescriptor {
        /// The content id that the descriptor belongs to.
        #[serde(with = "crate::crypto::digest")]
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
        /// The public alias that the publisher claims.
        #[serde(default)]
        alias: Option<[u8; crate::torrent::ALIAS_LEN]>,
        /// The descriptor, sealed to the secret of the magnet.
        blob: Vec<u8>,
        /// The number of bytes of the content, as the plan of the
        /// announcement states it.
        ///
        /// The directory cannot read the sealed plan, so the size and the
        /// identifier below are what the publisher states about its own
        /// content, and they are what the slot of the index carries.  A
        /// client does not trust them: it opens the plan and checks it
        /// against the content id, and the plan is what the transfer uses.
        #[serde(default)]
        size: u64,
        /// The opaque identifier of the sealed descriptor.
        #[serde(default)]
        descriptor_id: [u8; 16],
        /// The route that serves the content; all zeroes when the
        /// publisher has not published one yet.
        #[serde(default = "zero_route_id")]
        provider_route: [u8; 32],
        /// The keywords that the content is found by in a blind search.
        ///
        /// They are the write side of the keyword directory of the index:
        /// without them an announced content is reachable by its content id
        /// only, which is what a client that pasted a magnet link needs and
        /// what a client that searches does not have.
        #[serde(default)]
        keywords: Vec<String>,
    },
    /// Withdraw a descriptor that this publisher announced.
    ///
    /// The request is authenticated the way an announcement is: it carries
    /// an envelope that only the holder of the private key of the publisher
    /// can produce, so the directory can tell a withdrawal by the publisher
    /// from a withdrawal by anybody who knows the content id.  A withdrawal
    /// of a content of another publisher is refused with a reason.
    WithdrawDescriptor {
        /// The content id that is withdrawn.
        #[serde(with = "crate::crypto::digest")]
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
        /// The public key of the publisher, in front of the seal.
        ///
        /// The seal covers the content id, so a withdrawal cannot be replayed
        /// for another content.
        publisher: [u8; 32],
        /// The sealed content id: the proof that the request comes from the
        /// publisher that announced the content.
        blob: Vec<u8>,
    },
    /// Offer this node as a further source of a content.
    ///
    /// A client that downloaded a content holds every chunk of it and can
    /// hand it out (item 3.1).  The offer names the content and the route of
    /// the seed, and nothing else: the directory already holds the plan of
    /// the content, and a seed that announced a plan of its own could hand
    /// out another plan under the name of the content.  A seed is therefore
    /// never asked what the content is - it only says where it can be had.
    ///
    /// The route is a route of the seed, and the directory cannot tell
    /// whether the seed is the publisher, a client that downloaded the
    /// content or a peer of it.  The offers of a content are bounded, so one
    /// node cannot take the list of the seeds of a content over.
    OfferSeed {
        /// The content id that the seed holds.
        #[serde(with = "crate::crypto::digest")]
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
        /// The route under which the seed published its private route.
        route_id: [u8; 32],
    },
    /// Ask the directory where a content can be had.
    ///
    /// The first route is the one of the announcement, the others are the
    /// seeds that offered themselves.  A client asks for the list when the
    /// source of its link stops answering.  Like the lookup of a content id,
    /// the answer is not blind: the content id travels in the link that the
    /// client already carries, and the routes are what a peer learns about a
    /// seeder anyway.
    FetchSeeds {
        /// The content id whose sources are asked for.
        #[serde(with = "crate::crypto::digest")]
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    },
    /// Ask the directory for the descriptor of a content.
    ///
    /// The content id is not a secret: it travels in the link that the
    /// client pasted.  The answer is the sealed blob and the alias that the
    /// publisher claimed for it.
    FetchDescriptor {
        /// The content id that the descriptor has to belong to.
        #[serde(with = "crate::crypto::digest")]
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    },
    /// Ask the directory for known nodes (bootstrap of the routing table).
    NodeList,
    /// Request an encrypted descriptor.
    Descriptor {
        /// Identifier of the descriptor.
        descriptor_id: [u8; 16],
    },
    /// Request one or more chunks.
    ///
    /// The first chunk is named by the request itself, the other chunks of
    /// the batch are listed in `extra`.  A peer of the first protocol
    /// version does not know the field and answers with the single chunk
    /// that was asked for.
    Chunk {
        /// Index of the chunk.
        index: u64,
        /// Proof that the requester knows the secret of the content.
        ///
        /// The route of a content is not a secret, so the chunks are only
        /// served to a peer that can prove that it holds the magnet secret.
        proof: [u8; 32],
        /// The other chunks of the batch.
        #[serde(default)]
        extra: Vec<ChunkRequest>,
    },
    /// Ping used for liveness checks of the *directory* only (never towards a
    /// private route hop, see the QA scenario "liveness ping leak").
    DirectoryPing,
    /// Ask a relay of a box for the letter that waits there.
    ///
    /// The request names the box and nothing of the sender: the relay that
    /// holds the letter answers with it, and the seal of the letter is what
    /// keeps the answer unreadable.  A relay that has no letter for the box
    /// says so, and the client asks the next relay of the box.
    CollectLetter {
        /// Identifier of the box.
        box_id: [u8; 32],
    },
    /// A blind query for the index of a shard.
    ///
    /// The query travels inside the overlay, the way the chunks travel:
    /// immediate source is a relay, but the answering shard can read the
    /// sender's identity and address from the reply path. The operation is named by `kind`, and the
    /// scalars are the random vector of the blind query.
    BlindQuery {
        /// The operation of the shard that is asked.
        kind: u8,
        /// The scalars of the blind query.
        scalars: Vec<u8>,
    },
}

/// Response payloads exchanged inside the tunnel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ResponsePayload {
    /// A work ticket: the challenge that a route id has to answer.
    ///
    /// The ticket is random, it is bound to the public key of the publisher
    /// that asked for it, and it is accepted once.  The directory remembers it
    /// until it is spent, or until it is too old to spend.
    Challenge {
        /// The challenge, as the directory drew it.
        challenge: [u8; 32],
        /// Number of leading zero bits that the hash of a route id has to
        /// carry for this ticket.
        bits: u32,
        /// When the ticket stops being valid, in milliseconds of the clock of
        /// the directory.
        valid_until_ms: u64,
    },
    /// The requested private route.
    Route {
        /// Sealed route blob.
        blob: Vec<u8>,
    },
    /// The sealed descriptor of a content, as the publisher announced it.
    PublishedDescriptor {
        /// The descriptor, sealed to the secret of the magnet.
        blob: Vec<u8>,
        /// The public alias that the publisher claimed for it.
        #[serde(default)]
        alias: Option<[u8; crate::torrent::ALIAS_LEN]>,
        /// The route under which the publisher serves the content.
        ///
        /// The route is the first source of the content: a magnet link that
        /// came out of a blind search carries no route, and this is the one
        /// a client reaches a provider with.  A publisher that announced
        /// before it published a route announced a route of zeroes, and the
        /// answer repeats it as it is.
        #[serde(default)]
        provider_route: [u8; 32],
    },
    /// The routes that serve a content.
    ///
    /// The first one is the source of the announcement, the others are the
    /// seeds that offered themselves.  A client asks one of them, and the
    /// next one when the first one stops answering.
    Seeds {
        /// Route identifiers, in the order of the directory.
        routes: Vec<[u8; 32]>,
    },
    /// A list of known nodes.
    Nodes {
        /// Node descriptions.
        nodes: Vec<NodeInfo>,
    },
    /// An encrypted descriptor blob.
    Descriptor {
        /// Ciphertext of the descriptor.
        blob: Vec<u8>,
        /// The magnet secret that unlocks the descriptor.
        ///
        /// It is delivered inside the encrypted tunnel, the blind index
        /// never learns it.
        secret: Option<[u8; 20]>,
    },
    /// A chunk of the content.
    Chunk {
        /// Index of the chunk.
        index: u64,
        /// Chunk payload.
        data: Vec<u8>,
    },
    /// Several chunks of the content.
    ///
    /// The answer of a batched request.  A peer of the first protocol
    /// version never receives this payload: it never asks for a batch.
    Chunks {
        /// The chunks of the batch.
        chunks: Vec<ChunkData>,
    },
    /// The letter that waited in a box.
    ///
    /// The body is still sealed to the key of the box: the relay that
    /// answered read neither the answer nor the request of the peer that
    /// left it.
    Letter {
        /// The sealed answer, with the ephemeral key of the peer in front.
        body: Vec<u8>,
    },
    /// Acknowledgement.
    Ok,
    /// The answer of a blind query of a shard.
    ///
    /// The answer is the raw answer of the shard: the number of the slots,
    /// a commitment, the public parameters of the keyword directory or the
    /// block of a bucket of the blind query.
    BlindAnswer {
        /// The raw answer of the shard.
        answer: Vec<u8>,
    },
}

/// A message exchanged inside the tunnel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    /// A request including the reply path.
    Request {
        /// Ephemeral public key of the requester.
        session_pub: [u8; 32],
        /// Relays plus the final destination of the reply.
        reply_path: Vec<NodeInfo>,
        /// Correlation identifier.
        request_id: u64,
        /// The actual payload.
        payload: RequestPayload,
        /// The wire format that the sender understands.
        ///
        /// A peer of the first protocol version does not know the field
        /// and answers with the JSON document, so the two generations of
        /// clients can talk to each other.
        #[serde(default)]
        wire_version: u8,
        /// The box that the answer goes to, when the sender asked for one.
        ///
        /// A request with a box carries **no** reply path: the answer does
        /// not travel back to the sender, it waits at a relay for the
        /// sender to collect it.  A peer of the first protocol version does
        /// not know the field and refuses the request, because the reply
        /// path it needs is empty - which is what a sender of the old
        /// format gets for a request of the new one.
        #[serde(default)]
        reply_box: Option<ReplyBox>,
    },
    /// A response to a request.
    Response {
        /// Correlation identifier.
        request_id: u64,
        /// The actual payload.
        payload: ResponsePayload,
    },
    /// An error response.
    Error {
        /// Correlation identifier.
        request_id: u64,
        /// Human readable reason.
        message: String,
    },
    /// An answer that a peer leaves in the box of a sender.
    ///
    /// The peer does not know who asked: it knows the box, and it sends the
    /// answer to a relay of it.  The relay stores the letter and hands it
    /// to the sender that collects the box, and it cannot read it: the body
    /// is sealed to the key of the box.  A letter is never answered - the
    /// peer that leaves it learns nothing about the relay beyond the fact
    /// that it took it.
    Letter {
        /// Identifier of the box that the letter belongs to.
        box_id: [u8; 32],
        /// The answer, sealed to the key of the box.
        ///
        /// The ephemeral key of the peer travels in front of the seal: it is
        /// the half that the sender needs to open the letter, and it belongs
        /// to no identity.
        body: Vec<u8>,
        /// How long the letter may wait, in seconds.
        ///
        /// The relay bounds it on its own as well: a sender does not decide
        /// how long the memory of a relay is occupied.
        expires_in: u32,
    },
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_CHUNKS: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

// Tests may inspect the payload of a seeded content after the wipe that its
// drop makes, before the allocation is freed (roadmap item 1.5).
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_SEED_PAYLOADS: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

fn wipe_chunk(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_CHUNKS.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_MESSAGES: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe a sensitive part of a message.
///
/// The scalars of a blind query name the bucket or the slot of the index
/// when they are combined, the answer of a shard names it when it is
/// combined with the query, and the secret of a descriptor is the magnet
/// secret itself.  They are wiped as soon as their work is done, whatever
/// the handling decided.  This covers owned message fields only; it cannot
/// cover copies that the serialization or the transport made.
fn wipe_message_part(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_MESSAGES.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// Wipe the sensitive parts of a request payload.
///
/// The payload of a request was handed over by the caller or parsed from
/// the wire: the node owns the value and wipes the scalars of a blind
/// query as soon as the handling is done.  The other payloads carry
/// ciphertext, public information or fixed size proofs that derive from
/// the magnet secret without being it.
fn wipe_request_payload(payload: &mut RequestPayload) {
    if let RequestPayload::BlindQuery { scalars, .. } = payload {
        wipe_message_part(scalars);
    }
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_REPLY_PATHS: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe the description of a hop of a reply path.
fn wipe_hop(node_id: &mut NodeId, public_key: &mut [u8; 32], addr: &mut NodeAddr) {
    node_id.0.zeroize();
    public_key.zeroize();
    addr.host.zeroize();
    addr.port.zeroize();
    #[cfg(test)]
    WIPED_REPLY_PATHS.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(node_id.0.to_vec());
        }
    });
}

/// Wipe a reply path that is no longer needed.
///
/// The reply path of a request ends at the sender: it is the list of the
/// nodes that the answer travels through, and the last of them is the
/// node that asked.  A node that answered a request - or that refused
/// it - must not remember who asked, so the path is wiped as soon as the
/// handling is done with it, whatever the handling decided.  This covers
/// the owned copy of the node; the sender announced the path, and the
/// relays of it see their neighbours while the answer travels.
fn wipe_reply_path(path: &mut [NodeInfo]) {
    for hop in path {
        wipe_hop(&mut hop.node_id, &mut hop.public_key, &mut hop.addr);
    }
}

/// Pack the frames of an answer into the body of a letter.
///
/// Every frame is length-prefixed.  A padded frame carries random padding
/// that belongs to the padding policy of the node that wrote it, and the
/// receiver cannot tell where such a frame ends; the length says it.
fn bundle_frames(frames: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&(frames.len() as u32).to_be_bytes());
    for frame in frames {
        if frame.len() > MAX_LETTER_BYTES {
            return Err(Error::InvalidArgument(
                "the frame of an answer is too large for a reply box".into(),
            ));
        }
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(frame);
    }
    Ok(out)
}

/// Unpack the frames of a letter.
///
/// The bounds are checked before anything is reserved: the length comes from
/// a peer of the network, and a letter that announces more frames than the
/// bound allows is refused instead of allocated.
fn unbundle_frames(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    if body.len() < 4 {
        return Err(Error::Protocol("the letter is truncated".into()));
    }
    let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if count as usize > MAX_LETTER_FRAMES {
        return Err(Error::Protocol(format!(
            "the letter announces {count} frames, at most {MAX_LETTER_FRAMES} are allowed"
        )));
    }
    let mut offset = 4usize;
    let mut frames = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if offset + 4 > body.len() {
            return Err(Error::Protocol("the letter is truncated".into()));
        }
        let len = u32::from_be_bytes([
            body[offset],
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
        ]) as usize;
        offset += 4;
        if len > body.len() - offset {
            return Err(Error::Protocol("the letter is truncated".into()));
        }
        frames.push(body[offset..offset + len].to_vec());
        offset += len;
    }
    if offset != body.len() {
        return Err(Error::Protocol(
            "the letter carries more than its frames".into(),
        ));
    }
    Ok(frames)
}

/// Largest number of frames that one letter may carry.
///
/// An answer is split into frames by the mux of the peer; the bound keeps a
/// peer from making a receiver reserve an endless list.
const MAX_LETTER_FRAMES: usize = 4096;

/// The associated data of the envelope of a withdrawal.
///
/// The seal of a withdrawal covers the content id that it withdraws, so a
/// withdrawal that a peer moves onto another content does not open, and a
/// directory cannot be asked to withdraw a content under a proof of another
/// one.
fn withdrawal_aad(content_id: &[u8; crate::torrent::CONTENT_ID_LEN]) -> Vec<u8> {
    let mut aad = b"withdraw-descriptor-v1".to_vec();
    aad.extend_from_slice(content_id);
    aad
}

/// Count the leading zero bits of a digest.
///
/// This is the measure of the work of a route id: the publisher chooses the
/// identifier, so it can choose one whose hash starts with enough zeros, and
/// the directory counts them in one pass (roadmap item 1.2).
pub fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut bits = 0u32;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
            continue;
        }
        bits += byte.leading_zeros();
        break;
    }
    bits
}

/// The digest that a route id has to stamp.
///
/// The ticket is bound to the publisher and to the identifier, so the work of
/// one ticket cannot be reused for another identifier, and the ticket of one
/// publisher cannot be spent by another one.
pub fn route_work_digest(
    challenge: &[u8; 32],
    publisher: &[u8; 32],
    route_id: &[u8; 32],
) -> [u8; 64] {
    let mut buffer = Vec::with_capacity(96);
    buffer.extend_from_slice(challenge);
    buffer.extend_from_slice(publisher);
    buffer.extend_from_slice(route_id);
    let digest = crate::crypto::sha3_512(&buffer);
    // The bytes of the buffer are zeroed in place: `Vec::zeroize` of the
    // crate clears the vector, and the buffer would be freed without its
    // bytes ever being overwritten.
    buffer.as_mut_slice().zeroize();
    digest
}

/// The next identifier of a publisher that is grinding for the work of a ticket.
///
/// The chain is as unpredictable as the first link of it, and the first link is
/// drawn from the operating system, so a publisher grinds a chain and reads the
/// entropy once (roadmap item 1.2).
pub fn next_route_id(route_id: &[u8; 32]) -> [u8; 32] {
    let mut next = [0u8; 32];
    next.copy_from_slice(&crate::crypto::sha3_512(route_id)[..32]);
    next
}

/// How many identifiers a publisher may try before it calls the work hopeless.
///
/// The expected number of tries is `2^bits`, and the bound is a factor above it
/// (see [`ROUTE_WORK_TRIES_FACTOR`]).  The exponent is capped so that a
/// directory cannot make a publisher loop for a shift that overflows.
pub fn route_work_attempts(bits: u32) -> u64 {
    let exponent = bits.min(24);
    (1u64 << exponent).saturating_mul(ROUTE_WORK_TRIES_FACTOR)
}

/// Whether a route id carries the work of its ticket.
pub fn route_carries_work(
    challenge: &[u8; 32],
    publisher: &[u8; 32],
    route_id: &[u8; 32],
    bits: u32,
) -> bool {
    if bits == 0 {
        return true;
    }
    // A digest is 512 bits, so a request for more is a request that no id can
    // answer: it is refused instead of overflowed.
    if bits > 512 {
        return false;
    }
    leading_zero_bits(&route_work_digest(challenge, publisher, route_id)) >= bits
}

/// Wipe the route hops that were built from a reply path.
fn wipe_route_hops(hops: &mut [RouteHop]) {
    for hop in hops {
        wipe_hop(&mut hop.node_id, &mut hop.public_key, &mut hop.addr);
    }
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_INBOUND: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

// Tests may inspect the live allocations after wiping, before they are freed.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_OUTBOUND: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe an outbound plaintext buffer.
///
/// The serialized message of a request and the padded frames that are made
/// of it hold the cleartext of the request - the reply path with the
/// identity of the sender, the scalars of a blind query or the requests of
/// chunks.  They are wiped as soon as the onion is built, whatever the
/// building decided.  This covers owned transient buffers only; it cannot
/// cover copies that the allocator, the serialization or the transport
/// made.
fn wipe_outbound_buffer(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_OUTBOUND.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// Wipe an inbound plaintext buffer.
///
/// The payload of an unwrapped onion layer, the payload of a decoded frame
/// and a reassembled message hold the request or the answer of a peer in
/// cleartext.  They are wiped as soon as their decoding is done, whatever
/// the decoding decided.  This covers owned transient buffers only; it
/// cannot cover copies that the allocator, the serialization or the
/// transport made.
fn wipe_inbound_buffer(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_INBOUND.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// Milliseconds of a clock that does not jump backwards.
///
/// A relay measures the lifetime of a letter itself: the clock of the
/// overlay is the clock of the simulated network, and a peer that is never
/// moved would keep a letter for ever.  The browser build has no clock at
/// all, and there the count of the letters and the bytes of them is what
/// bounds a relay instead of the age.
fn monotonic_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let start = START.get_or_init(std::time::Instant::now);
        start.elapsed().as_millis() as u64
    }
}

/// The moment at which a wait is over, where the target has a clock.
///
/// The browser build has neither a clock nor a sleep, and a wait there is a
/// count of the pump rounds instead.  `None` is that answer: it is not an
/// error and it is not a zero-length wait.
fn deadline_after(duration: Duration) -> Option<std::time::Instant> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = duration;
        None
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Some(std::time::Instant::now() + duration)
    }
}

/// Whether the moment is over.
fn deadline_has_passed(deadline: Option<std::time::Instant>) -> bool {
    match deadline {
        Some(deadline) => std::time::Instant::now() >= deadline,
        None => false,
    }
}

/// The pause that spreads what is left of a wait over the looks that are left.
///
/// A collection looks into its box a few times; the wait as a whole is the
/// budget that the request gave it.  Dividing what is left by the looks that
/// are left spends the budget instead of ending the wait after the first
/// pause, and it keeps the last look at the end of the budget.
fn spread_over(deadline: std::time::Instant, looks_left: u32) -> Duration {
    let now = std::time::Instant::now();
    if now >= deadline || looks_left == 0 {
        return Duration::ZERO;
    }
    let left = deadline - now;
    let share = left / looks_left;
    if share.is_zero() {
        left
    } else {
        share.max(Duration::from_millis(1))
    }
}

/// Whether the own lifetime of a letter has not run out yet.
///
/// The age of a letter is measured by the relay that keeps it, against a
/// clock that does not jump.  The simulated network keeps a clock of its
/// own and a test moves it, so the age is only measured where a real clock
/// exists: there the number, the bytes and the age of the boxes bound a
/// relay, and in a simulation the first two are the bound.
fn letter_is_alive(letter: &Letter) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = letter;
        true
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        monotonic_ms().saturating_sub(letter.left_at_monotonic) < LETTER_TTL_MS
    }
}

// Wipe owned response chunks after serving, or if delivery to a waiting
// requester fails. This does not wipe the source data or transport copies.
struct WipeResponse(Message);

impl WipeResponse {
    fn wipe_owned_parts(&mut self) {
        match &mut self.0 {
            Message::Response { payload: ResponsePayload::Chunk { data, .. }, .. } => {
                wipe_chunk(data);
            }
            Message::Response { payload: ResponsePayload::Chunks { chunks }, .. } => {
                for chunk in chunks {
                    wipe_chunk(&mut chunk.data);
                }
            }
            // The answer of a blind query names the slot that the client
            // asked for as soon as it is combined with the query.
            Message::Response { payload: ResponsePayload::BlindAnswer { answer }, .. } => {
                wipe_message_part(answer);
            }
            // An announced descriptor is sealed to the magnet secret, and
            // the copy that a client abandoned is wiped with the rest.
            Message::Response {
                payload: ResponsePayload::PublishedDescriptor { blob, .. },
                ..
            } => {
                wipe_message_part(blob);
            }
            // The secret of a descriptor is the magnet secret itself; the
            // blob is ciphertext and stays untouched.
            Message::Response { payload: ResponsePayload::Descriptor { secret, .. }, .. } => {
                if let Some(secret) = secret {
                    wipe_message_part(secret);
                }
            }
            _ => {}
        }
    }
}

impl Drop for WipeResponse {
    fn drop(&mut self) {
        self.wipe_owned_parts();
    }
}

// Discard an unexpected response without leaving its owned chunk data behind.
pub(crate) fn discard_response(message: Message) {
    drop(WipeResponse(message));
}

// The channel may accept a response immediately before the requester times
// out. In that case dropping the receiver drops the queued item, so the
// response must retain its wipe guard until the requester takes ownership.
struct PendingResponse(Option<Message>);

impl PendingResponse {
    fn into_message(mut self) -> Message {
        self.0.take().expect("pending response already taken")
    }
}

impl Drop for PendingResponse {
    fn drop(&mut self) {
        if let Some(message) = self.0.take() {
            drop(WipeResponse(message));
        }
    }
}

// A missing or disconnected requester, as well as an abandoned queued
// response, releases the guard and wipes its owned chunk payloads.
fn deliver_response(sender: Option<Sender<PendingResponse>>, message: Message) {
    let response = PendingResponse(Some(message));
    if let Some(sender) = sender {
        let _ = sender.send(response);
    }
}

/// Handler that answers the requests of a node.
pub trait RequestHandler: Send + Sync {
    /// Produce a response for the given payload.
    ///
    /// `budget` is the number of bytes that the answer may carry.  It is the
    /// width of the tunnel for a peer that asked over a reply path, and the
    /// room of a letter for a peer that asked over a reply box: the answer
    /// of the second one has to fit into it, or it would never arrive.
    fn handle(
        &self,
        node: &Node,
        session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload>;
}

// Protect partially constructed serving and decoded batches on errors.
pub(crate) struct ChunkBuffers(pub(crate) Vec<ChunkData>);

impl Drop for ChunkBuffers {
    fn drop(&mut self) {
        for chunk in &mut self.0 {
            wipe_chunk(&mut chunk.data);
        }
    }
}

/// Serve the chunks that a request asks for.
///
/// The first chunk is named by the request itself, the other chunks of the
/// batch are listed in `extra`.  Every chunk of the batch carries its own
/// proof of the knowledge of the secret, so a proof for one chunk does not
/// open another one.
///
/// A request that asks for a single chunk is answered with the single chunk
/// payload of the first protocol version, so that a peer of the first
/// version understands the answer.
pub fn serve_chunk_batch(
    secret: &[u8; crate::torrent::SECRET_LEN],
    info_hash: &[u8; crate::torrent::CONTENT_ID_LEN],
    chunk_size: u32,
    data: &[u8],
    index: u64,
    proof: &[u8; 32],
    extra: &[ChunkRequest],
) -> Result<ResponsePayload> {
    serve_chunk_batch_within(
        secret,
        info_hash,
        chunk_size,
        data,
        index,
        proof,
        extra,
        MAX_BATCH_BYTES,
    )
}

/// Serve a batch of chunks that fits into the given budget.
///
/// The budget is the only difference: an answer that goes over a reply path
/// may be as wide as [`MAX_BATCH_BYTES`], and an answer that goes over a
/// reply box has to fit into a letter.  The chunks that do not fit are not
/// served; the requester asks for them again in the next round.
#[allow(clippy::too_many_arguments)]
pub fn serve_chunk_batch_within(
    secret: &[u8; crate::torrent::SECRET_LEN],
    info_hash: &[u8; crate::torrent::CONTENT_ID_LEN],
    chunk_size: u32,
    data: &[u8],
    index: u64,
    proof: &[u8; 32],
    extra: &[ChunkRequest],
    budget: usize,
) -> Result<ResponsePayload> {
    if extra.len() >= MAX_CHUNK_BATCH {
        return Err(Error::Protocol(format!(
            "the request asks for {} chunks, at most {MAX_CHUNK_BATCH} are allowed",
            extra.len() + 1
        )));
    }
    let mut wanted: Vec<(u64, &[u8; 32])> = Vec::with_capacity(extra.len() + 1);
    wanted.push((index, proof));
    for request in extra {
        wanted.push((request.index, &request.proof));
    }
    let mut chunks = ChunkBuffers(Vec::with_capacity(wanted.len()));
    let mut bytes = 0usize;
    for (position, (chunk_index, chunk_proof)) in wanted.iter().enumerate() {
        // The route of a content is not a secret: the chunks are only
        // served to a peer that proves that it holds the magnet secret.
        if !crate::torrent::verify_chunk_proof(secret, info_hash, *chunk_index, chunk_proof) {
            return Err(Error::Protocol(
                "the request does not prove the knowledge of the secret".into(),
            ));
        }
        // The index comes from the network: the range of the chunk is
        // computed with a checked multiplication, an index that does not
        // address a chunk of the content is refused instead of wrapping
        // around.
        let (start, end) = match crate::torrent::chunk_range(*chunk_index, chunk_size, data.len())
        {
            Some(range) => range,
            None if position == 0 => {
                return Err(Error::NotFound("chunk index out of range".into()))
            }
            // A chunk of the batch that does not exist is skipped: the
            // requester asks for it again.
            None => continue,
        };
        let length = end - start;
        // The sum is computed with a checked addition: on a 32 bit target
        // the sizes of the chunks of a batch can wrap around, and a batch
        // that is full would look like a batch that is empty.
        let total = match bytes.checked_add(length) {
            Some(total) => total,
            None => break,
        };
        if position > 0 && total > budget {
            // The batch is full, the remaining chunks are asked for again.
            break;
        }
        bytes = total;
        chunks.0.push(ChunkData {
            index: *chunk_index,
            data: data[start..end].to_vec(),
        });
    }
    if extra.is_empty() {
        // The first protocol version knows a single chunk only.
        let only = std::mem::take(&mut chunks.0).into_iter().next().ok_or_else(|| {
            Error::NotFound("the chunk does not exist in the content".into())
        })?;
        return Ok(ResponsePayload::Chunk {
            index: only.index,
            data: only.data,
        });
    }
    Ok(ResponsePayload::Chunks { chunks: std::mem::take(&mut chunks.0) })
}

/// Statistics of a node.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeStats {
    /// Packets sent by this node.
    pub packets_sent: u64,
    /// Messages sent by this node.
    ///
    /// A message is a request or an answer; it may be split into several
    /// frames.  The counter is what the throughput of a transfer is
    /// measured with.
    pub messages_sent: u64,
    /// Bytes that this node put on the wire.
    pub bytes_sent: u64,
    /// Onion layers that this node created.
    ///
    /// Every hop of a route adds one layer, so the number of the layers is
    /// the number of the copies that the payload of a message costs.
    pub onion_layers: u64,
    /// Packets received by this node.
    pub packets_received: u64,
    /// Packets that were relayed for other nodes.
    pub packets_relayed: u64,
    /// Packets that were delivered to the local application.
    pub packets_delivered: u64,
    /// Packets that were dropped because they could not be understood.
    ///
    /// A malformed packet is never answered, but it is counted: a packet
    /// that disappears without a trace is a failure nobody can see.  The
    /// packets that the transport could not hand over are counted as
    /// well.
    pub packets_dropped: u64,
    /// Sizes of the frames this node emitted (used by the padding invariant).
    ///
    /// Only the most recent frames are kept: a node that relays a lot of
    /// traffic would otherwise collect one entry per packet for the whole
    /// lifetime of the process.
    pub emitted_frame_sizes: VecDeque<usize>,
    /// Total number of frames this node emitted.
    pub emitted_frames: u64,
    /// Answers that were written in the compact format.
    pub answers_compact: u64,
    /// Answers that fell back to the JSON document of the first protocol
    /// version.
    pub answers_legacy: u64,
    /// Requests that were refused because the first hop of their reply path
    /// is not a node of the network.
    ///
    /// The reply path is chosen by the peer, and the first hop of it is
    /// the only hop that the receiver sends a packet to.  A hop that is
    /// not in the routing table of the receiver is refused, so that the
    /// receiver cannot be used to reach a host of the choice of the peer.
    #[serde(default)]
    pub reply_paths_refused: u64,
    /// Packets that were refused because relaying is disabled.
    ///
    /// A relay emits packets it did not originate: its previous and next
    /// hops observe that it participates, and its traffic can be
    /// correlated with the traffic it forwards.  Relaying therefore
    /// requires [`NodeConfig::allow_relaying`]; a refused packet is dropped
    /// silently and counted here, not answered.
    #[serde(default)]
    pub relays_refused: u64,
    /// Requests that were refused because answering is disabled.
    ///
    /// Answering a request reveals that this node is alive and
    /// participating, spends cpu and storage on the request of the peer and
    /// sends the answer over a reply path the peer chose.  Answering
    /// therefore requires [`NodeConfig::allow_answering`]; a refused request
    /// is dropped silently and counted here, before its reply path is even
    /// looked at.
    #[serde(default)]
    pub answers_refused: u64,
    /// Cover frames that this node emitted.
    ///
    /// A cover frame carries no message: it fills a session up to the level
    /// of [`NodeConfig::cover_frames`], so that the number of the frames of
    /// a session does not describe the transfer inside it.
    #[serde(default)]
    pub cover_frames_sent: u64,
    /// Cover frames that this node received and dropped.
    #[serde(default)]
    pub cover_frames_received: u64,
    /// Requests that this node sent with a reply box instead of a reply
    /// path.
    ///
    /// Such a request tells the peer that is answered nothing about the
    /// sender: the box names relays and a key of its own.  It costs a second
    /// exchange, the collection of the answer from a relay.
    #[serde(default)]
    pub boxes_deposited: u64,
    /// Replies that this node left in a box of a peer.
    ///
    /// The node answered a request that carried a reply box: it sent the
    /// answer to a relay of the box instead of over a reply path.  It does
    /// not know who asked, and the relay that stores the answer cannot read
    /// it.
    #[serde(default)]
    pub boxes_answered: u64,
    /// Answers that this node collected from a box.
    #[serde(default)]
    pub boxes_collected: u64,
    /// Letters that a relay of a box dropped because the box expired or
    /// because its bounds were full.
    #[serde(default)]
    pub boxes_dropped: u64,
    /// Messages that this node put on the wire as a control message.
    ///
    /// A request and the collection of a box are control messages, and the
    /// count grows with what this node tried and not with what answered.
    pub requests_asked: u64,
    /// Answers that this node tried to leave in a box and no relay kept.
    ///
    /// The failing peer has no reply path, so it cannot be told; the count
    /// and the last reason are what an operator and a test read.
    pub boxes_undelivered: u64,
    /// The reason why the last letter of this node was not kept.
    pub last_box_failure: Option<String>,
    /// Answers that arrived for a request of which this node kept no
    /// session.
    ///
    /// The answer of a box is decoded by the session of its request; a node
    /// that removes the session too early drops the answer it asked for, and
    /// the only trace of it is this count.
    pub answers_without_session: u64,
    /// The last packet that this node could not read.
    ///
    /// A frame that does not decode is dropped without an answer, and the
    /// reason is the only trace of it - the sender never learns why.
    pub tunnel_error: Option<String>,
    /// The last request that this node could not answer.
    ///
    /// The error travels to the requester inside the letter, so a requester
    /// whose letter was lost can never read it.  It is kept here for the
    /// account of the overlay.
    pub last_answer_error: Option<String>,
}

impl NodeStats {
    /// Remember the size of an emitted frame.
    fn record_frame(&mut self, size: usize) {
        self.emitted_frames = self.emitted_frames.saturating_add(1);
        if self.emitted_frame_sizes.len() >= MAX_EMITTED_FRAME_SIZES {
            self.emitted_frame_sizes.pop_front();
        }
        self.emitted_frame_sizes.push_back(size);
    }
}

/// Configuration of a node.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Padding policy of the tunnel.
    pub padding: PaddingPolicy,
    /// Latency policy of the tunnel.
    pub latency: LatencyPolicy,
    /// Number of safety hops.
    pub safety_hops: usize,
    /// Number of private hops the receiver publishes.
    pub private_hops: usize,
    /// Timeout for requests.
    pub request_timeout: Duration,
    /// Explicitly allow requests using the current revealing reply path.
    ///
    /// Defaults to `false`: the answering peer can read this node's identity
    /// and advertised address. Set to `true` only when the caller accepts
    /// that disclosure. This guards [`Node::request`] and its helpers, not
    /// incoming requests, other transports or all network traffic.
    pub allow_sender_disclosure: bool,
    /// Whether this node answers over a reply box when it asks for something.
    ///
    /// A reply box is the anonymous way home: the node deposits relays and a
    /// random identifier instead of its own identity and address, and the
    /// answer waits at a relay until the node collects it.  It costs a second
    /// exchange per request - the deposit, and the collection after the
    /// answer - and it needs a directory that hands the box to the peer that
    /// answers.
    ///
    /// It is a setting and not the default of this version: together with
    /// [`NodeConfig::allow_sender_disclosure`] it decides which of the two
    /// ways a request takes, and a node that sets neither cannot send a
    /// request at all.  See item 1.10 of the roadmap.
    pub concealed_reply: bool,
    /// Explicitly allow this node to relay the traffic of other nodes.
    ///
    /// Defaults to `false`: a relay sends packets it did not originate.  Its
    /// previous and next hops observe that this node participates in the
    /// network, and an observer of both sides can correlate the forwarded
    /// traffic.  Set to `true` only for a simulated network or when the
    /// operator accepts this participation.  This guards the forwarding of
    /// onion layers in [`Node::poll_once`]; it is not permission to answer
    /// requests and does not make relaying anonymous.
    pub allow_relaying: bool,
    /// Explicitly allow this node to answer incoming requests.
    ///
    /// Defaults to `false`: an answer reveals that this node is alive and
    /// participates in the network, the work of the answer is spent on a
    /// request of the peer, and the answer travels over a reply path the
    /// peer chose.  Set to `true` only for a simulated network or when the
    /// operator accepts this participation.  This guards the answering of
    /// requests in [`Node::poll_once`]; it does not guard relaying
    /// ([`NodeConfig::allow_relaying`]), outgoing requests
    /// ([`NodeConfig::allow_sender_disclosure`]) or other transports, and
    /// it does not make answering anonymous.
    pub allow_answering: bool,
    /// Number of cover frames that a session carries.
    ///
    /// A cover frame is as long and as random as every other frame and it
    /// carries no message.  A node that sends cover frames fills its
    /// sessions up to this number, so that the number of the frames of a
    /// session says how much traffic a client chose to look like, not how
    /// many chunks a content has.  The default is zero: a node of this
    /// version sends no cover traffic unless its operator asks for it.
    pub cover_frames: usize,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            padding: PaddingPolicy::Fixed(DEFAULT_FRAME_SIZE),
            latency: LatencyPolicy::Immediate,
            safety_hops: 1,
            private_hops: 1,
            request_timeout: Duration::from_secs(5),
            allow_sender_disclosure: false,
            // The anonymous way home is available, but a node has to ask for
            // it: it is a second exchange per request, and the directory has
            // to hand the box to the peer.
            concealed_reply: false,
            allow_relaying: false,
            allow_answering: false,
            cover_frames: 0,
        }
    }
}

/// The identity of a node.
#[derive(Clone)]
pub struct NodeIdentity {
    /// Key pair of the node.
    pub keys: KeyPair,
    /// Node identifier.
    pub node_id: NodeId,
    /// Public description of the node.
    pub info: NodeInfo,
}

/// A node of the private routing network.
pub struct Node {
    /// Identity of the node.
    pub identity: NodeIdentity,
    /// The transport.
    pub net: Arc<dyn Net>,
    /// Configuration.
    pub config: NodeConfig,
    /// Known nodes.
    routing: Mutex<Vec<NodeInfo>>,
    /// The directory node (if this node knows one).
    /// Number of frames this node sent since it was built.
    ///
    /// The counter is the level that the cover traffic fills up to: a
    /// session of `NodeConfig::cover_frames` is a session whose number of
    /// frames is a multiple of it, and the rest of the frames are cover.
    frames_sent: AtomicU64,
    /// Number of the frames that were on the wire when the current session
    /// of this node started.
    ///
    /// [`Node::close_session`] fills the session up to the level of the
    /// configuration and moves this marker to the end of it.
    session_start: AtomicU64,
    directory: Mutex<Option<NodeInfo>>,
    /// Published routes of this node.
    private_route: Mutex<Option<PrivateRoute>>,
    /// Pending requests.
    pending: Mutex<HashMap<u64, Sender<PendingResponse>>>,
    /// Session keys of outgoing requests.
    ///
    /// A session key opens the answer of the request: it is wiped when the
    /// entry is removed, and when the node is dropped with requests still
    /// pending.
    sessions: Mutex<HashMap<u64, Zeroizing<[u8; 32]>>>,
    /// Directory role: published route blobs.
    pub directory_routes: Mutex<HashMap<[u8; 32], PublishedRoute>>,
    /// Directory role: the work tickets that it handed out and that are
    /// still unspent.
    ///
    /// A ticket is filed under its own challenge and carries the publisher
    /// that asked for it and the moment it stops being valid.  A ticket is
    /// spent when a route is published with it, and it is dropped when it is
    /// too old, so a captured ticket is not a ticket for later and the memory
    /// of the directory does not grow without a bound (roadmap item 1.2).
    directory_challenges: Mutex<HashMap<[u8; 32], IssuedChallenge>>,
    /// Directory role: whether it asks for the work of a ticket at all.
    ///
    /// On in every product build.  The switch exists so that a QA scenario can
    /// put the two directories next to each other and show what the work
    /// buys: with the switch off, a flood of identities fills the registry;
    /// with it on, every place in the registry costs a ticket and the hashing
    /// that answers it (roadmap item 1.2).
    pub requires_route_work: AtomicBool,
    /// Descriptors that were announced to the directory, by content id.
    ///
    /// The directory holds them sealed: it can hand a descriptor out, it
    /// cannot read it.  What it does hold in the clear is the content id
    /// and the alias, because that is what a claim of an alias is checked
    /// against.
    pub directory_descriptors:
        Mutex<HashMap<[u8; crate::torrent::CONTENT_ID_LEN], PublishedDescriptor>>,
    /// The publisher that claimed a public alias.
    ///
    /// Two publishers cannot claim one alias: the second claim is refused
    /// with a reason instead of shadowing the first one.
    pub directory_aliases: Mutex<HashMap<[u8; crate::torrent::ALIAS_LEN], [u8; 32]>>,
    /// Directory role: the seeds of a content, by content id.
    ///
    /// A content is served by its publisher and by every client that
    /// finished a transfer of it.  The directory hands the route of the
    /// publisher out with the announcement; the routes of the seeds are
    /// offered afterwards, and a client that cannot reach the publisher asks
    /// for them.  The list is bounded per content and holds routes, not
    /// nodes.
    pub directory_seeds:
        Mutex<HashMap<[u8; crate::torrent::CONTENT_ID_LEN], Vec<[u8; 32]>>>,
    /// Directory role: known nodes.
    ///
    /// The registry is private: it is filled through
    /// [`Node::register_node`], which keeps it inside its bounds.
    directory_nodes: Mutex<HashMap<NodeId, NodeInfo>>,
    /// Directory role: the index shards that the directory writes to.
    ///
    /// An announcement is not only a descriptor that the directory hands
    /// out: it is also a slot that the index has to hold, otherwise a
    /// client that pasted the magnet link of the content would never find
    /// a provider for it.  The directory therefore hands the slot and the
    /// keywords of every announcement that it takes to the shards of the
    /// index.  The list is private: it is set by the operator of the
    /// directory with [`Node::set_index_shards`].
    index_shards: Mutex<Vec<Arc<dyn crate::discovery::PirBackend>>>,
    /// Relay role: the answers that a peer left in a box.
    ///
    /// The boxes are bounded and so is the memory that they may hold: a
    /// sender that deposits boxes in a loop must not be able to empty the
    /// memory of a relay.  The old boxes make room for the new ones.
    letterbox: Mutex<HashMap<[u8; 32], Letter>>,
    /// Application handler.
    handler: Mutex<Option<Arc<dyn RequestHandler>>>,
    /// Random source.
    rng: Mutex<SeededRng>,
    /// Multiplexer state.
    mux: Mutex<Mux>,
    /// Statistics.
    stats: Mutex<NodeStats>,
    /// Stop flag of the background loop.
    stop: AtomicBool,
    /// Next request id.
    next_request: Mutex<u64>,
    /// Optional callback that drives the network while a request is pending.
    ///
    /// On a platform with threads a background worker polls the network; the
    /// browser build (`wasm32-unknown-unknown`) has no threads, there the
    /// caller installs a pump that polls the sibling nodes instead.
    pump: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Node {
    /// Create a node.
    pub fn new(net: Arc<dyn Net>, addr: NodeAddr, config: NodeConfig, seed: [u8; 32]) -> Result<Self> {
        let keys = KeyPair::generate()?;
        let node_id = NodeId::from_public_key(&keys.public());
        let info = NodeInfo {
            node_id,
            public_key: keys.public(),
            addr,
        };
        Ok(Node {
            identity: NodeIdentity { keys, node_id, info },
            net,
            config,
            routing: Mutex::new(Vec::new()),
            frames_sent: AtomicU64::new(0),
            session_start: AtomicU64::new(0),
            directory: Mutex::new(None),
            private_route: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            directory_routes: Mutex::new(HashMap::new()),
            directory_challenges: Mutex::new(HashMap::new()),
            requires_route_work: AtomicBool::new(true),
            directory_descriptors: Mutex::new(HashMap::new()),
            directory_aliases: Mutex::new(HashMap::new()),
            directory_seeds: Mutex::new(HashMap::new()),
            directory_nodes: Mutex::new(HashMap::new()),
            index_shards: Mutex::new(Vec::new()),
            letterbox: Mutex::new(HashMap::new()),
            handler: Mutex::new(None),
            rng: Mutex::new(SeededRng::from_seed(seed)),
            mux: Mutex::new(Mux::new()),
            stats: Mutex::new(NodeStats::default()),
            stop: AtomicBool::new(false),
            next_request: Mutex::new(1),
            pump: Mutex::new(None),
        })
    }

    /// Install a callback that is invoked while a request is pending.
    ///
    /// The callback has to make progress on the network (for example by
    /// polling the sibling nodes), otherwise the request would time out.
    pub fn set_pump(&self, pump: Arc<dyn Fn() + Send + Sync>) {
        *crate::guard::lock(&self.pump) = Some(pump);
    }

    /// Install the application handler.
    /// Install the index shards that the directory hands announcements to.
    ///
    /// A directory that indexes its announcements is the only way a content
    /// that a publisher announces becomes findable: the descriptor alone
    /// reaches a client that already holds the content id, and the slot is
    /// what answers the lookup of that id.  The shards are the backends of
    /// the index of the deployment; an empty list is a directory that only
    /// stores descriptors, which is what a test that checks the registry
    /// alone uses.
    pub fn set_index_shards(&self, shards: Vec<Arc<dyn crate::discovery::PirBackend>>) {
        *crate::guard::lock(&self.index_shards) = shards;
    }

    /// The index shards of this directory.
    pub fn index_shards(&self) -> Vec<Arc<dyn crate::discovery::PirBackend>> {
        crate::guard::lock(&self.index_shards).clone()
    }

    /// Install the handler that answers the requests of this node.
    ///
    /// A node answers one handler at a time: the bridge of the engine
    /// installs the seeder of a content, and the engine installs the
    /// handler that serves the contents of a client.  A node without a
    /// handler answers nothing, which is the state of a relay.
    pub fn set_handler(&self, handler: Arc<dyn RequestHandler>) {
        *crate::guard::lock(&self.handler) = Some(handler);
    }

    /// Set the directory node.
    pub fn set_directory(&self, directory: NodeInfo) {
        self.add_node(directory.clone());
        *crate::guard::lock(&self.directory) = Some(directory);
    }

    /// The directory node, if known.
    pub fn directory(&self) -> Option<NodeInfo> {
        crate::guard::lock(&self.directory).clone()
    }

    /// Remember a node in the routing table.
    pub fn add_node(&self, info: NodeInfo) {
        let mut routing = crate::guard::lock(&self.routing);
        if routing.iter().any(|entry| entry.node_id == info.node_id) {
            return;
        }
        // The table is bounded: a directory that answers with a huge node
        // list must not be able to exhaust the memory of the client.
        if routing.len() >= MAX_ROUTING_TABLE {
            return;
        }
        routing.push(info);
    }

    /// Known nodes.
    pub fn routing_table(&self) -> Vec<NodeInfo> {
        crate::guard::lock(&self.routing).clone()
    }

    /// Remember a node in the registry of the directory.
    ///
    /// The registry is bounded: a directory that is asked to remember an
    /// unbounded number of nodes would empty the memory of the process, and
    /// the answer of a node list would grow with it.  The method reports
    /// whether the node was remembered.
    pub fn register_node(&self, info: NodeInfo) -> bool {
        let mut table = crate::guard::lock(&self.directory_nodes);
        if table.len() >= MAX_DIRECTORY_NODES && !table.contains_key(&info.node_id) {
            return false;
        }
        table.insert(info.node_id, info);
        true
    }

    /// Number of nodes in the registry of the directory.
    pub fn directory_node_count(&self) -> usize {
        crate::guard::lock(&self.directory_nodes).len()
    }

    /// Number of messages that this node is still reassembling.
    ///
    /// A message of several fragments is handed over when its last frame is
    /// there.  A buffer that is left belongs to a message that arrived in
    /// part: the difference between a relay that held no letter and a letter
    /// that was torn on the way.
    pub fn reassembling(&self) -> usize {
        crate::guard::lock(&self.mux).pending_messages()
    }

    /// The packets that the transport of this node dropped, and the packets
    /// that wait in the inbox of an endpoint of this network.
    ///
    /// A packet that the network counted and that no node received is a
    /// packet that the transport dropped: the two numbers side by side are
    /// what tells a letter that was never sent from one that was sent and
    /// lost.
    pub fn wire_counts(&self) -> (u64, u64) {
        (self.net.dropped_packets(), self.net.waiting_packets() as u64)
    }

    /// Number of letters that this relay keeps.
    pub fn letterbox_len(&self) -> usize {
        crate::guard::lock(&self.letterbox).len()
    }

    /// Statistics of this node.
    pub fn stats(&self) -> NodeStats {
        let mut stats = crate::guard::lock(&self.stats).clone();
        // The transport drops packets as well: a queue that is full or a
        // socket that refuses the packet.  Such a packet never reaches
        // the node, so the node cannot count it.  The number of the
        // dropped packets has to cover both, otherwise it tells half of
        // the story.
        stats.packets_dropped += self.net.dropped_packets();
        stats
    }

    /// Our published private route.
    pub fn private_route(&self) -> Option<PrivateRoute> {
        crate::guard::lock(&self.private_route).clone()
    }

    fn pad_size(&self) -> Option<usize> {
        match self.config.padding {
            PaddingPolicy::None => None,
            PaddingPolicy::Fixed(size) => Some(size),
        }
    }

    fn allocate_request_id(&self) -> u64 {
        let mut counter = crate::guard::lock(&self.next_request);
        let id = *counter;
        *counter = counter.wrapping_add(1).max(1);
        id
    }

    /// Pick `count` random hops from the routing table.
    fn random_hops(&self, count: usize, exclude: &[NodeId]) -> Vec<RouteHop> {
        let routing = crate::guard::lock(&self.routing).clone();
        let mut candidates: Vec<NodeInfo> = routing
            .into_iter()
            .filter(|info| info.node_id != self.identity.node_id)
            .filter(|info| !exclude.contains(&info.node_id))
            .collect();
        let mut rng = crate::guard::lock(&self.rng);
        rng.shuffle(&mut candidates);
        candidates
            .into_iter()
            .take(count)
            .map(|info| RouteHop::from(&info))
            .collect()
    }

    /// Build a reply path: `count` random relays ending in this node.
    ///
    /// The relays of the reply path must not be part of the forward path:
    /// a node that sees both directions would learn the address of the
    /// sender *and* the address of the receiver.  The directory is a well
    /// known server and never a relay, it would connect the two ends of a
    /// transfer.
    pub fn build_reply_path(&self, count: usize, exclude: &[NodeId]) -> Vec<NodeInfo> {
        let mut excluded = exclude.to_vec();
        if let Some(directory) = self.directory() {
            excluded.push(directory.node_id);
        }
        let mut path: Vec<NodeInfo> = self
            .random_hops(count, &excluded)
            .into_iter()
            .map(|hop| NodeInfo {
                node_id: hop.node_id,
                public_key: hop.public_key,
                addr: hop.addr,
            })
            .collect();
        path.push(self.identity.info.clone());
        path
    }

    /// Build a reply box: a few relays and a key that exists for it alone.
    ///
    /// The box is the anonymous way home.  It names relays and a random
    /// identifier and nothing that points back to this node - not its node
    /// id, not its address - so the peer that answers learns only where the
    /// answer waits.
    ///
    /// The box travels inside the request that it belongs to, so it costs
    /// no exchange of its own, and it cannot be handed out to a peer that
    /// did not ask: only the peer that receives the request knows it.
    fn build_reply_box(&self, exclude: &[NodeId]) -> Result<(ReplyBox, KeyPair)> {
        // The relays of the box must not be part of the forward path: a
        // node that sees both the request and the answer knows both ends.
        let mut excluded = exclude.to_vec();
        if let Some(directory) = self.directory() {
            excluded.push(directory.node_id);
        }
        let relays = self.random_hops(MAX_BOX_RELAYS.min(self.config.private_hops.max(1)), &excluded);
        if relays.is_empty() {
            return Err(Error::NotFound(
                "the routing table has no relay for a reply box".into(),
            ));
        }
        // A request that carries a box travels as a JSON document, because
        // the compact format has no room for a box (see `wire::encode`).
        // The document is as wide as the box: a handful of relays with their
        // addresses and keys.  A frame that is smaller than the document
        // cannot carry the request at all - it would be cut into fragments
        // that the peer never receives - so the client is told that its
        // configuration cannot carry the anonymous way home instead of
        // spending three attempts on a packet that cannot arrive.
        let carrying = 32
            + MAX_BOX_RELAYS * (crate::transport::NODE_ID_LEN + 32 + 64 + 16 + 8)
            + 512;
        if let Some(size) = self.pad_size() {
            if size < carrying {
                return Err(Error::InvalidArgument(format!(
                    "a frame of {size} bytes cannot carry a request with a reply box: a box needs a frame of at least {carrying} bytes (raise `frame_size`)"
                )));
            }
        }
        let mut box_id = [0u8; 32];
        fill_random(&mut box_id)?;
        // A key of this box alone: the relays that store the answer do not
        // learn what they carry, and the key is dropped with the box.
        let key = KeyPair::generate()?;
        let reply_box = ReplyBox {
            relays: relays
                .into_iter()
                .map(|hop| NodeInfo {
                    node_id: hop.node_id,
                    public_key: hop.public_key,
                    addr: hop.addr,
                })
                .collect(),
            box_id,
            reply_key: key.public(),
            expires_in: MAX_BOX_LIFETIME_SECS,
        };
        Ok((reply_box, key))
    }

    /// Collect the answer of a box from the relays of it.
    ///
    /// The relays are asked one after the other until one of them hands the
    /// letter over: a relay that is dead or that dropped the letter must not
    /// take the answer with it.  The letter is sealed to the key of the box,
    /// so a relay could neither read it nor change it - the opening below
    /// fails if it did.
    ///
    /// The opened letter carries the frames of the answer, the very frames
    /// that a reply path would have delivered here.  They are handed to the
    /// ordinary inbound path, so the answer is decoded, reassembled and
    /// delivered by the same code as on the way back, and the session of the
    /// request is what identifies it.
    fn collect_from_box(
        &self,
        reply_box: &ReplyBox,
        key: &KeyPair,
        rx: &Receiver<PendingResponse>,
        timeout: Duration,
    ) -> Result<Message> {
        // The answer may not be there yet when the box is first asked: the
        // peer that answers needs the time of a round trip of the overlay.
        // The box is therefore asked again and again, until the time of the
        // collection is over or a relay hands the letter over.
        //
        // The rounds are counted instead of timed, because the browser build
        // has no clock, and the count is a bound and not the budget: a
        // client that gave up after a fixed number of short looks would give
        // up on a peer that is merely slow, and a pause that is wide enough
        // for the slowest overlay the suite builds is a pause that a
        // transfer cannot afford to spend on each of its rounds.  The number
        // of the rounds is therefore the number of the looks, and a deadline
        // - where a clock exists - is what the wait is measured against.
        let min_looks = 4u32;
        let max_looks = 64u32;
        let slice = timeout.max(Duration::from_millis(20));
        let deadline = deadline_after(timeout);
        let mut report = SweepReport::default();
        let mut look = 0u32;
        loop {
            // The looks are counted so that the browser build, which has no
            // clock, is bounded; where a clock exists, the deadline is what
            // the collection is measured against - and it is a reason to look
            // *longer*, never to look fewer times than the minimum.  An
            // overlay under load spends a whole budget on a single round trip
            // of the box, and a client that gave up after one look would call
            // a peer that is merely busy a peer that did not answer.
            if look >= max_looks || (look >= min_looks && deadline_has_passed(deadline)) {
                break;
            }
            match self.sweep_box(reply_box, key, rx, slice, &mut report)? {
                Some(message) => return Ok(message),
                None => {}
            }
            look += 1;
            if look >= max_looks {
                break;
            }
            // The overlay makes progress while the collection waits: the
            // letter of the peer travels through the relays of the network
            // in the meantime.
            //
            // The pause is spent in the pump and not in a sleep: an engine
            // whose caller drives it has no thread that moves the other
            // nodes, and a client that slept would wake up into a network
            // that made no progress at all - the answer would be "there in a
            // moment" for ever.
            //
            // The pause spreads what is left of the budget over the looks
            // that are still owed: a peer that is slow is waited for as long
            // as the collection was given, and a peer that answers at once is
            // not waited for at all.  Once the budget is spent, the minimum
            // of the looks is what remains, with a short pause between them.
            let pause = match deadline {
                Some(deadline) if !deadline_has_passed(Some(deadline)) => {
                    spread_over(deadline, min_looks)
                }
                _ => COLLECTION_ROUND_PAUSE,
            };
            if pause.is_zero() {
                break;
            }
            self.wait_with_progress(pause);
        }
        Err(Error::NotFound(format!(
            "the box held no letter in time ({} relays asked, {} of them held nothing, {} could not be reached, {} letters did not open, last word of a relay: {:?})",
            report.asked, report.empty, report.unreachable, report.unsealed, report.last_error
        )))
    }

    /// Ask every relay of a box once.
    fn sweep_box(
        &self,
        reply_box: &ReplyBox,
        key: &KeyPair,
        rx: &Receiver<PendingResponse>,
        timeout: Duration,
        report: &mut SweepReport,
    ) -> Result<Option<Message>> {
        // The relay of a box is addressed directly, so one round trip of
        // the overlay is the whole of its budget.  A relay that is dead is
        // counted as one that could not be asked and the next one of the box
        // is tried: waiting half the budget of the request for every relay
        // of every attempt would spend the request on a box that is not
        // there, and the peer of the answer is what the budget is for.
        let per_relay = timeout
            .min(COLLECTION_RELAY_TIMEOUT)
            .max(Duration::from_millis(20));
        for relay in &reply_box.relays {
            let request = RequestPayload::CollectLetter {
                box_id: reply_box.box_id,
            };
            let hops = self.hops_to_node(relay);
            // The collection is a request of its own and it travels the
            // ordinary way: the relays of the box are the nodes that this
            // client chose, they learn the reply path of the collection and
            // not what is collected.
            let answer = match self
                .request_revealing(&hops, &request, per_relay, wire::WIRE_VERSION)
            {
                Ok(answer) => answer,
                // A relay that cannot be reached is a relay that cannot be
                // asked: the next one of the box is.
                Err(_) => {
                    report.unreachable += 1;
                    continue;
                }
            };
            report.asked += 1;
            let body = match answer {
                Message::Response {
                    payload: ResponsePayload::Letter { body },
                    ..
                } => body,
                // No letter for the box yet, or the box expired: the next
                // relay of the box is asked as well.
                Message::Error { message, .. } => {
                    report.empty += 1;
                    report.last_error = Some(message);
                    continue;
                }
                unexpected => {
                    discard_response(unexpected);
                    continue;
                }
            };
            // The letter was sealed by the peer to the key of the box.  The
            // relay copied it without reading it, so the seal is what the
            // client trusts, not the relay.  A relay that stored garbage
            // makes the opening fail; the next relay of the box is asked.
            match self.open_and_deliver_letter(key, &body, rx, per_relay) {
                Ok(message) => {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.boxes_collected += 1;
                    drop(stats);
                    return Ok(Some(message));
                }
                Err(_) => {
                    report.unsealed += 1;
                    continue;
                }
            }
        }
        Ok(None)
    }

    /// Open a letter and hand its frames to the ordinary inbound path.
    ///
    /// The frames of a letter are the frames of the answer: they are
    /// reassembled, decoded and delivered by the same code as the frames of
    /// a reply path, and the pending channel of the request receives the
    /// answer.
    fn open_and_deliver_letter(
        &self,
        key: &KeyPair,
        body: &[u8],
        rx: &Receiver<PendingResponse>,
        timeout: Duration,
    ) -> Result<Message> {
        let plaintext = Zeroizing::new(self.open_letter(key, body)?);
        let mut buffers = unbundle_frames(&plaintext)?;
        for buffer in &mut buffers {
            let decoded = crate::transport::decode_frame(buffer).and_then(|(frame, _)| {
                let handled = self.handle_frame(&frame);
                let mut payload = frame.payload;
                wipe_inbound_buffer(&mut payload);
                handled
            });
            // The frames of the answer are the cleartext of the peer: they
            // are wiped whether the handling accepted them or not.
            wipe_inbound_buffer(buffer);
            decoded?;
        }
        self.wait_for_response(rx, timeout)
    }

    /// Open a letter with the key of its box.
    ///
    /// The ephemeral key of the peer travels in front of the body: a letter
    /// without it cannot be opened, and a relay that wrote a letter of its
    /// own cannot make it open.
    fn open_letter(&self, key: &KeyPair, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() < 32 + crate::crypto::TAG_LEN {
            return Err(Error::Protocol("the letter is truncated".into()));
        }
        let mut ephemeral_pub = [0u8; 32];
        ephemeral_pub.copy_from_slice(&body[0..32]);
        let mut shared = key.diffie_hellman(&ephemeral_pub)?;
        let mut sealing_key = derive_key(&shared, b"blackbox-letter-v1");
        wipe_key_material(&mut shared);
        let aead = Aead::new(sealing_key);
        wipe_key_material(&mut sealing_key);
        aead.open(&body[32..], b"letter")
    }

    /// Ask the directory for the ticket that a new route costs.
    ///
    /// The directory hands out a challenge and the number of zero bits that
    /// the hash of a route id has to carry for it (roadmap item 1.2).  A node
    /// asks before it publishes, and it asks again when a ticket is refused -
    /// the ticket of a directory is good for one route and for a couple of
    /// minutes.
    fn request_route_challenge(&self, directory: &NodeInfo) -> Result<([u8; 32], u32)> {
        let hops = self.hops_to_node(directory);
        let answer = self.request(
            &hops,
            RequestPayload::RequestRouteChallenge {
                publisher: self.identity.keys.public(),
            },
            self.config.request_timeout,
        )?;
        match answer {
            Message::Response {
                payload: ResponsePayload::Challenge { challenge, bits, .. },
                ..
            } => Ok((challenge, bits)),
            Message::Error { message, .. } => {
                Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                Err(Error::Protocol(
                    "unexpected answer to the request of a ticket".into(),
                ))
            }
        }
    }

    /// Ask this directory for a ticket, and answer with it for a test.
    ///
    /// The ticket is drawn by the directory's own code — it is filed in the
    /// book of the directory and it names the publisher that asked for it — so
    /// a test or a QA scenario that publishes with it walks the path of a real
    /// publisher, without a network in between (roadmap item 1.2).  The
    /// number of zero bits that the ticket asks for comes with the challenge,
    /// so a scenario can grind it the way a publisher grinds it.
    pub(crate) fn ticket_for_test(&self, publisher: &[u8; 32]) -> Result<([u8; 32], u32)> {
        match self.handle_request(
            &[0u8; 32],
            RequestPayload::RequestRouteChallenge {
                publisher: *publisher,
            },
        )? {
            ResponsePayload::Challenge {
                challenge, bits, ..
            } => Ok((challenge, bits)),
            _ => Err(Error::Protocol(
                "the directory did not hand out a ticket".into(),
            )),
        }
    }

    /// Seal a route of `route_id` for a publisher that is not this node.
    ///
    /// A route blob opens only with the shared secret of the publisher and the
    /// directory, so a scenario that plays the publisher can seal one without
    /// being a node of the network.  Visible from the rest of the crate for the
    /// QA scenarios (roadmap item 1.2).
    pub(crate) fn seal_route_for(
        &self,
        publisher: &KeyPair,
        route_id: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let exit = RouteHop {
            node_id: NodeId::from_public_key(&publisher.public()),
            public_key: publisher.public(),
            addr: NodeAddr::new("127.0.0.1", 1),
        };
        let route = PrivateRoute {
            hops: Vec::new(),
            exit,
            route_id: *route_id,
        };
        let mut shared = publisher.diffie_hellman(&self.identity.keys.public())?;
        let mut key = derive_key(&shared, b"blackbox-directory-v1");
        wipe_key_material(&mut shared);
        let aead = Aead::new(key);
        wipe_key_material(&mut key);
        let plaintext = Zeroizing::new(serde_json::to_vec(&route)?);
        let sealed = aead.seal(&plaintext, b"route")?;
        let mut blob = Vec::with_capacity(32 + sealed.len());
        blob.extend_from_slice(&publisher.public());
        blob.extend_from_slice(&sealed);
        Ok(blob)
    }

    /// Publish a private route for this node in the directory.
    ///
    /// The route carries the work of a ticket of the directory (roadmap item
    /// 1.2): the identifier is chosen so that its hash, bound to the ticket
    /// and to this publisher, starts with enough zero bits.  The work is what
    /// makes a flood of useless routes cost something, and it is per route so
    /// that an honest publisher pays it once.
    pub fn publish_private_route(&self, hops: usize) -> Result<PrivateRoute> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        // The directory is a well known server, it is never used as an
        // anonymous relay of a private route.
        let excluded = match self.directory() {
            Some(info) => vec![info.node_id],
            None => Vec::new(),
        };
        let selected = self.random_hops(hops, &excluded);
        let (challenge, bits) = self.request_route_challenge(&directory)?;
        let publisher = self.identity.keys.public();
        let mut route_id = [0u8; 32];
        fill_random(&mut route_id)?;
        // The work is the choice of an identifier, and it is bounded: a
        // directory that asks for more work than a route can carry is refused
        // instead of grinding forever.  The expected number of tries is
        // 2^bits, and the bound is generous next to it.
        let attempts = route_work_attempts(bits);
        let mut done = false;
        for _ in 0..attempts {
            if route_carries_work(&challenge, &publisher, &route_id, bits) {
                done = true;
                break;
            }
            // The chain of identifiers is as unpredictable as its first link,
            // and the first link is drawn from the operating system.  One read
            // of entropy serves the whole search.
            route_id = next_route_id(&route_id);
        }
        if !done {
            return Err(Error::Protocol(
                "the directory asked for more work than a route id may carry".into(),
            ));
        }
        let exit = RouteHop {
            node_id: self.identity.node_id,
            public_key: self.identity.keys.public(),
            addr: self.identity.info.addr.clone(),
        };
        let route = PrivateRoute {
            hops: selected.clone(),
            exit,
            route_id,
        };
        // The blob is sealed to the directory, the directory can hand it out
        // but cannot read the route itself.  The public key of the publisher
        // is part of the blob so that the directory can derive the very same
        // shared secret.
        let mut shared = self.identity.keys.diffie_hellman(&directory.public_key)?;
        let mut key = derive_key(&shared, b"blackbox-directory-v1");
        wipe_key_material(&mut shared);
        let aead = Aead::new(key);
        wipe_key_material(&mut key);
        let plaintext = Zeroizing::new(serde_json::to_vec(&route)?);
        let sealed = aead.seal(&plaintext, b"route")?;
        let mut blob = Vec::with_capacity(32 + sealed.len());
        blob.extend_from_slice(&self.identity.keys.public());
        blob.extend_from_slice(&sealed);

        let request = RequestPayload::PublishRoute {
            route_id,
            challenge,
            blob: blob.clone(),
        };
        let hops = self.hops_to_node(&directory);
        // The route is only published when the directory confirms it.  A
        // directory that refuses the route (the registry is full, the blob
        // is malformed, the route id belongs to somebody else) answers with
        // an error, and the publisher has to know about it: otherwise it
        // would hand out a route that nobody can fetch.
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            } => {}
            Message::Error { message, .. } => {
                return Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                return Err(Error::Protocol("unexpected directory response".into()));
            }
        }
        *crate::guard::lock(&self.private_route) = Some(route.clone());
        Ok(route)
    }

    /// Announce the descriptor of a content to the directory.
    ///
    /// The descriptor is sealed to `secret`, the secret of the magnet of the
    /// publisher, so the directory can hand it out without being able to
    /// read it: the plan of a content stays with the holders of the magnet
    /// link.  The directory does check two things, and it can, because both
    /// travel in the clear: that the content id belongs to this publisher,
    /// and that the public alias, when there is one, is not claimed by
    /// another publisher.
    ///
    /// The descriptor is bound into the content id of the announcement: a
    /// directory that handed out the descriptor of another content under
    /// this id would be caught by the client, which verifies the content id
    /// of every descriptor it opens.
    pub fn publish_descriptor(
        &self,
        secret: &[u8; crate::torrent::SECRET_LEN],
        descriptor: &crate::torrent::TorrentDescriptor,
        keywords: &[String],
        provider_route: Option<[u8; 32]>,
    ) -> Result<[u8; crate::torrent::CONTENT_ID_LEN]> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        // The descriptor has to be a plan that a client can act on: the
        // directory is not the place to find that out, but a publisher that
        // announces a broken plan would only learn it from the first client
        // that fails.
        descriptor.validate()?;
        let content_id = descriptor.compute_info_hash();
        if descriptor.info_hash != content_id {
            return Err(Error::InvalidArgument(
                "the descriptor does not match its own content id".into(),
            ));
        }
        if let Some(alias) = &descriptor.alias {
            if !descriptor.claims_alias(alias) {
                return Err(Error::InvalidArgument(
                    "the descriptor does not cover the alias it carries".into(),
                ));
            }
        }
        // The blob is sealed to the secret of the magnet: it is the same
        // blob that a client opens with `torrent::open_descriptor`, so the
        // two ends agree on the key and on the associated data.  The
        // envelope around it lets the directory see that the announcement
        // comes from the holder of a private key; the descriptor itself is
        // only readable with the secret.
        let sealed = crate::torrent::seal_descriptor(secret, descriptor)?;
        // The envelope of an announcement is built the way the envelope of
        // a route is: the publisher key travels first, so that the
        // directory can derive the shared secret, and the rest is sealed
        // with it.  Only the holder of that private key can produce such a
        // blob, which is what binds an announcement to its publisher.
        let mut shared = self.identity.keys.diffie_hellman(&directory.public_key)?;
        let mut envelope_key = derive_key(&shared, b"blackbox-directory-v1");
        wipe_key_material(&mut shared);
        let envelope = Aead::new(envelope_key);
        wipe_key_material(&mut envelope_key);
        let sealed_envelope = envelope.seal(&sealed, b"descriptor-announce")?;
        let mut payload_blob = Vec::with_capacity(32 + sealed_envelope.len());
        payload_blob.extend_from_slice(&self.identity.keys.public());
        payload_blob.extend_from_slice(&sealed_envelope);
        // The directory cannot open the plan, so it cannot index the
        // content by itself.  The publisher states the size, the identifier
        // of the sealed plan and the keywords of its own content, and the
        // directory hands them to the index together with the slot.  A
        // client does not trust any of them: it opens the plan and checks it
        // against the content id before it acts on it.
        let descriptor_id = crate::torrent::descriptor_id(descriptor);
        // A keyword that normalises to nothing is not a keyword, and the
        // shards would drop it.  The publisher drops it here, so that the
        // payload that travels is the list that is indexed.
        let keywords: Vec<String> = keywords
            .iter()
            .map(|keyword| crate::discovery::normalise_keyword(keyword))
            .filter(|keyword| !keyword.is_empty())
            .collect();
        // The route under which the publisher serves the content is the
        // route of the node, unless the caller names one: a caller that
        // announces for a route it holds itself names it, so that the
        // announcement and the route cannot disagree.  A node without a
        // route announces a route of zeroes, and a client that resolves such
        // a content is told the truth about it: there is a plan and no way
        // to reach a source of it.
        let provider_route = provider_route.unwrap_or_else(|| {
            crate::guard::lock(&self.private_route)
                .as_ref()
                .map(|route| route.route_id)
                .unwrap_or([0u8; 32])
        });
        let request = RequestPayload::PublishDescriptor {
            content_id,
            alias: descriptor.alias,
            blob: payload_blob,
            size: descriptor.size,
            descriptor_id,
            provider_route,
            keywords,
        };
        let hops = self.hops_to_node(&directory);
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            } => {}
            Message::Error { message, .. } => {
                return Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                return Err(Error::Protocol("unexpected directory response".into()));
            }
        }
        Ok(content_id)
    }

    /// Withdraw a descriptor that this node announced.
    ///
    /// The withdrawal is the mirror of the announcement: the envelope proves
    /// that the request comes from the publisher whose content it is, the
    /// directory drops the descriptor and releases the alias, and it hands
    /// the withdrawal to the shards of the index, which append a slot of the
    /// content id with the withdrawal flag.  Nothing is erased: the index
    /// stays the length that every shard commits to, and a client that
    /// resolves the content from then on finds the withdrawal instead of a
    /// provider.
    ///
    /// A content that this node never announced, or that another publisher
    /// announced, is refused by the directory with a reason.  A content that
    /// is already withdrawn reports `Ok(false)`: the publication is gone
    /// either way, and a second withdrawal is not an error.
    pub fn withdraw_descriptor(
        &self,
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<bool> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        // The envelope is built the way the envelope of an announcement is
        // built: the publisher key travels first, and the rest is sealed with
        // the shared secret, bound to the content id of the withdrawal.
        let mut shared = self.identity.keys.diffie_hellman(&directory.public_key)?;
        let mut envelope_key = derive_key(&shared, b"blackbox-directory-v1");
        wipe_key_material(&mut shared);
        let envelope = Aead::new(envelope_key);
        wipe_key_material(&mut envelope_key);
        let sealed = envelope.seal(&content_id, &withdrawal_aad(&content_id))?;
        let mut blob = Vec::with_capacity(32 + sealed.len());
        blob.extend_from_slice(&self.identity.keys.public());
        blob.extend_from_slice(&sealed);
        let request = RequestPayload::WithdrawDescriptor {
            content_id,
            publisher: self.identity.keys.public(),
            blob,
        };
        let hops = self.hops_to_node(&directory);
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            } => Ok(true),
            Message::Error { message, .. } => {
                Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                Err(Error::Protocol("unexpected directory response".into()))
            }
        }
    }

    /// Fetch the descriptor of a content from the directory.
    ///
    /// The answer is still sealed: the caller opens it with the secret of
    /// the magnet, and the alias travels next to it so that a client that
    /// knows the content by a public name can check the claim.
    pub fn fetch_descriptor(
        &self,
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<(Vec<u8>, Option<[u8; crate::torrent::ALIAS_LEN]>)> {
        let (blob, alias, _) = self.fetch_announcement(content_id)?;
        Ok((blob, alias))
    }

    /// Fetch the announcement of a content with the route of its publisher.
    ///
    /// The route travels with the announcement because it is the first
    /// source of the content: a magnet link that came out of a blind search
    /// carries no route at all, and the route of the announcement is how a
    /// client reaches a provider without having been told one.  A publisher
    /// that announced before it published a route announced a route of
    /// zeroes, and the answer is the truth about that content at that
    /// moment.
    pub fn fetch_announcement(
        &self,
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<(
        Vec<u8>,
        Option<[u8; crate::torrent::ALIAS_LEN]>,
        [u8; 32],
    )> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        let request = RequestPayload::FetchDescriptor { content_id };
        let hops = self.hops_to_node(&directory);
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload:
                    ResponsePayload::PublishedDescriptor {
                        blob,
                        alias,
                        provider_route,
                    },
                ..
            } => Ok((blob, alias, provider_route)),
            Message::Error { message, .. } => {
                Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                Err(Error::Protocol("unexpected directory response".into()))
            }
        }
    }

    /// Offer this node as a further source of a content.
    ///
    /// The offer is what makes a content outlive the peer that served it: a
    /// client that finished a transfer names a route of its own, and the
    /// clients that ask the directory where the content can be had find it
    /// next to the publisher (item 3.1).  The directory checks that the
    /// route exists and that it holds the content, and it remembers the
    /// route - nothing else travels, because the plan of the content is the
    /// plan that the publisher announced.
    pub fn offer_seed(
        &self,
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
        route_id: [u8; 32],
    ) -> Result<()> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        let request = RequestPayload::OfferSeed {
            content_id,
            route_id,
        };
        let hops = self.hops_to_node(&directory);
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            } => Ok(()),
            Message::Error { message, .. } => {
                Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                Err(Error::Protocol("unexpected directory response".into()))
            }
        }
    }

    /// Ask the directory which routes serve a content.
    ///
    /// The first route is the one of the announcement, the others are the
    /// seeds that offered themselves.  The list is what a client works
    /// through when a source stops answering, and it is the list a client
    /// that finished a transfer joins by offering itself.
    ///
    /// A content that the directory does not hold answers with no route at
    /// all instead of an error: a client that fell back to this list still
    /// has the source of its link, and a content of a deployment whose
    /// directory does not answer is not a broken request.
    pub fn fetch_seeds(
        &self,
        content_id: [u8; crate::torrent::CONTENT_ID_LEN],
    ) -> Result<Vec<[u8; 32]>> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        let request = RequestPayload::FetchSeeds { content_id };
        let hops = self.hops_to_node(&directory);
        match self.request(&hops, request, self.config.request_timeout)? {
            Message::Response {
                payload: ResponsePayload::Seeds { routes },
                ..
            } => Ok(routes),
            // A directory that does not hold the content names the reason,
            // and the reason is what the caller has to read: an unknown
            // content and a content whose seeds are all gone are different
            // answers, and only one of them tells the user to try again.
            Message::Error { message, .. } => {
                Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                Err(Error::Protocol("unexpected directory response".into()))
            }
        }
    }

    /// Fetch a published private route from the directory.
    pub fn fetch_private_route(&self, route_id: [u8; 32]) -> Result<PrivateRoute> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        // The ephemeral key pair lets the directory re-seal the route blob
        // exclusively for this requester.
        let mut ephemeral_secret = [0u8; 32];
        fill_random(&mut ephemeral_secret)?;
        let ephemeral = KeyPair::from_secret(ephemeral_secret);
        // The pair copied the secret: the local copy is wiped.
        wipe_key_material(&mut ephemeral_secret);
        let request = RequestPayload::FetchRoute {
            route_id,
            ephemeral_pub: ephemeral.public(),
        };
        let hops = self.hops_to_node(&directory);
        let response = self.request(&hops, request, self.config.request_timeout)?;
        let blob = match response {
            Message::Response {
                payload: ResponsePayload::Route { blob },
                ..
            } => blob,
            Message::Error { message, .. } => {
                return Err(Error::Protocol(format!("directory error: {message}")))
            }
            unexpected => {
                discard_response(unexpected);
                return Err(Error::Protocol("unexpected directory response".into()));
            }
        };
        // The directory re-sealed the blob to our ephemeral key.
        let mut shared = ephemeral.diffie_hellman(&directory.public_key)?;
        let mut key = derive_key(&shared, b"blackbox-directory-v1");
        wipe_key_material(&mut shared);
        let aead = Aead::new(key);
        wipe_key_material(&mut key);
        let plaintext = Zeroizing::new(aead.open(&blob, b"route")?);
        let route: PrivateRoute = serde_json::from_slice(&plaintext)?;
        // The receiver chooses the relays and may accidentally pick the
        // sender.  Such a hop is removed when the compiled route is built,
        // the sender must never relay its own traffic.
        if route.exit.node_id == self.identity.node_id {
            return Err(Error::Protocol(
                "the published private route points at the requester".into(),
            ));
        }
        // Roadmap item 1.1: a sender is handed the receiver of a route and it
        // does not need the *address* of the receiver.  The layer that ends the
        // path is addressed to the last relay of the route, and that relay
        // resolves the next hop - the receiver - out of its own routing table,
        // the table that the directory writes.  The address is therefore not
        // part of what a sender receives.
        //
        // A route whose first hop already is the receiver keeps the address:
        // without a relay the sender has to address the receiver itself, and
        // that residue is reported by the self test instead of being hidden.
        let mut route = route;
        if !route.hops.is_empty() {
            route.exit.addr = NodeAddr::new("", 0);
        }
        Ok(PrivateRoute { route_id, ..route })
    }

    /// Ask the directory for a list of known nodes.
    pub fn refresh_routing_table(&self) -> Result<usize> {
        let directory = self
            .directory()
            .ok_or_else(|| Error::InvalidArgument("no directory configured".into()))?;
        let hops = self.hops_to_node(&directory);
        let response = self.request(
            &hops,
            RequestPayload::NodeList,
            self.config.request_timeout,
        )?;
        let nodes = match response {
            Message::Response {
                payload: ResponsePayload::Nodes { nodes },
                ..
            } => nodes,
            unexpected => {
                discard_response(unexpected);
                return Err(Error::Protocol("unexpected node list response".into()));
            }
        };
        let count = nodes.len();
        for node in nodes {
            self.add_node(node);
        }
        Ok(count)
    }

    fn hops_to_node(&self, info: &NodeInfo) -> Vec<RouteHop> {
        vec![RouteHop::from(info)]
    }

    /// Build a compiled route towards a receiver.
    ///
    /// The safety route is chosen locally, the private route is the one the
    /// receiver published.  Neither half knows the complete path.
    pub fn build_compiled_route(&self, private_route: &PrivateRoute) -> CompiledRoute {
        // The two halves of the compiled route are disjoint: a node of the
        // private route must never learn the address of the sender.
        let mut excluded = vec![self.identity.node_id, private_route.exit.node_id];
        excluded.extend(private_route.hops.iter().map(|hop| hop.node_id));
        // The directory is a well known server, it must never relay
        // traffic: it knows the index and would learn the sender as well
        // as the receiver of every transfer that passes through it.
        if let Some(directory) = self.directory() {
            excluded.push(directory.node_id);
        }
        let safety_hops = self.random_hops(self.config.safety_hops, &excluded);
        self.build_compiled_route_with_safety(private_route, safety_hops)
    }

    /// Build a compiled route with an explicitly chosen safety route.
    ///
    /// The sender uses this variant to retry a request over a *different*
    /// safety route when a relay of the previous attempt did not answer.
    pub fn build_compiled_route_with_safety(
        &self,
        private_route: &PrivateRoute,
        safety_hops: Vec<RouteHop>,
    ) -> CompiledRoute {
        // A safety hop must not be the receiver and must not be a relay of
        // the private route.
        let safety_hops: Vec<RouteHop> = safety_hops
            .into_iter()
            .filter(|hop| hop.node_id != private_route.exit.node_id)
            .filter(|hop| {
                !private_route
                    .hops
                    .iter()
                    .any(|private| private.node_id == hop.node_id)
            })
            .filter(|hop| hop.node_id != self.identity.node_id)
            // The directory is a well known server and never a relay.
            .filter(|hop| self.directory().map(|info| info.node_id) != Some(hop.node_id))
            .collect();
        // A published private route may contain this node (the publisher
        // picked it as a relay).  Using ourselves as a relay would expose the
        // sender, so such hops are dropped.
        let private_hops: Vec<RouteHop> = private_route
            .hops
            .iter()
            .filter(|hop| hop.node_id != self.identity.node_id)
            .cloned()
            .collect();
        let mut private = private_route.clone();
        private.hops = private_hops;
        // The sender is handed the node id and the public key of the receiver
        // and it does not need the *address* of the receiver (roadmap item
        // 1.1).  The last layer of the path is addressed to the last relay of
        // the route, and that relay resolves the next hop - the receiver - out
        // of its own routing table, which the directory writes.  A hop whose
        // header carries no address is a hop that no relay may take an address
        // from, and that is the point: the packet of the sender never names
        // the machine that holds the content.
        //
        // A route whose first hop already is the receiver has no relay in
        // front of it: the sender has to address the receiver itself, and the
        // self test reports that residue instead of hiding it.
        if !private.hops.is_empty() || !safety_hops.is_empty() {
            private.exit.addr = NodeAddr::new("", 0);
        }
        CompiledRoute {
            route_id: private_route.route_id,
            safety: SafetyRoute {
                hops: safety_hops,
            },
            private,
        }
    }

    /// Send a request and wait for the response.
    ///
    /// A node needs one of the two ways home.  With
    /// [`NodeConfig::allow_sender_disclosure`] the request carries a reply
    /// path that ends at this node, and the peer that answers reads its
    /// identity and address.  With [`NodeConfig::concealed_reply`] the
    /// request carries a reply box instead: a few relays and a key of the
    /// box alone, and the peer answers to the box without learning who
    /// asked.  A node that enables neither cannot send a request at all.
    pub fn request(
        &self,
        hops: &[RouteHop],
        payload: RequestPayload,
        timeout: Duration,
    ) -> Result<Message> {
        self.request_version(hops, payload, timeout, wire::WIRE_VERSION)
    }

    /// Send a request with a given wire version and wait for the response.
    ///
    /// The wire version decides the format of the answer: a peer that
    /// announces the compact format gets the compact answer, a peer of the
    /// first protocol version gets the JSON document that it understands.
    fn request_version(
        &self,
        hops: &[RouteHop],
        mut payload: RequestPayload,
        timeout: Duration,
        wire_version: u8,
    ) -> Result<Message> {
        // A request that carries a reply path hands the identity and the
        // address of this node to the peer that answers it.  That is refused
        // before session state exists, before an envelope is built, before a
        // pump is invoked and before a packet reaches the transport.
        if !self.config.allow_sender_disclosure && !self.config.concealed_reply {
            // The payload was handed over with the request: its sensitive
            // parts are wiped before it is released, like on every other
            // path the request can take.
            wipe_request_payload(&mut payload);
            return Err(Error::Unsupported(
                "the reply path exposes the sender's node identity and advertised address; enable allow_sender_disclosure only if you accept this risk, or concealed_reply for the anonymous way home".into(),
            ));
        }
        if hops.is_empty() {
            wipe_request_payload(&mut payload);
            return Err(Error::InvalidArgument("a request needs at least one hop".into()));
        }
        // The concealed way is preferred when both are allowed: it is the
        // one that keeps the promise of the README, the revealing one is the
        // fallback that the operator had to opt in to explicitly.
        if self.config.concealed_reply {
            return self.request_concealed(hops, payload, timeout, wire_version);
        }
        let result = self
            .request_revealing(hops, &payload, timeout, wire_version);
        // The payload was handed over with the request: the copy of the
        // node is wiped before it is released, whatever the request decided.
        wipe_request_payload(&mut payload);
        result
    }

    /// Open a session for a request: the id, the ephemeral key and the key
    /// that seals the answer.
    fn open_request_session(
        &self,
        hops: &[RouteHop],
    ) -> Result<(u64, KeyPair, [u8; 32])> {
        let request_id = self.allocate_request_id();
        let ephemeral = KeyPair::generate()?;
        let destination_public = hops.last().expect("non empty").public_key;
        let mut shared = ephemeral.diffie_hellman(&destination_public)?;
        let session_key = derive_key(&shared, b"blackbox-session-v1");
        // The shared secret has done its work once the session key exists.
        wipe_key_material(&mut shared);
        Ok((request_id, ephemeral, session_key))
    }

    /// Send a request over a reply path and wait for the answer.
    ///
    /// This is the revealing way home: the reply path ends at this node, and
    /// the peer that answers reads its identity and address.  It is the only
    /// way a peer of the first protocol version understands, and the way
    /// every collection of a box takes as well.
    ///
    /// The guard of [`Node::request`] is not repeated here, and that is the
    /// reason the function is private: a node that enabled
    /// [`NodeConfig::concealed_reply`] alone still has to ask the relays of
    /// its box for the letter, and those relays are the nodes that the node
    /// picked itself from its routing table.  They learn that a client
    /// collects an answer from the box that they serve, not what the answer
    /// says or who asked for it.
    fn request_revealing(
        &self,
        hops: &[RouteHop],
        payload: &RequestPayload,
        timeout: Duration,
        wire_version: u8,
    ) -> Result<Message> {
        let (request_id, ephemeral, mut session_key) = self.open_request_session(hops)?;
        crate::guard::lock(&self.sessions)
            .insert(request_id, Zeroizing::new(session_key));
        // The map holds its own copy and wipes it when the entry is removed;
        // the local copy has done its work here.
        wipe_key_material(&mut session_key);
        let (tx, rx) = channel();
        crate::guard::lock(&self.pending)
            .insert(request_id, tx);
        // The reply path is chosen blindly, a relay may be hostile or dead.
        // Every attempt therefore uses a fresh reply path.
        let attempts = 3u32;
        let slice = timeout / attempts;
        let mut last_error = Error::NotFound("the request timed out".into());
        for _attempt in 0..attempts {
            let forward: Vec<NodeId> = hops.iter().map(|hop| hop.node_id).collect();
            let reply_path = self.build_reply_path(self.config.private_hops, &forward);
            let result = self.send_request_envelope(
                hops,
                &ephemeral,
                request_id,
                payload,
                wire_version,
                reply_path,
                None,
            );
            if let Err(error) = result {
                last_error = error;
                continue;
            }
            match self.wait_for_response(&rx, slice) {
                Ok(message) => {
                    crate::guard::lock(&self.pending)
                        .remove(&request_id);
                    crate::guard::lock(&self.sessions)
                        .remove(&request_id);
                    return Ok(message);
                }
                Err(error) => {
                    last_error = error;
                }
            }
        }
        crate::guard::lock(&self.pending)
            .remove(&request_id);
        crate::guard::lock(&self.sessions)
            .remove(&request_id);
        Err(last_error)
    }

    /// Send a request that carries a reply box, and collect the answer.
    ///
    /// The box is built for this attempt alone and it is thrown away with
    /// it: the identifier, the relays and the key of a box never outlive the
    /// request that they belong to, so the boxes of two requests of the same
    /// node cannot be linked together.
    ///
    /// The peer answers to a relay of the box, and the answer waits there
    /// until this node collects it.  The peer never learns the node id or the
    /// address of this node; the relays of the box learn that a client
    /// collects an answer, not who asked for it or what it says.
    fn request_concealed(
        &self,
        hops: &[RouteHop],
        mut payload: RequestPayload,
        timeout: Duration,
        wire_version: u8,
    ) -> Result<Message> {
        // A peer of the first protocol version does not know a box: it reads
        // the reply path that it needs and finds it empty.  A box is only
        // offered to a peer that speaks the compact format.
        if wire_version < wire::WIRE_VERSION {
            wipe_request_payload(&mut payload);
            return Err(Error::Unsupported(
                "a peer of the first protocol version cannot answer to a reply box".into(),
            ));
        }
        let (request_id, ephemeral, session_key) = self.open_request_session(hops)?;
        // The answer of the box is the answer of this request: the session
        // key of the request opens it and the pending channel of the request
        // receives it, so the collection needs no protocol of its own.
        crate::guard::lock(&self.sessions)
            .insert(request_id, Zeroizing::new(session_key));
        let (tx, rx) = channel();
        crate::guard::lock(&self.pending)
            .insert(request_id, tx);
        // Half of the time goes into the request, half of it into the
        // collection: both are round trips of the overlay.
        let attempts = 3u32;
        let mut last_error = Error::NotFound("the box carried no answer".into());
        for _attempt in 0..attempts {
            let forward: Vec<NodeId> = hops.iter().map(|hop| hop.node_id).collect();
            let (reply_box, key) = self.build_reply_box(&forward)?;
            // The request carries no reply path: the answer does not come
            // back here, it waits at a relay of the box.
            let sent = self.send_request_envelope(
                hops,
                &ephemeral,
                request_id,
                &payload,
                wire_version,
                Vec::new(),
                Some(&reply_box),
            );
            if let Err(error) = sent {
                last_error = error;
                continue;
            }
            {
                let mut stats = crate::guard::lock(&self.stats);
                stats.boxes_deposited += 1;
            }
            // The collection gets its own budget: the request and the answer
            // of the peer are two round trips of the overlay, and the answer
            // waits in the box until the client asks for it.
            let collection = timeout.max(Duration::from_secs(1));
            match self.collect_from_box(&reply_box, &key, &rx, collection) {
                Ok(message) => {
                    crate::guard::lock(&self.pending)
                        .remove(&request_id);
                    crate::guard::lock(&self.sessions)
                        .remove(&request_id);
                    wipe_request_payload(&mut payload);
                    return Ok(message);
                }
                // A relay that holds no letter yet is a relay that was asked
                // too early: the peer of the request needs a moment to
                // answer.  The next attempt builds a fresh box.
                Err(error) => last_error = error,
            }
        }
        crate::guard::lock(&self.pending)
            .remove(&request_id);
        crate::guard::lock(&self.sessions)
            .remove(&request_id);
        wipe_request_payload(&mut payload);
        // The failure of a box is the only thing that the client can see: the
        // peer that did not answer left no trace here.  What this node did is
        // therefore part of the reason - how many packets it sent, how many
        // of them the transport dropped, and how many nodes it could ask.
        let stats = self.stats();
        Err(Error::NotFound(format!(
            "{last_error} (this client sent {} packets, {} were dropped, {} nodes in the routing table)",
            stats.packets_sent,
            stats.packets_dropped,
            self.routing_table().len()
        )))
    }

    /// Build, send and wipe one envelope of a request.
    ///
    /// The envelope is wiped whatever the sending decided: the clones that
    /// travelled inside it - the scalars of a blind query and the reply path
    /// that ends at this node - must not linger in a dropped envelope.
    #[allow(clippy::too_many_arguments)]
    fn send_request_envelope(
        &self,
        hops: &[RouteHop],
        ephemeral: &KeyPair,
        request_id: u64,
        payload: &RequestPayload,
        wire_version: u8,
        reply_path: Vec<NodeInfo>,
        reply_box: Option<&ReplyBox>,
    ) -> Result<()> {
        let mut envelope = Message::Request {
            session_pub: ephemeral.public(),
            reply_path,
            request_id,
            payload: payload.clone(),
            wire_version,
            reply_box: reply_box.cloned(),
        };
        let result = self.send_message(hops, &envelope);
        if let Message::Request {
            payload, reply_path, ..
        } = &mut envelope
        {
            wipe_request_payload(payload);
            wipe_reply_path(reply_path);
        }
        result
    }

    fn wait_for_response(
        &self,
        rx: &Receiver<PendingResponse>,
        timeout: Duration,
    ) -> Result<Message> {
        // The browser build (`wasm32-unknown-unknown`) has neither a clock nor
        // a timed wait: `Instant::now` and `recv_timeout` panic there.  The
        // number of polling rounds replaces the deadline instead.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match rx.recv_timeout(Duration::from_millis(5)) {
                    Ok(message) => return Ok(message.into_message()),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(Error::NotFound("the request channel was closed".into()))
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        self.pump_once();
                        if std::time::Instant::now() >= deadline {
                            return Err(Error::NotFound("the request timed out".into()));
                        }
                    }
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let rounds = timeout.as_millis().max(1) as u64 + 1;
            for _ in 0..rounds {
                match rx.try_recv() {
                    Ok(message) => return Ok(message.into_message()),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err(Error::NotFound("the request channel was closed".into()))
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => self.pump_once(),
                }
            }
            Err(Error::NotFound("the request timed out".into()))
        }
    }

    /// Wait for a moment while the overlay makes progress.
    ///
    /// A collection looks into its box several times, and between two looks
    /// the answer has to travel.  Sleeping would stop the client and - in an
    /// overlay that its caller drives - stop the network with it, so the
    /// wait is a pump that runs until the time is over.  The browser build
    /// has neither a clock nor a sleep, and there the pump is the wait.
    fn wait_with_progress(&self, duration: Duration) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = duration;
            self.pump_once();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let deadline = std::time::Instant::now() + duration;
            loop {
                self.pump_once();
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Let the overlay make progress while a request is pending.
    fn pump_once(&self) {
        let pump = crate::guard::lock(&self.pump).clone();
        if let Some(pump) = pump {
            pump();
        }
    }

    fn send_message(&self, hops: &[RouteHop], message: &Message) -> Result<()> {
        // The compact format carries the bulk data as raw bytes.  A
        // message that the compact format does not know - the requests of
        // the first protocol version - falls back to the JSON document.
        let payload = match wire::encode(message) {
            Ok(payload) => payload,
            Err(_) => serde_json::to_vec(message)?,
        };
        let mut frame = Frame {
            channel: CONTROL_CHANNEL,
            kind: FrameKind::Control,
            payload,
        };
        // The serialized message is the cleartext of the request: it is
        // wiped as soon as its frames are on the wire, whatever happens.
        let result = self.send_frames_as_onions(hops, &frame);
        wipe_outbound_buffer(&mut frame.payload);
        result
    }

    /// Split a message into frames, wrap every frame into an onion and send
    /// the onions.  Every padded frame is wiped as soon as its onion
    /// exists.
    fn send_frames_as_onions(&self, hops: &[RouteHop], frame: &Frame) -> Result<()> {
        // A message that does not fit into a single frame is split into
        // fragments, every fragment is padded like every other frame.
        let frames = {
            let mut mux = crate::guard::lock(&self.mux);
            mux.encode_frames(frame.channel, frame.kind, &frame.payload, self.pad_size())?
        };
        // The latency policy delays the emission of the packet.
        let delay = crate::transport::latency_delay(
            &self.config.latency,
            &mut crate::guard::lock(&self.rng),
        );
        if delay > 0 {
            crate::net::sleep(Duration::from_millis(delay));
        }
        {
            // The counter of the messages counts the messages, not the
            // frames: a message that is split into fragments is still one
            // message.
            let mut stats = crate::guard::lock(&self.stats);
            stats.messages_sent += 1;
            if matches!(frame.kind, FrameKind::Control) {
                stats.requests_asked += 1;
            }
        }
        for mut padded in frames {
            // The padded frame is a cleartext copy of the message: it is
            // wiped as soon as its onion exists, also when the wrapping
            // fails.
            let padded_len = padded.len();
            let onion = match wrap_onion(hops, &padded) {
                Ok(onion) => onion,
                Err(error) => {
                    wipe_outbound_buffer(&mut padded);
                    return Err(error);
                }
            };
            wipe_outbound_buffer(&mut padded);
            {
                let mut stats = crate::guard::lock(&self.stats);
                stats.packets_sent += 1;
                stats.bytes_sent += onion.len() as u64;
                stats.onion_layers += hops.len() as u64;
                stats.record_frame(padded_len);
            }
            self.frames_sent.fetch_add(1, Ordering::Relaxed);
            self.net.send(&hops[0].addr, &onion);
        }
        Ok(())
    }

    /// Send one frame that carries no message, without a session.
    ///
    /// This is the frame that a test inspects or that an operator sends on
    /// its own; the cover traffic of a session goes through
    /// [`Node::close_session`], which also counts the frame.

    /// Start a session at the frames that are on the wire now.
    ///
    /// A client that wants to measure one session and not the history of
    /// its node calls this before the traffic of the session.  The cover
    /// traffic does not need it: a session follows the previous one, and
    /// [`Node::close_session`] moves the marker to the end of the session
    /// that it filled.
    pub fn begin_session(&self) {
        self.session_start
            .store(self.frames_sent.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// Fill the current session up to its level with cover frames.
    ///
    /// A session is the unit that the cover traffic counts: its number of
    /// frames is a multiple of [`NodeConfig::cover_frames`], whatever the
    /// traffic inside it needed.  A client of the overlay calls this at the
    /// end of a session - after the messages that it wanted to look like -
    /// and the rest of the session is cover frames.  It is **not** called
    /// after every message: a node that filled after each one would pad
    /// every message to a whole session and the count would follow the
    /// number of messages again.
    ///
    /// A node without a cover setting has no sessions and sends nothing.
    /// The filling is bounded by one session, and a cover frame that cannot
    /// be built ends it instead of reporting an error: the traffic of the
    /// session is already on its way.
    pub fn close_session(&self, hops: &[RouteHop]) -> Result<()> {
        let session = self.config.cover_frames as u64;
        if session == 0 || hops.is_empty() {
            return Ok(());
        }
        // A session is counted from its own start, not from the start of the
        // process: the frames that this node sent before the session are
        // history and not part of its level.
        let sent = self.frames_sent.load(Ordering::Relaxed);
        let elapsed = sent.saturating_sub(self.session_start.load(Ordering::Relaxed));
        let missing = (session - elapsed % session) % session;
        for _ in 0..missing {
            if self.send_cover_frame(hops).is_err() {
                // The cover is best effort: a frame that cannot be built ends
                // the session instead of reporting an error.  The start is
                // moved to the frames that are on the wire, so the next
                // session counts from where this one stopped.
                break;
            }
        }
        self.session_start
            .store(self.frames_sent.load(Ordering::Relaxed), Ordering::Relaxed);
        Ok(())
    }

    /// Send one frame that carries no message.
    ///
    /// This is the frame that a test inspects or that an operator sends on
    /// its own; the cover traffic of a session goes through
    /// [`Node::close_session`], which also counts the frame.  The payload is
    /// random and as long as the payload of a padded frame,
    /// so a cover frame of the wire cannot be told apart from a data frame
    /// of the same session by its size.  The payload is wiped as soon as
    /// its onion exists: nothing reads it, and nothing has to survive it.
    fn send_cover_frame(&self, hops: &[RouteHop]) -> Result<()> {
        let size = self
            .pad_size()
            .map(|size| size.saturating_sub(crate::transport::FRAME_HEADER_LEN))
            .unwrap_or(0)
            .clamp(1, crate::transport::DEFAULT_FRAME_SIZE);
        let mut frame = Frame {
            channel: COVER_CHANNEL,
            kind: FrameKind::Cover,
            payload: vec![0u8; size],
        };
        fill_random(&mut frame.payload)?;
        // The payload is a copy of nothing, but it is still a buffer of this
        // node: it is wiped as soon as its frame exists.
        let encoded = crate::transport::encode_frame(&frame, self.pad_size());
        wipe_outbound_buffer(&mut frame.payload);
        let mut padded = encoded?;
        let onion = match wrap_onion(hops, &padded) {
            Ok(onion) => onion,
            Err(error) => {
                wipe_outbound_buffer(&mut padded);
                return Err(error);
            }
        };
        {
            let mut stats = crate::guard::lock(&self.stats);
            stats.packets_sent += 1;
            stats.bytes_sent += onion.len() as u64;
            stats.onion_layers += hops.len() as u64;
            stats.cover_frames_sent += 1;
            stats.record_frame(padded.len());
        }
        // A cover frame is a frame of the session like every other frame:
        // the counter counts it, otherwise the session would never close.
        self.frames_sent.fetch_add(1, Ordering::Relaxed);
        wipe_outbound_buffer(&mut padded);
        self.net.send(&hops[0].addr, &onion);
        Ok(())
    }

    /// Process one inbound packet.  Returns `true` when a packet was handled.
    pub fn poll_once(&self) -> bool {
        let packet = self.net.poll(Duration::from_millis(1));
        match packet {
            Some((from, data)) => {
                {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.packets_received += 1;
                }
                // A packet that cannot be understood is dropped without an
                // answer, but it is counted: a packet that disappears
                // without a trace is a failure nobody can see.
                if let Err(error) = self.handle_packet(&from, &data) {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.packets_dropped += 1;
                    // The reason of a packet that this node could not read is
                    // the only trace of it: the sender of a packet that was
                    // dropped never learns why.  It is kept for the account
                    // of the overlay.
                    stats.tunnel_error = Some(error.to_string());
                }
                true
            }
            None => false,
        }
    }

    /// Run the node event loop until [`Node::stop`] is called.
    pub fn run(&self) {
        while !self.stop.load(Ordering::Relaxed) {
            self.poll_once();
        }
    }

    /// Stop the event loop.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    fn handle_packet(&self, from: &NodeAddr, data: &[u8]) -> Result<()> {
        // The address of the header is not used to forward the packet: it
        // is written by the sender.  It is read here only to be dropped,
        // because the node id of the header is the part that a relay has
        // to check.
        let (_header_addr, next_node_id, inner, is_final) =
            match unwrap_onion(&self.identity.keys.secret_bytes(), self.identity.node_id, data) {
                Ok((addr, next_id, payload)) => {
                    // A layer that still contains another onion means that we
                    // are a relay.
                    let is_final = payload.len() < 4 || &payload[0..4] != crate::transport::ONION_MAGIC;
                    (addr, next_id, payload, is_final)
                }
                Err(_) => {
                    // The packet is not for this node, or it is broken.  It
                    // is dropped without an answer, but it is counted: a
                    // packet that disappears without a trace is a failure
                    // nobody can see.
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.packets_dropped += 1;
                    return Ok(());
                }
            };
        let _ = from;
        self.handle_layer(next_node_id, inner, is_final)
    }

    /// Handle the payload of an onion layer that was meant for this node.
    ///
    /// The payload is the cleartext of the layer: for the destination it is
    /// the frame of a request or an answer, for a relay the sealed layer of
    /// the next hop.  It is wiped whatever happens with it.
    fn handle_layer(&self, next_node_id: NodeId, mut inner: Vec<u8>, is_final: bool) -> Result<()> {
        let result = self.handle_layer_inner(&next_node_id, &inner, is_final);
        wipe_inbound_buffer(&mut inner);
        result
    }

    fn handle_layer_inner(&self, next_node_id: &NodeId, inner: &[u8], is_final: bool) -> Result<()> {
        if !is_final {
            // Relaying other nodes' traffic exposes this node: the previous
            // and the next hop observe that it participates, and an observer
            // of both sides can correlate the forwarded traffic.  Without
            // explicit permission the layer is dropped silently and counted,
            // before the routing table is even consulted.
            if !self.config.allow_relaying {
                let mut stats = crate::guard::lock(&self.stats);
                stats.relays_refused += 1;
                return Ok(());
            }
            // A relay forwards to the nodes of its own routing table and to
            // nothing else.
            //
            // The next hop of a layer travels inside the header of the
            // onion, and everybody may build a layer for a node whose
            // public key is known.  A relay that forwarded to the address
            // of the header could therefore be used to reach a host that is
            // not a node of the network: the relay would send a packet to
            // a host of the choice of the attacker.
            //
            // The address of the routing table is the one that is used and
            // not the one of the header: the table is written by the
            // directory, the header is written by the sender.
            let known = {
                let routing = crate::guard::lock(&self.routing);
                routing
                    .iter()
                    .find(|info| info.node_id == *next_node_id)
                    .map(|info| info.addr.clone())
            };
            let table_addr = match known {
                // The address comes from the table and never from the header.
                // A hop of a route that a sender built may carry no address at
                // all - that is how the receiver of a route stays out of the
                // packet of the sender (roadmap item 1.1) - and the table is
                // where the address of every node of the network lives.
                Some(addr) => addr,
                None => {
                    // The next hop is not a node of the network.  The packet
                    // cannot be handed over, so it is dropped without an
                    // answer and counted like every other packet that
                    // disappears without a trace.
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.packets_dropped += 1;
                    return Ok(());
                }
            };
            // Relay: forward the inner layer unchanged to the next hop.
            {
                let mut stats = crate::guard::lock(&self.stats);
                stats.packets_relayed += 1;
                // The forwarded packet is traffic of this node as well: the
                // measurement of the traffic of a transfer has to count it.
                stats.bytes_sent += inner.len() as u64;
            }
            self.net.send(&table_addr, inner);
            return Ok(());
        }
        // We are the destination: the payload is a frame.  The frame holds
        // the same cleartext as the layer payload: it is wiped as soon as
        // its message is decoded.
        let (mut frame, _consumed) = crate::transport::decode_frame(inner)?;
        {
            let mut stats = crate::guard::lock(&self.stats);
            stats.packets_delivered += 1;
        }
        let result = self.handle_frame(&frame);
        wipe_inbound_buffer(&mut frame.payload);
        result
    }

    fn handle_frame(&self, frame: &Frame) -> Result<()> {
        // A cover frame carries no message.  It is dropped here, before the
        // reassembly of anything: a frame that never completes a message
        // must not hold a buffer of the receiver.
        if frame.kind == FrameKind::Cover {
            let mut stats = crate::guard::lock(&self.stats);
            stats.cover_frames_received += 1;
            return Ok(());
        }
        // Fragments are reassembled before the message is parsed.
        let payload = {
            let mut mux = crate::guard::lock(&self.mux);
            mux.accept(frame)?
        };
        let mut payload = match payload {
            Some(payload) => payload,
            // The message is not complete yet, more fragments will follow.
            None => return Ok(()),
        };
        // The message is the cleartext of the request or of the answer: it
        // is wiped as soon as it is decoded, whatever the decoding decides.
        let result = self.handle_message(&payload);
        wipe_inbound_buffer(&mut payload);
        result
    }

    /// Handle the reassembled message of a frame.
    fn handle_message(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > RESPONSE_HEADER_LEN && payload[0] == RESPONSE_TAG {
            // Responses are prefixed with the cleartext request id so that the
            // node can find the session key without decrypting first.
            let mut id_bytes = [0u8; 8];
            id_bytes.copy_from_slice(&payload[1..9]);
            let request_id = u64::from_be_bytes(id_bytes);
            let session = crate::guard::lock(&self.sessions)
                .get(&request_id)
                .map(|key| **key);
            if let Some(mut session_key) = session {
                let aead = Aead::new(session_key);
                // The cipher wipes its own copy when it is dropped, the
                // map keeps its own: the local copy is wiped here.
                wipe_key_material(&mut session_key);
                let plaintext = Zeroizing::new(aead.open(
                    &payload[RESPONSE_HEADER_LEN..], &request_id.to_be_bytes(),
                )?);
                // The answer is either a compact document or the JSON
                // document of the first protocol version.  The first byte
                // decides which one it is.
                let message = wire::decode(&plaintext, request_id)?;
                let sender = crate::guard::lock(&self.pending).remove(&request_id);
                deliver_response(sender, message);
                return Ok(());
            }
            // The response belongs to a request that was answered or that
            // timed out long ago, it is dropped silently.
            let mut stats = crate::guard::lock(&self.stats);
            stats.answers_without_session += 1;
            return Ok(());
        }
        // The request arrives either as a compact document or as the JSON
        // document of the first protocol version.  Both are accepted, so
        // that a client of the second generation and a peer of the first
        // one can talk to each other.
        let message = wire::decode_request(payload)?;
        // A letter is not a request and it is never answered: it is the
        // answer itself, left at a relay for the sender of a request.  The
        // relay stores it and forgets where it came from.
        if matches!(message, Message::Letter { .. }) {
            if !self.config.allow_answering {
                let mut stats = crate::guard::lock(&self.stats);
                stats.answers_refused += 1;
                return Ok(());
            }
            return self.keep_letter(message);
        }
        match message {
            Message::Request {
                session_pub,
                mut reply_path,
                request_id,
                mut payload,
                wire_version,
                reply_box,
            } => {
                // Answering reveals that this node is alive and
                // participates: the requester learns it, and the answer is
                // a packet this node sends over a reply path the requester
                // chose.  Without explicit permission the request is
                // dropped silently and counted, before its reply path is
                // even looked at.
                if !self.config.allow_answering {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.answers_refused += 1;
                    // The request is not answered: the node forgets who
                    // asked, and the sensitive parts of the payload.
                    wipe_request_payload(&mut payload);
                    wipe_reply_path(&mut reply_path);
                    return Ok(());
                }
                // A request without a reply path is not necessarily
                // malformed: it may carry a reply box, which is how a peer
                // that does not want to give its identity away is answered.
                // The two ways home are exclusive - a request with both would
                // hand the same answer to two places, and a box next to a
                // reply path would be a decoy.
                if let Some(reply_box) = reply_box {
                    if !reply_path.is_empty() {
                        wipe_request_payload(&mut payload);
                        wipe_reply_path(&mut reply_path);
                        return Err(Error::Protocol(
                            "a request carries a reply path and a reply box".into(),
                        ));
                    }
                    let compact = wire_version >= wire::WIRE_VERSION;
                    // A peer of the first protocol version cannot use the
                    // box: it does not know the letter.  Such a peer is the
                    // first hop of a reply path or nothing.
                    if !compact {
                        wipe_request_payload(&mut payload);
                        return Err(Error::Protocol(
                            "a peer of the first protocol version cannot answer to a reply box"
                                .into(),
                        ));
                    }
                    let mut shared = self.identity.keys.diffie_hellman(&session_pub)?;
                    let mut session_key = derive_key(&shared, b"blackbox-session-v1");
                    wipe_key_material(&mut shared);
                    // The answer travels in a letter, and a letter is
                    // bounded: the handler serves only what fits into one.
                    let response = self.handle_request_within(
                        &session_key,
                        payload,
                        MAX_CONCEALED_BATCH_BYTES,
                    );
                    // A request that this node could not answer is written
                    // into the letter as an error, and the requester reads it
                    // as the reason of its request.  The count of the errors
                    // of the answering side is therefore what a client can
                    // never see when the letter is lost on the way, and it is
                    // recorded next to the reason of the letter.
                    if let Err(error) = &response {
                        let mut stats = crate::guard::lock(&self.stats);
                        stats.last_answer_error = Some(error.to_string());
                    }
                    let reply = WipeResponse(match response {
                        Ok(payload) => Message::Response {
                            request_id,
                            payload,
                        },
                        Err(error) => Message::Error {
                            request_id,
                            message: error.to_string(),
                        },
                    });
                    let result = self.leave_letter(&reply_box, &reply.0, &session_key, request_id, compact);
                    // A letter that no relay kept is an answer that the
                    // requester will never collect, and this node cannot
                    // tell it: it has no reply path.  The reason is
                    // therefore recorded on the side, where the requester
                    // reads it in the failure of its collection.
                    if let Err(error) = &result {
                        let mut stats = crate::guard::lock(&self.stats);
                        stats.boxes_undelivered += 1;
                        stats.last_box_failure = Some(error.to_string());
                    }
                    wipe_key_material(&mut session_key);
                    return result;
                }
                // The reply path is part of the message and therefore chosen
                // by the peer on the other side.  It is checked before any
                // work is done: the answer would have to be wrapped into one
                // onion layer per hop, so an unbounded path is a way to
                // burn the cpu of this node.  A request with such a path is
                // malformed and is dropped without an answer.
                if reply_path.len() > MAX_REPLY_PATH {
                    // The request is malformed: the node forgets who
                    // asked, and the sensitive parts of the payload.
                    wipe_request_payload(&mut payload);
                    wipe_reply_path(&mut reply_path);
                    return Err(Error::Protocol(format!(
                        "the reply path has {} hops, at most {} are allowed",
                        reply_path.len(),
                        MAX_REPLY_PATH
                    )));
                }
                // The first hop of the reply path is where the answer
                // starts, and it is the only hop of it that this node sends
                // a packet to.  The peer on the other side chooses it, so a
                // peer that announces a host that is not a node of the
                // network would use this node to send a packet to an
                // arbitrary address.
                //
                // The hop is therefore looked up in the routing table of
                // this node, and the address of the table is the one that
                // is used: the table is written by the directory, the
                // message is written by the peer.  A hop that is not in the
                // table is refused with a reason.
                let mut reply_path = match self.resolve_reply_path(reply_path) {
                    Ok(path) => path,
                    Err(error) => {
                        // The path itself was already wiped by the
                        // refusal; the payload is wiped here.
                        wipe_request_payload(&mut payload);
                        return Err(error);
                    }
                };
                // A peer that announces the compact format gets a compact
                // answer, a peer of the first protocol version gets the
                // JSON document it understands.
                let compact = wire_version >= wire::WIRE_VERSION;
                let mut shared = self.identity.keys.diffie_hellman(&session_pub)?;
                let mut session_key = derive_key(&shared, b"blackbox-session-v1");
                // The shared secret has done its work once the session key
                // exists; the session key once the answer is sent.
                wipe_key_material(&mut shared);
                let response = self.handle_request(&session_key, payload);
                let reply = WipeResponse(match response {
                    Ok(payload) => Message::Response {
                        request_id,
                        payload,
                    },
                    Err(error) => Message::Error {
                        request_id,
                        message: error.to_string(),
                    },
                });
                let result =
                    self.send_response(&reply_path, &reply.0, &session_key, request_id, compact);
                wipe_key_material(&mut session_key);
                // The answer is on its way: the node forgets who asked.
                wipe_reply_path(&mut reply_path);
                result
            }
            _ => Ok(()),
        }
    }

    /// Leave the answer of a request in the box that the request carried.
    ///
    /// The answer is sealed to the key of the box and sent to a relay of it:
    /// the relay stores the letter and hands it to the sender that collects
    /// the box, and it can read neither the answer nor the request.  The peer
    /// that answers keeps the box of a single request and nothing else - no
    /// node id, no address - so it cannot link two requests of the same
    /// sender together.
    fn leave_letter(
        &self,
        reply_box: &ReplyBox,
        message: &Message,
        session_key: &[u8; 32],
        request_id: u64,
        compact: bool,
    ) -> Result<()> {
        if reply_box.relays.is_empty() {
            return Err(Error::Protocol("the reply box has no relay".into()));
        }
        if reply_box.relays.len() > MAX_REPLY_PATH {
            return Err(Error::Protocol(format!(
                "the reply box has {} relays, at most {} are allowed",
                reply_box.relays.len(),
                MAX_REPLY_PATH
            )));
        }
        let mut frames = self.build_response_frames(message, session_key, request_id, compact)?;
        let mut plaintext = bundle_frames(&frames)?;
        // The frames are the cleartext of the answer: they are wiped as soon
        // as the letter exists, whatever the sealing decided.
        let sealed = {
            let result = self.seal_letter(reply_box, &plaintext);
            for frame in &mut frames {
                wipe_outbound_buffer(frame);
            }
            wipe_outbound_buffer(&mut plaintext);
            result
        }?;
        let letter = Message::Letter {
            box_id: reply_box.box_id,
            body: sealed,
            expires_in: reply_box.expires_in.min(MAX_BOX_LIFETIME_SECS),
        };
        // Every relay of the box is offered the letter until one of them
        // takes it.  A relay that is dead must not take the answer with it;
        // the peer does not learn which of the relays keeps the letter.
        let relays = match self.resolve_box_relays(&reply_box.relays) {
            Ok(relays) => relays,
            Err(error) => return Err(error),
        };
        let mut last_error = Error::NotFound("no relay of the box took the letter".into());
        for relay in &relays {
            let hops = self.hops_to_node(relay);
            match self.send_message(&hops, &letter) {
                Ok(()) => {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.boxes_answered += 1;
                    return Ok(());
                }
                // A transport that refuses the packet is a relay that cannot
                // be reached: the next one is tried.
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// Check the relays of a box and return them with the addresses of the
    /// routing table.
    ///
    /// The relays of a box are chosen by the peer that wrote the request, so
    /// they are as untrusted as the reply path: a peer that announced an
    /// arbitrary host would use this node to send a packet to it.  Every
    /// relay is looked up in the routing table, the address of the table is
    /// the one that is used, and a box that names no known relay at all is
    /// refused.
    fn resolve_box_relays(&self, relays: &[NodeInfo]) -> Result<Vec<NodeInfo>> {
        if relays.is_empty() {
            return Err(Error::Protocol("the reply box has no relay".into()));
        }
        let routing = crate::guard::lock(&self.routing);
        let resolved: Vec<NodeInfo> = relays
            .iter()
            .filter_map(|relay| {
                routing
                    .iter()
                    .find(|info| info.node_id == relay.node_id)
                    .map(|known| NodeInfo {
                        node_id: known.node_id,
                        public_key: known.public_key,
                        addr: known.addr.clone(),
                    })
            })
            .collect();
        if resolved.is_empty() {
            let mut stats = crate::guard::lock(&self.stats);
            stats.reply_paths_refused += 1;
            return Err(Error::Protocol(
                "no relay of the reply box is a node of the network".into(),
            ));
        }
        Ok(resolved)
    }

    /// Seal a letter to the key of a box.
    ///
    /// The ephemeral key of this node travels in front of the body, and the
    /// key of the seal is derived from it and the key of the box: the relay
    /// that stores the letter holds neither, so it cannot read the answer.
    fn seal_letter(&self, reply_box: &ReplyBox, plaintext: &[u8]) -> Result<Vec<u8>> {
        // A letter that is larger than the bound is refused rather than
        // split: the relays of a box are not asked to hold a stream.
        if plaintext.len() + 32 + crate::crypto::TAG_LEN > MAX_LETTER_BYTES {
            return Err(Error::InvalidArgument(
                "the answer is too large for a reply box".into(),
            ));
        }
        let ephemeral = KeyPair::generate()?;
        let mut shared = ephemeral.diffie_hellman(&reply_box.reply_key)?;
        let mut sealing_key = derive_key(&shared, b"blackbox-letter-v1");
        wipe_key_material(&mut shared);
        let aead = Aead::new(sealing_key);
        wipe_key_material(&mut sealing_key);
        let sealed = aead.seal(plaintext, b"letter")?;
        let mut body = Vec::with_capacity(32 + sealed.len());
        body.extend_from_slice(&ephemeral.public());
        body.extend_from_slice(&sealed);
        Ok(body)
    }

    /// Store a letter that a peer left in a box.
    ///
    /// The relay keeps the letter for the sender that collects the box, and
    /// it learns nothing about the answer or about the peer that wrote it:
    /// the body is sealed to the key of the box, which never leaves the
    /// sender.  The boxes are bounded - in number, in size, in the bytes of
    /// all of them and in lifetime - so a relay is not a mailbox for the
    /// network.
    ///
    /// A letter that the relay cannot keep is a letter that the peer has to
    /// know about: a peer that leaves the answer of a request in a full
    /// letterbox and believes it arrived would take the answer with it.  The
    /// refusal is therefore an answer of its own and not a broken frame, and
    /// the peer offers the letter to the next relay of the box.
    fn keep_letter(&self, letter: Message) -> Result<()> {
        let Message::Letter {
            box_id,
            body,
            expires_in,
        } = letter
        else {
            return Ok(());
        };
        let now = self.net.now_ms();
        if body.len() > MAX_LETTER_BYTES {
            let mut stats = crate::guard::lock(&self.stats);
            stats.boxes_dropped += 1;
            return Err(Error::Protocol("the letter is too large".into()));
        }
        // The lifetime is bounded here and not taken from the sender: a peer
        // does not decide how long the memory of a relay is occupied.  The
        // lifetime is measured by this relay, so it does not depend on the
        // clock of the sender or of the simulated network: a letter that is
        // left at a peer that is never moved must not stay there for ever.
        let lifetime = u64::from(expires_in.min(MAX_BOX_LIFETIME_SECS)) * 1000;
        let started = monotonic_ms();
        let mut boxes = crate::guard::lock(&self.letterbox);
        let mut reserved: usize = boxes.values().map(|kept| kept.body.len()).sum();
        // The expired boxes are dropped on the way to the new one: a relay
        // that is asked for a letter must not keep the letters of the whole
        // day.  An expired box is not counted, so the expiry is what the
        // number, the bytes and the age of the boxes are measured against.
        let expired: Vec<[u8; 32]> = boxes
            .iter()
            .filter(|(_, kept)| kept.expires_at <= now || !letter_is_alive(kept))
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            if let Some(kept) = boxes.remove(id) {
                reserved = reserved.saturating_sub(kept.body.len());
            }
        }
        if !expired.is_empty() {
            let mut stats = crate::guard::lock(&self.stats);
            stats.boxes_dropped += expired.len() as u64;
        }
        // A letter that does not fit into the bytes of the relay is refused
        // before anything is dropped: the boxes of the other peers are not
        // taken by a letter that cannot be kept anyway.
        if reserved.saturating_add(body.len()) > MAX_LETTERBOX_BYTES {
            let mut stats = crate::guard::lock(&self.stats);
            stats.boxes_dropped += 1;
            return Err(Error::Protocol(
                "the box of this relay holds no room for the letter".into(),
            ));
        }
        if !boxes.contains_key(&box_id) && boxes.len() >= MAX_LETTERBOXES {
            // The oldest box makes room for the new one.  A relay serves the
            // peers that arrive; it does not become a mailbox that one sender
            // can fill up.
            let oldest = boxes
                .iter()
                .min_by_key(|(_, kept)| kept.left_at)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                boxes.remove(&oldest);
                let mut stats = crate::guard::lock(&self.stats);
                stats.boxes_dropped += 1;
            }
        }
        boxes.insert(
            box_id,
            Letter {
                body,
                left_at: now,
                left_at_monotonic: started,
                expires_at: now + lifetime.min(LETTER_TTL_MS),
            },
        );
        Ok(())
    }

    /// Check the reply path of a request and return the path to answer over.
    ///
    /// The first hop of the reply path is the only hop that this node
    /// sends a packet to, and the peer on the other side chooses it.  A
    /// peer that announces a host that is not a node of the network would
    /// use this node to send a packet to an arbitrary address.
    ///
    /// The first hop is therefore looked up in the routing table of this
    /// node, and the address of the table is the one that is used: the
    /// table is written by the directory, the message is written by the
    /// peer.  A hop that is not in the table is refused with a reason and
    /// counted, so that the refusal does not disappear without a trace.
    fn resolve_reply_path(&self, mut reply_path: Vec<NodeInfo>) -> Result<Vec<NodeInfo>> {
        let first = match reply_path.first() {
            Some(hop) => hop.node_id,
            None => return Err(Error::Protocol("the reply path is empty".into())),
        };
        let known = {
            let routing = crate::guard::lock(&self.routing);
            routing
                .iter()
                .find(|info| info.node_id == first)
                .map(|info| info.addr.clone())
        };
        match known {
            Some(addr) => {
                reply_path[0].addr = addr;
                Ok(reply_path)
            }
            None => {
                {
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.reply_paths_refused += 1;
                }
                // The node does not answer: it forgets who asked.  The
                // id of the first hop was copied before the wipe, so the
                // error still names it.
                wipe_reply_path(&mut reply_path);
                Err(Error::Protocol(format!(
                    "the first hop of the reply path is not a node of the network: {first}"
                )))
            }
        }
    }

    /// Handle the payload of a request and wipe its sensitive parts before
    /// they are released, whatever the handling decided.
    ///
    /// The visibility is wider than the module because the handler of a node
    /// of the index in the engine hands the questions about a content to the
    /// directory of the overlay directly (see `DirectoryHandlers`): the
    /// directory runs the index, and the two roles are one deployment.
    pub(crate) fn handle_request(
        &self,
        session_key: &[u8; 32],
        payload: RequestPayload,
    ) -> Result<ResponsePayload> {
        self.handle_request_within(session_key, payload, MAX_BATCH_BYTES)
    }

    /// Answer a request whose answer has to fit into `budget` bytes.
    ///
    /// The answer of a request over a reply path may be as wide as
    /// [`MAX_BATCH_BYTES`]; an answer that goes over a reply box is carried
    /// by a letter, and a letter is bounded.  The budget is a parameter of
    /// the answer and not a setting of the node: the same node serves a peer
    /// that asked over a path and a peer that asked over a box, and only the
    /// second one has to ask for fewer chunks.
    pub(crate) fn handle_request_within(
        &self,
        session_key: &[u8; 32],
        mut payload: RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        let result = self.handle_request_inner(session_key, &payload, budget);
        // The scalars of a blind query name the bucket or the slot of the
        // index when they are combined: the copy of the node is wiped as
        // soon as the handling is done with it.
        wipe_request_payload(&mut payload);
        result
    }

    fn handle_request_inner(
        &self,
        session_key: &[u8; 32],
        payload: &RequestPayload,
        budget: usize,
    ) -> Result<ResponsePayload> {
        match payload {
            RequestPayload::RequestRouteChallenge { publisher } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                // The ticket is random and it names no publisher on the wire:
                // it is filed *under* the publisher that asked, so the work of
                // one ticket belongs to one key.
                let mut challenge = [0u8; 32];
                fill_random(&mut challenge)?;
                let bits = if self.requires_route_work.load(Ordering::Relaxed) {
                    ROUTE_WORK_BITS
                } else {
                    0
                };
                let now = self.net.now_ms();
                let lifetime = CHALLENGE_LIFETIME_SECS.saturating_mul(1000);
                let mut issued = crate::guard::lock(&self.directory_challenges);
                // Tickets that are too old to spend are dropped on the way to
                // the new one: the memory of the directory is bounded by the
                // number of the tickets and by their lifetime.
                issued.retain(|_, ticket| now.saturating_sub(ticket.issued_at) < lifetime);
                // The oldest ticket makes room for the new one, until there is
                // room for it.  A directory serves the publishers that arrive;
                // it does not remember every ticket it ever drew.
                while issued.len() >= MAX_ISSUED_CHALLENGES {
                    let oldest = issued
                        .iter()
                        .min_by_key(|(_, ticket)| ticket.issued_at)
                        .map(|(challenge, _)| *challenge);
                    match oldest {
                        Some(oldest) => {
                            issued.remove(&oldest);
                        }
                        None => break,
                    }
                }
                issued.insert(
                    challenge,
                    IssuedChallenge {
                        publisher: *publisher,
                        bits,
                        issued_at: now,
                    },
                );
                Ok(ResponsePayload::Challenge {
                    challenge,
                    bits,
                    valid_until_ms: now.saturating_add(lifetime),
                })
            }
            RequestPayload::PublishRoute {
                route_id,
                challenge,
                blob,
            } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                if blob.len() < 32 + crate::crypto::TAG_LEN {
                    return Err(Error::Protocol("the published route is truncated".into()));
                }
                if blob.len() > MAX_ROUTE_BLOB {
                    return Err(Error::Protocol("the published route is too large".into()));
                }
                // The blob opens only with the shared secret of the publisher
                // and the directory, so the directory learns that the sender
                // of the blob holds the private key of the public key it
                // carries.  A blob that does not open is not published.
                let mut publisher = [0u8; 32];
                publisher.copy_from_slice(&blob[0..32]);
                let mut shared = self.identity.keys.diffie_hellman(&publisher)?;
                let mut key = derive_key(&shared, b"blackbox-directory-v1");
                wipe_key_material(&mut shared);
                let aead = Aead::new(key);
                wipe_key_material(&mut key);
                // The route is only checked, not read: the opened copy is
                // wiped on drop.
                let _checked = Zeroizing::new(aead.open(&blob[32..], b"route")?);
                // The route carries work that the publisher did for *this*
                // ticket, and the ticket is spent by the route that uses it
                // (roadmap item 1.2).  The check is made before the registry
                // is even read: a route that answers no ticket never reaches
                // the table.
                {
                    let now = self.net.now_ms();
                    let lifetime = CHALLENGE_LIFETIME_SECS.saturating_mul(1000);
                    let mut issued = crate::guard::lock(&self.directory_challenges);
                    let ticket = match issued.remove(challenge) {
                        Some(ticket) => ticket,
                        None => {
                            return Err(Error::Protocol(
                                "the route carries no ticket of this directory".into(),
                            ))
                        }
                    };
                    // The ticket is spent whatever the answer: it was taken out
                    // of the book above, so a second route with the same ticket
                    // finds nothing.
                    if ticket.publisher != publisher {
                        return Err(Error::InvalidArgument(
                            "the ticket was issued to another publisher".into(),
                        ));
                    }
                    if now.saturating_sub(ticket.issued_at) >= lifetime {
                        return Err(Error::Protocol("the ticket has expired".into()));
                    }
                    if !route_carries_work(challenge, &publisher, route_id, ticket.bits) {
                        return Err(Error::Protocol(format!(
                            "the route id does not carry {} bits of work",
                            ticket.bits
                        )));
                    }
                }
                let mut routes = crate::guard::lock(&self.directory_routes);
                // A route belongs to the publisher that sealed it.  Another
                // publisher cannot take a route over: otherwise anybody who
                // knows the route id could replace the route of a content
                // with a route of their own and learn who downloads it.
                let owned_by_another = routes
                    .get(route_id)
                    .map(|existing| existing.publisher != publisher)
                    .unwrap_or(false);
                if owned_by_another {
                    return Err(Error::InvalidArgument(
                        "the route id belongs to another publisher".into(),
                    ));
                }
                // One pass over the registry: the bytes it keeps, the routes
                // of this publisher and the blob that a new route replaces.
                let mut stored = 0usize;
                let mut published = 0usize;
                let mut replaced = 0usize;
                let mut known = false;
                for (id, route) in routes.iter() {
                    stored += route.blob.len();
                    if route.publisher == publisher {
                        published += 1;
                    }
                    if id == route_id {
                        known = true;
                        replaced = route.blob.len();
                    }
                }
                if !known {
                    // A new route has to fit into the registry.  The registry
                    // is bounded three times: by the number of routes, by
                    // the number of routes of a single publisher and by the
                    // number of bytes.  Otherwise one publisher could fill
                    // the directory and lock everybody else out.
                    if published >= MAX_ROUTES_PER_PUBLISHER {
                        return Err(Error::Protocol(
                            "the publisher published too many routes".into(),
                        ));
                    }
                    if routes.len() >= MAX_DIRECTORY_ROUTES {
                        return Err(Error::Protocol(
                            "the directory holds too many published routes".into(),
                        ));
                    }
                }
                // The memory of the directory is bounded by the bytes and
                // not only by the number of routes.  A route that replaces
                // another one frees the bytes of the old blob.
                if stored - replaced + blob.len() > MAX_DIRECTORY_ROUTE_BYTES {
                    return Err(Error::Protocol(
                        "the directory holds too many route bytes".into(),
                    ));
                }
                routes.insert(
                    *route_id,
                    PublishedRoute {
                        publisher,
                        blob: blob.clone(),
                    },
                );
                Ok(ResponsePayload::Ok)
            }
            RequestPayload::PublishDescriptor {
                content_id,
                alias,
                blob,
                size,
                descriptor_id,
                provider_route,
                keywords,
            } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                if blob.len() < 32 + crate::crypto::TAG_LEN {
                    return Err(Error::Protocol("the published descriptor is truncated".into()));
                }
                if blob.len() > MAX_DESCRIPTOR_BLOB {
                    return Err(Error::Protocol("the published descriptor is too large".into()));
                }
                // The blob opens only with the shared secret of the
                // publisher and the directory: whoever announces a
                // descriptor proves that it holds the private key that the
                // descriptor is bound to.  A blob that does not open is not
                // announced.
                let mut publisher = [0u8; 32];
                publisher.copy_from_slice(&blob[0..32]);
                let mut shared = self.identity.keys.diffie_hellman(&publisher)?;
                let mut key = derive_key(&shared, b"blackbox-directory-v1");
                wipe_key_material(&mut shared);
                let aead = Aead::new(key);
                wipe_key_material(&mut key);
                // What lies inside the envelope is the descriptor, sealed
                // to the secret of the magnet.  The directory keeps that
                // copy: it can hand it out, and it still cannot read it.
                // The fact that the envelope opens is what ties the blob to
                // the publisher whose public key travels in it.
                let sealed = aead.open(&blob[32..], b"descriptor-announce")?;
                if sealed.len() > MAX_DESCRIPTOR_BLOB {
                    return Err(Error::Protocol("the published descriptor is too large".into()));
                }
                // A descriptor belongs to the content that it describes:
                // the content id in the announcement is checked against the
                // id that the envelope of the descriptor carries.
                let announced = *content_id;
                let mut descriptors = crate::guard::lock(&self.directory_descriptors);
                if let Some(existing) = descriptors.get(&announced) {
                    if existing.publisher != publisher {
                        // Another publisher cannot take a content over:
                        // otherwise anybody who knows the content id could
                        // replace the plan of a content with one of their
                        // own, and every client would download their bytes.
                        return Err(Error::InvalidArgument(
                            "the content belongs to another publisher".into(),
                        ));
                    }
                }
                // A public alias belongs to one content of one publisher.
                let mut aliases = crate::guard::lock(&self.directory_aliases);
                if let Some(claimed) = alias {
                    let mut owner = aliases.get(claimed).map(|owner| (true, *owner));
                    if owner.is_none() {
                        // The descriptor that is being replaced may hold the
                        // alias itself: that is not a claim of another one.
                        owner = descriptors
                            .get(&announced)
                            .and_then(|existing| existing.alias)
                            .filter(|held| held == claimed)
                            .map(|_| (true, publisher));
                    }
                    match owner {
                        Some((_, holder)) if holder != publisher => {
                            return Err(Error::InvalidArgument(
                                "the public alias is claimed by another publisher".into(),
                            ));
                        }
                        _ => {}
                    }
                }
                // The registry is bounded: by the number of descriptors, by
                // the number of descriptors of one publisher and by the
                // bytes that it keeps.  An announcement that replaces a
                // descriptor of the same publisher frees its bytes.
                let replaced = descriptors
                    .get(&announced)
                    .map(|existing| existing.blob.len())
                    .unwrap_or(0);
                let mut published = 0usize;
                let mut stored = 0usize;
                for entry in descriptors.values() {
                    stored += entry.blob.len();
                    if entry.publisher == publisher {
                        published += 1;
                    }
                }
                let is_new = !descriptors.contains_key(&announced);
                if is_new {
                    if published >= MAX_DESCRIPTORS_PER_PUBLISHER {
                        return Err(Error::Protocol(
                            "the publisher announced too many descriptors".into(),
                        ));
                    }
                    if descriptors.len() >= MAX_DESCRIPTORS {
                        return Err(Error::Protocol(
                            "the directory holds too many descriptors".into(),
                        ));
                    }
                }
                if stored - replaced + sealed.len() > MAX_DESCRIPTOR_BLOB * 8 {
                    return Err(Error::Protocol(
                        "the directory holds too many descriptor bytes".into(),
                    ));
                }
                // The alias that the descriptor held before is released, so
                // that a publisher can rename its own content.
                if let Some(previous) = descriptors.get(&announced).and_then(|old| old.alias) {
                    if alias.as_ref() != Some(&previous) {
                        aliases.remove(&previous);
                    }
                }
                if let Some(claimed) = alias {
                    aliases.insert(*claimed, publisher);
                }
                // The announcement is also the slot of the content in the
                // index.  The directory is the one place that sees every
                // announcement, so it is the one place that can hand the
                // slot to the shards in a single order: a publisher that
                // announced to the shards itself would race with another
                // publisher, and two shards that took the announcements in
                // another order would hold two different indexes.
                descriptors.insert(
                    announced,
                    PublishedDescriptor {
                        content_id: announced,
                        alias: *alias,
                        publisher,
                        provider_route: *provider_route,
                        blob: sealed,
                    },
                );
                // The announcement is also the slot of the content in the
                // index, and the keywords of it.  The directory is the one
                // place that takes every announcement, so it is the one
                // place that can hand the slots to the shards in a single
                // order: a publisher that wrote to the shards itself would
                // race with another publisher, and two shards that took the
                // announcements in another order would commit to two
                // different indexes.
                let shards = self.index_shards();
                if !shards.is_empty() {
                    // The route of the provider and its node id travel in
                    // the announcement: the publisher is the one that knows
                    // them, and the directory can only repeat what it was
                    // told.  A publisher that announces before it published
                    // a route announces a route of zeroes, and a client that
                    // resolves such a content finds the provider and no way
                    // to reach it - which is the truth about that content at
                    // that moment.
                    let slot = crate::discovery::IndexSlot::new(
                        announced,
                        *descriptor_id,
                        NodeId::from_public_key(&publisher),
                        *provider_route,
                        *size,
                        // The flag names where the slot came from: a slot of
                        // an announcement is not one of the catalogue of the
                        // demonstration, and a client can tell them apart.
                        crate::discovery::SLOT_FLAG_ANNOUNCED,
                    );
                    // The encoder refuses a list that is too long as well;
                    // the check here names the limit instead of the frame.
                    let body = crate::discovery::announce_slot_payload(&slot, keywords)?;
                    for (number, shard) in shards.iter().enumerate() {
                        shard.announce_slot(&body).map_err(|error| {
                            Error::Protocol(format!(
                                "the index shard {number} refused the announcement: {error}"
                            ))
                        })?;
                    }
                }
                Ok(ResponsePayload::Ok)
            }
            RequestPayload::WithdrawDescriptor {
                content_id,
                publisher,
                blob,
            } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                // The envelope opens only with the shared secret of the
                // publisher and the directory, and it is bound to the
                // content id: a withdrawal of a content of another publisher
                // does not open, and neither does one that was moved onto
                // another content.
                let sealed = if blob.len() < 32 + crate::crypto::TAG_LEN
                    || blob[0..32] != *publisher
                {
                    return Err(Error::Protocol("the withdrawal is truncated".into()));
                } else {
                    let mut shared = self.identity.keys.diffie_hellman(publisher)?;
                    let mut key = derive_key(&shared, b"blackbox-directory-v1");
                    wipe_key_material(&mut shared);
                    let aead = Aead::new(key);
                    wipe_key_material(&mut key);
                    aead.open(&blob[32..], &withdrawal_aad(content_id))?
                };
                if sealed.len() != crate::torrent::CONTENT_ID_LEN
                    || sealed != content_id.to_vec()
                {
                    return Err(Error::InvalidArgument(
                        "the withdrawal does not name the content it is bound to".into(),
                    ));
                }
                // The registry and the alias belong to the publisher: another
                // publisher cannot withdraw a content that is not its own.
                let (held, previous_alias) = {
                    let descriptors = crate::guard::lock(&self.directory_descriptors);
                    match descriptors.get(content_id) {
                        Some(entry) if entry.publisher == *publisher => {
                            (true, entry.alias)
                        }
                        Some(_) => {
                            return Err(Error::InvalidArgument(
                                "the content belongs to another publisher".into(),
                            ))
                        }
                        None => (false, None),
                    }
                };
                if !held {
                    // Nothing is announced: a withdrawal is not the place to
                    // find that out, and saying so would tell the peer which
                    // content ids are unknown - it already knows this one, it
                    // is the one it asked about.
                    return Ok(ResponsePayload::Ok);
                }
                {
                    let mut descriptors = crate::guard::lock(&self.directory_descriptors);
                    descriptors.remove(content_id);
                }
                if let Some(alias) = previous_alias {
                    // The alias is released with the content, so that another
                    // publisher can claim it - or the same one can announce a
                    // new content under it.
                    let mut aliases = crate::guard::lock(&self.directory_aliases);
                    if aliases.get(&alias) == Some(publisher) {
                        aliases.remove(&alias);
                    }
                }
                // The withdrawal reaches the index last, exactly like the
                // announcement reached it last: a slot that names a content
                // the directory does not hand out would be a hit that leads
                // nowhere, and a directory that failed here leaves the index
                // untouched.
                let shards = self.index_shards();
                for (number, shard) in shards.iter().enumerate() {
                    shard.retract_slot(&crate::discovery::retract_slot_payload(content_id))
                        .map_err(|error| {
                            Error::Protocol(format!(
                                "the index shard {number} refused the withdrawal: {error}"
                            ))
                        })?;
                }
                Ok(ResponsePayload::Ok)
            }
            RequestPayload::FetchDescriptor { content_id } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                // The content id is not a secret: it travels in the link
                // that the client pasted.  The answer is the sealed blob.
                let descriptors = crate::guard::lock(&self.directory_descriptors);
                let entry = descriptors
                    .get(content_id)
                    .ok_or_else(|| Error::NotFound("unknown content id".into()))?;
                Ok(ResponsePayload::PublishedDescriptor {
                    blob: entry.blob.clone(),
                    alias: entry.alias,
                    provider_route: entry.provider_route,
                })
            }
            RequestPayload::OfferSeed {
                content_id,
                route_id,
            } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                // A seed says where a content can be had and is taken at its
                // word about nothing else.  The route has to be one that the
                // seed published: a route id that nobody published leads a
                // client into a route that does not exist, and the directory
                // is the one place that knows which routes exist.
                if !crate::guard::lock(&self.directory_routes).contains_key(route_id) {
                    return Err(Error::NotFound("unknown route id".into()));
                }
                // A seed of a content that the directory does not hold is
                // not remembered: the directory has no plan to hand out for
                // it, so a client that asked for the seed of that content
                // could not use it.
                let primary = {
                    let descriptors = crate::guard::lock(&self.directory_descriptors);
                    match descriptors.get(content_id) {
                        Some(entry) => entry.provider_route,
                        None => return Err(Error::NotFound("unknown content id".into())),
                    }
                };
                if primary == *route_id {
                    // The publisher names itself: the source of the
                    // announcement is named with the announcement.
                    return Ok(ResponsePayload::Ok);
                }
                let mut seeds = crate::guard::lock(&self.directory_seeds);
                let list = seeds.entry(*content_id).or_default();
                if !list.contains(route_id) {
                    if list.len() >= MAX_SEEDS_PER_CONTENT {
                        // The list is full: the offer is refused instead of
                        // pushing a seed that is already there out of it, so
                        // a node cannot take the seeds of a content over by
                        // offering itself in a loop.
                        return Err(Error::Protocol(
                            "the directory holds enough seeds of this content".into(),
                        ));
                    }
                    list.push(*route_id);
                }
                // An offer that was made before is not an error: a client
                // that announces itself again says nothing new.
                Ok(ResponsePayload::Ok)
            }
            RequestPayload::FetchSeeds { content_id } => {
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                // The first route is the one of the announcement, the seeds
                // follow.  A content that the directory does not hold has no
                // route at all, and a client that asks for one is told so
                // instead of being sent to a route of another content.
                let primary = crate::guard::lock(&self.directory_descriptors)
                    .get(content_id)
                    .map(|entry| entry.provider_route);
                let seeds = crate::guard::lock(&self.directory_seeds)
                    .get(content_id)
                    .cloned()
                    .unwrap_or_default();
                let routes = crate::guard::lock(&self.directory_routes);
                let mut answer: Vec<[u8; 32]> = Vec::with_capacity(1 + seeds.len());
                if let Some(primary) = primary.filter(|route| routes.contains_key(route)) {
                    answer.push(primary);
                }
                drop(routes);
                for route in seeds {
                    if !answer.contains(&route) {
                        answer.push(route);
                    }
                }
                if answer.is_empty() {
                    return Err(Error::NotFound("unknown content id".into()));
                }
                Ok(ResponsePayload::Seeds { routes: answer })
            }
            RequestPayload::FetchRoute {
                route_id,
                ephemeral_pub,
            } => {
                let blob = {
                    let routes = crate::guard::lock(&self.directory_routes);
                    routes
                        .get(route_id)
                        .map(|route| route.blob.clone())
                        .ok_or_else(|| Error::NotFound("unknown route id".into()))?
                };
                if self.directory().is_none() {
                    return Err(Error::InvalidArgument("this node is not a directory".into()));
                }
                if blob.len() < 32 {
                    return Err(Error::Protocol("the published route is truncated".into()));
                }
                // The blob was sealed to the directory with the shared secret
                // of the publisher, afterwards it is re-sealed to the
                // requester.
                let mut publisher = [0u8; 32];
                publisher.copy_from_slice(&blob[0..32]);
                let mut shared = self.identity.keys.diffie_hellman(&publisher)?;
                let mut key = derive_key(&shared, b"blackbox-directory-v1");
                wipe_key_material(&mut shared);
                let aead = Aead::new(key);
                wipe_key_material(&mut key);
                // The route is re-sealed for the requester: the opened copy
                // is wiped on drop.
                let plaintext = Zeroizing::new(aead.open(&blob[32..], b"route")?);

                let mut requester_shared = self.identity.keys.diffie_hellman(ephemeral_pub)?;
                let mut requester_key = derive_key(&requester_shared, b"blackbox-directory-v1");
                wipe_key_material(&mut requester_shared);
                let requester_aead = Aead::new(requester_key);
                wipe_key_material(&mut requester_key);
                let sealed = requester_aead.seal(&plaintext, b"route")?;
                Ok(ResponsePayload::Route { blob: sealed })
            }
            RequestPayload::CollectLetter { box_id } => {
                // Only the answering side of this node hands the letter over:
                // a relay that does not answer requests keeps no box.
                if !self.config.allow_answering {
                    return Err(Error::Unsupported(
                        "this node does not answer requests".into(),
                    ));
                }
                let now = self.net.now_ms();
                let mut boxes = crate::guard::lock(&self.letterbox);
                let letter = boxes
                    .remove(box_id)
                    .ok_or_else(|| Error::NotFound("the box holds no letter".into()))?;
                // The lifetime is the one of the relay: the letter was left
                // with a time of this relay and the age of it is measured by
                // this relay, so a clock of the overlay that jumps does not
                // keep a letter alive or kill it early.
                if letter.expires_at <= now || !letter_is_alive(&letter) {
                    drop(boxes);
                    let mut stats = crate::guard::lock(&self.stats);
                    stats.boxes_dropped += 1;
                    return Err(Error::NotFound("the box holds no letter".into()));
                }
                // The letter belongs to one sender: it is handed over once
                // and the box is gone afterwards.
                drop(boxes);
                Ok(ResponsePayload::Letter {
                    body: letter.body,
                })
            }
            RequestPayload::NodeList => {
                let nodes = {
                    let table = crate::guard::lock(&self.directory_nodes);
                    // The answer is bounded by the size of the routing table
                    // of the client: a directory that answers with a huge
                    // node list must not be able to exhaust the memory of
                    // the client.
                    table
                        .values()
                        .take(MAX_ROUTING_TABLE)
                        .cloned()
                        .collect::<Vec<NodeInfo>>()
                };
                Ok(ResponsePayload::Nodes { nodes })
            }
            RequestPayload::DirectoryPing => Ok(ResponsePayload::Ok),
            // The number of scalars of a blind query decides how much
            // memory the answer of it needs.  A query that announces more
            // scalars than the protocol allows is refused here, before
            // the handler of the node sees it.
            RequestPayload::BlindQuery { scalars, .. }
                if scalars.len() > crate::discovery::MAX_BLIND_SCALARS =>
            {
                Err(Error::Protocol(format!(
                    "the blind query carries {} scalars, at most {} are allowed",
                    scalars.len(),
                    crate::discovery::MAX_BLIND_SCALARS
                )))
            }
            other => {
                let handler = crate::guard::lock(&self.handler).clone();
                match handler {
                    Some(handler) => handler.handle(self, session_key, other, budget),
                    None => Err(Error::Unsupported("no handler installed".into())),
                }
            }
        }
    }

    /// Build the frames of an answer.
    ///
    /// The answer is sealed to the session of the request and prefixed with
    /// the id of the request in the clear, so the sender finds the session
    /// that opens it without decrypting anything.  The frames of one answer
    /// are what a reply path carries - and what a letter carries into a box.
    fn build_response_frames(
        &self,
        message: &Message,
        session_key: &[u8; 32],
        request_id: u64,
        compact: bool,
    ) -> Result<Vec<Vec<u8>>> {
        // The compact format carries the bulk data as raw bytes, the JSON
        // document is the fallback for a peer of the first protocol
        // version.  A message that the compact format does not know falls
        // back to the JSON document as well: the peer detects the format by
        // the first byte of the answer.
        let (plaintext, legacy) = if compact {
            match wire::encode(message) {
                Ok(plaintext) => (plaintext, false),
                // A message that the compact format does not know falls
                // back to the JSON document: the peer detects the format by
                // the first byte of the answer.
                Err(_) => (serde_json::to_vec(message)?, true),
            }
        } else {
            (serde_json::to_vec(message)?, true)
        };
        {
            let mut stats = crate::guard::lock(&self.stats);
            if legacy {
                stats.answers_legacy += 1;
            } else {
                stats.answers_compact += 1;
            }
        }
        let plaintext = Zeroizing::new(plaintext);
        let aead = Aead::new(*session_key);
        let sealed = aead.seal(&plaintext, &request_id.to_be_bytes())?;
        let mut payload = Vec::with_capacity(RESPONSE_HEADER_LEN + sealed.len());
        payload.push(RESPONSE_TAG);
        payload.extend_from_slice(&request_id.to_be_bytes());
        payload.extend_from_slice(&sealed);
        let mut mux = crate::guard::lock(&self.mux);
        let frames = mux.encode_frames(
            CONTROL_CHANNEL,
            FrameKind::Control,
            &payload,
            self.pad_size(),
        )?;
        Ok(frames)
    }

    fn send_response(
        &self,
        reply_path: &[NodeInfo],
        message: &Message,
        session_key: &[u8; 32],
        request_id: u64,
        compact: bool,
    ) -> Result<()> {
        if reply_path.is_empty() {
            return Err(Error::Protocol("reply path is empty".into()));
        }
        // The reply path was already checked when the request arrived, the
        // check is repeated here so that no caller can build an unbounded
        // onion.
        if reply_path.len() > MAX_REPLY_PATH {
            return Err(Error::Protocol(format!(
                "the reply path has {} hops, at most {} are allowed",
                reply_path.len(),
                MAX_REPLY_PATH
            )));
        }
        let frames = self.build_response_frames(message, session_key, request_id, compact)?;
        let mut hops: Vec<RouteHop> = reply_path
            .iter()
            .map(|info| RouteHop {
                node_id: info.node_id,
                public_key: info.public_key,
                addr: info.addr.clone(),
            })
            .collect();
        {
            // The counter of the messages counts the messages, not the
            // frames: a message that is split into fragments is still one
            // message.
            let mut stats = crate::guard::lock(&self.stats);
            stats.messages_sent += 1;
        }
        let mut result = Ok(());
        for padded in frames {
            let onion = match wrap_onion(&hops, &padded) {
                Ok(onion) => onion,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            {
                let mut stats = crate::guard::lock(&self.stats);
                stats.packets_sent += 1;
                stats.bytes_sent += onion.len() as u64;
                stats.onion_layers += hops.len() as u64;
                stats.record_frame(padded.len());
            }
            self.frames_sent.fetch_add(1, Ordering::Relaxed);
            // An answer is a frame of the session of the provider like every
            // other: the provider closes its session the same way a client
            // does, and the cover frames travel over the same reply path.
            self.net.send(&hops[0].addr, &onion);
        }
        // The hops were built from the reply path of the request: they
        // name the node that asked, and they are wiped as soon as the
        // answer is on its way, whatever the sending decided.
        wipe_route_hops(&mut hops);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::SimNetwork;

    /// The configuration of a node in the simulated network.  Sender
    /// disclosure, relaying and answering are enabled for the test network
    /// only.
    fn test_config() -> NodeConfig {
        NodeConfig {
            padding: PaddingPolicy::None,
            latency: LatencyPolicy::Immediate,
            safety_hops: 0,
            private_hops: 1,
            request_timeout: Duration::from_secs(2),
            allow_sender_disclosure: true, // simulated test network
            allow_relaying: true,          // simulated test network
            allow_answering: true,         // simulated test network
            cover_frames: 0,               // a test counts the frames it sends
            concealed_reply: false,        // the tests name the path they take
        }
    }

    fn build_node_with(network: &SimNetwork, seed: u8, config: NodeConfig) -> Arc<Node> {
        let handle = network.create_node("127.0.0.1");
        let addr = handle.my_addr();
        let mut node_seed = [0u8; 32];
        node_seed[0] = seed;
        Arc::new(
            Node::new(
                Arc::new(handle) as Arc<dyn Net>,
                addr,
                config,
                node_seed,
            )
            .unwrap(),
        )
    }

    fn build_node(network: &SimNetwork, seed: u8) -> Arc<Node> {
        build_node_with(network, seed, test_config())
    }

    /// Seal a route for the directory the way a publisher does.
    fn seal_route(directory: &Node, publisher: &Node, route: &PrivateRoute) -> Vec<u8> {
        seal_route_with_keys(directory, &publisher.identity.keys, route)
    }

    /// Seal a route with a bare key pair, so that a test can play the part of
    /// many publishers without building a node for every one of them.
    fn seal_route_with_keys(
        directory: &Node,
        publisher: &KeyPair,
        route: &PrivateRoute,
    ) -> Vec<u8> {
        let shared = publisher
            .diffie_hellman(&directory.identity.keys.public())
            .unwrap();
        let key = derive_key(&shared, b"blackbox-directory-v1");
        let aead = Aead::new(key);
        let sealed = aead
            .seal(&serde_json::to_vec(route).unwrap(), b"route")
            .unwrap();
        let mut blob = Vec::with_capacity(32 + sealed.len());
        blob.extend_from_slice(&publisher.public());
        blob.extend_from_slice(&sealed);
        blob
    }

    /// Seal an announcement with a bare key pair.
    ///
    /// A test that plays a publisher which does not go through the checks of
    /// [`Node::publish_descriptor`] needs the blob itself: this is the very
    /// same envelope that the client builds, only for a key pair that no node
    /// holds.
    fn announcement_blob(
        directory: &Node,
        publisher: &KeyPair,
        secret: &[u8; crate::torrent::SECRET_LEN],
        descriptor: &crate::torrent::TorrentDescriptor,
    ) -> Vec<u8> {
        let sealed = crate::torrent::seal_descriptor(secret, descriptor).unwrap();
        let shared = publisher
            .diffie_hellman(&directory.identity.keys.public())
            .unwrap();
        let key = derive_key(&shared, b"blackbox-directory-v1");
        let aead = Aead::new(key);
        let sealed_envelope = aead.seal(&sealed, b"descriptor-announce").unwrap();
        let mut blob = Vec::with_capacity(32 + sealed_envelope.len());
        blob.extend_from_slice(&publisher.public());
        blob.extend_from_slice(&sealed_envelope);
        blob
    }

    /// A publisher that is not a node: only the key pair matters for the
    /// directory, the blob is sealed to it.
    fn publisher_key(seed: u8) -> KeyPair {
        KeyPair::from_secret([seed.max(1); 32])
    }

    #[test]
    fn the_leading_zero_bits_of_a_digest_are_counted() {
        assert_eq!(leading_zero_bits(&[]), 0);
        assert_eq!(leading_zero_bits(&[0xFF]), 0);
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        assert_eq!(leading_zero_bits(&[0x7F]), 1);
        assert_eq!(leading_zero_bits(&[0x00, 0xFF]), 8);
        assert_eq!(leading_zero_bits(&[0x00, 0x0F]), 12);
        assert_eq!(leading_zero_bits(&[0x00, 0x01]), 15);
        assert_eq!(leading_zero_bits(&[0; 64]), 512);
    }

    #[test]
    fn a_route_id_carries_its_work_and_nothing_else() {
        let challenge = [7u8; 32];
        let publisher = [9u8; 32];
        // No work is asked for, so every id answers.
        assert!(route_carries_work(&challenge, &publisher, &[0u8; 32], 0));
        assert!(route_carries_work(&challenge, &publisher, &[3u8; 32], 0));
        // A digest is 512 bits long: more is a request that no id answers.
        assert!(!route_carries_work(&challenge, &publisher, &[0u8; 32], 513));
        // The same ticket asks the same work of the same publisher.
        let route_id = [5u8; 32];
        let bits = leading_zero_bits(&route_work_digest(&challenge, &publisher, &route_id));
        assert!(route_carries_work(&challenge, &publisher, &route_id, bits));
        assert!(!route_carries_work(&challenge, &publisher, &route_id, bits + 1));
        // The work is bound to the ticket and to the publisher: the same id
        // under another ticket, or of another publisher, almost never carries
        // the same number of zeros.  It is a digest, not a rule, so the test
        // asks for a small amount of work and counts: a different ticket or a
        // different key answers it about one time in eight.
        let small = 3u32;
        let mut bound_ticket = 0usize;
        let mut bound_publisher = 0usize;
        for index in 0..64u8 {
            let mut other_ticket = challenge;
            other_ticket[0] = index;
            let mut other_publisher = publisher;
            other_publisher[0] = index;
            if route_carries_work(&other_ticket, &publisher, &route_id, small) {
                bound_ticket += 1;
            }
            if route_carries_work(&challenge, &other_publisher, &route_id, small) {
                bound_publisher += 1;
            }
        }
        assert!(
            bound_ticket < 32 && bound_publisher < 32,
            "a route id carries the work of any ticket and of any key: {bound_ticket} and {bound_publisher} of 64"
        );
        // The digest is as long as a digest of the house is.
        assert_eq!(
            route_work_digest(&challenge, &publisher, &route_id).len(),
            crate::crypto::HASH512_LEN
        );
    }

    #[test]
    fn a_ticket_is_spent_once_and_only_by_its_publisher() {
        // Roadmap item 1.2.  The directory hands out a ticket, the publisher
        // answers it, and the ticket is gone: a captured ticket is not a ticket
        // for a second route, and the ticket of one key does not publish the
        // route of another.
        let network = SimNetwork::new([6u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        let publisher = publisher_key(3);
        let client = publisher_key(4);
        let publisher_public = publisher.public();

        // A route that answers the ticket of another publisher.
        let ticket = issue_ticket(&directory, &publisher_public);
        let foreign = route_of(&client, [21u8; 32]);
        let payload = RequestPayload::PublishRoute {
            route_id: [21u8; 32],
            challenge: ticket,
            blob: seal_route_with_keys(&directory, &client, &foreign),
        };
        let error = directory
            .handle_request(&[0u8; 32], payload)
            .expect_err("the ticket of a publisher does not publish another route");
        assert!(
            error.to_string().contains("another publisher"),
            "the refusal names the wrong reason: {error}"
        );

        // A ticket that the directory never drew.
        let stranger = route_of(&publisher, [22u8; 32]);
        let payload = RequestPayload::PublishRoute {
            route_id: [22u8; 32],
            challenge: [0u8; 32],
            blob: seal_route_with_keys(&directory, &publisher, &stranger),
        };
        let error = directory
            .handle_request(&[0u8; 32], payload)
            .expect_err("a ticket that was never drawn publishes nothing");
        assert!(
            error.to_string().contains("no ticket"),
            "the refusal names the wrong reason: {error}"
        );

        // A ticket that is spent by the route it was drawn for.
        let (ticket, route_id) = issue_ticket_with_work(
            &directory,
            &publisher_public,
            [23u8; 32],
            ROUTE_WORK_BITS,
        );
        let route = route_of(&publisher, route_id);
        let blob = seal_route_with_keys(&directory, &publisher, &route);
        directory
            .handle_request(
                &[0u8; 32],
                RequestPayload::PublishRoute {
                    route_id,
                    challenge: ticket,
                    blob: blob.clone(),
                },
            )
            .expect("the route carries the work of its ticket");
        // The same ticket again, with the same route.
        let error = directory
            .handle_request(
                &[0u8; 32],
                RequestPayload::PublishRoute {
                    route_id,
                    challenge: ticket,
                    blob,
                },
            )
            .expect_err("a ticket is spent once");
        assert!(
            error.to_string().contains("no ticket"),
            "the refusal names the wrong reason: {error}"
        );
        assert_eq!(
            directory.directory_routes.lock().unwrap().len(),
            1,
            "the route that carried the work is in the registry"
        );
    }

    #[test]
    fn a_route_without_the_work_of_its_ticket_is_refused() {
        // A real ticket, and an identifier that answers nothing: the ticket is
        // spent by the attempt, and the registry is not touched.
        let network = SimNetwork::new([7u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        let publisher = publisher_key(5);
        let publisher_public = publisher.public();
        // The ticket asks for real work, and the identifier is chosen so that
        // it does not answer that work.
        let (ticket, _) = issue_ticket_with_work(
            &directory,
            &publisher_public,
            [31u8; 32],
            ROUTE_WORK_BITS,
        );
        let mut route_id = [31u8; 32];
        while route_carries_work(&ticket, &publisher_public, &route_id, ROUTE_WORK_BITS) {
            route_id = next_route_id(&route_id);
        }
        let route = route_of(&publisher, route_id);
        let payload = RequestPayload::PublishRoute {
            route_id,
            challenge: ticket,
            blob: seal_route_with_keys(&directory, &publisher, &route),
        };
        let error = directory
            .handle_request(&[0u8; 32], payload)
            .expect_err("an identifier without the work is refused");
        assert!(
            error.to_string().contains("bits of work"),
            "the refusal names the wrong reason: {error}"
        );
        assert!(
            directory.directory_routes.lock().unwrap().is_empty(),
            "the refused route reached the registry"
        );
        assert!(
            directory.directory_challenges.lock().unwrap().is_empty(),
            "the spent ticket is still in the book of the directory"
        );
    }

    #[test]
    fn the_directory_keeps_its_tickets_inside_their_bounds() {
        // A directory does not remember every ticket it ever drew: old ones go,
        // and the number of the live ones is bounded.
        let network = SimNetwork::new([8u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        let now = directory.net.now_ms();
        {
            let mut issued = directory.directory_challenges.lock().unwrap();
            for index in 0..(MAX_ISSUED_CHALLENGES + 16) {
                let mut challenge = [0u8; 32];
                challenge[..8].copy_from_slice(&(index as u64).to_le_bytes());
                challenge[31] = 1;
                issued.insert(
                    challenge,
                    IssuedChallenge {
                        publisher: [2u8; 32],
                        bits: ROUTE_WORK_BITS,
                        // Fresh, so that the bound of the count is what is
                        // tested and not the bound of the age.
                        issued_at: now,
                    },
                );
            }
        }
        let publisher = publisher_key(6);
        let (ticket, _) = directory
            .ticket_for_test(&publisher.public())
            .expect("the directory hands out a ticket");
        {
            let issued = directory.directory_challenges.lock().unwrap();
            assert!(
                issued.len() <= MAX_ISSUED_CHALLENGES,
                "the book of the tickets grew to {}",
                issued.len()
            );
            assert!(
                issued.contains_key(&ticket),
                "the ticket that was just drawn was not filed"
            );
        }
    }

    /// A ticket that a directory hands out to a publisher, for a test.
    ///
    /// It is filed in the directory the way the directory files its own, and
    /// it is returned so that the test can publish a route that answers it
    /// (roadmap item 1.2).  It asks for **no** work: a test that is about the
    /// registry, the quota or the ownership of a route should not pay for the
    /// work on every call, and the work itself has its own tests below.
    fn issue_ticket(directory: &Node, publisher: &[u8; 32]) -> [u8; 32] {
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&crate::crypto::sha3_512(publisher)[..32]);
        let mut ticket = challenge;
        // Two tickets of the same publisher differ, so a test can issue one
        // per route.
        let stored = crate::guard::lock(&directory.directory_challenges);
        let count = stored.len() as u8;
        drop(stored);
        ticket[0] = ticket[0].wrapping_add(count);
        crate::guard::lock(&directory.directory_challenges).insert(
            ticket,
            IssuedChallenge {
                publisher: *publisher,
                bits: 0,
                issued_at: directory.net.now_ms(),
            },
        );
        ticket
    }

    /// A ticket that asks for real work, and the route id that answers it.
    ///
    /// The id is ground the way a publisher grinds it (roadmap item 1.2), so a
    /// test that wants to show the cost of the work pays the cost itself.
    fn issue_ticket_with_work(
        directory: &Node,
        publisher: &[u8; 32],
        seed: [u8; 32],
        bits: u32,
    ) -> ([u8; 32], [u8; 32]) {
        let mut ticket = seed;
        ticket[0] ^= 0xA5;
        crate::guard::lock(&directory.directory_challenges).insert(
            ticket,
            IssuedChallenge {
                publisher: *publisher,
                bits,
                issued_at: directory.net.now_ms(),
            },
        );
        let mut route_id = seed;
        loop {
            if route_carries_work(&ticket, publisher, &route_id, bits) {
                return (ticket, route_id);
            }
            route_id = next_route_id(&route_id);
        }
    }

    fn route_of(publisher: &KeyPair, route_id: [u8; 32]) -> PrivateRoute {
        PrivateRoute {
            hops: Vec::new(),
            exit: RouteHop {
                node_id: NodeId::from_public_key(&publisher.public()),
                public_key: publisher.public(),
                addr: NodeAddr::new("127.0.0.1", 1),
            },
            route_id,
        }
    }

    /// A route with many hops: the sealed blob is big, but the route is a
    /// perfectly valid one.
    fn large_route_blob(
        directory: &Node,
        publisher: &KeyPair,
        route_id: [u8; 32],
        hops: usize,
    ) -> Vec<u8> {
        let mut route = route_of(publisher, route_id);
        route.hops = (0..hops)
            .map(|index| {
                let mut public = [0u8; 32];
                public[0] = index as u8;
                public[1] = (index >> 8) as u8;
                RouteHop {
                    node_id: NodeId::from_public_key(&public),
                    public_key: public,
                    addr: NodeAddr::new("127.0.0.1", (2000 + (index % 1000)) as u16),
                }
            })
            .collect();
        seal_route_with_keys(directory, publisher, &route)
    }

    fn sample_route(publisher: &Node, route_id: [u8; 32]) -> PrivateRoute {
        PrivateRoute {
            hops: Vec::new(),
            exit: RouteHop {
                node_id: publisher.identity.node_id,
                public_key: publisher.identity.keys.public(),
                addr: publisher.identity.info.addr.clone(),
            },
            route_id,
        }
    }

    #[test]
    fn a_route_belongs_to_the_publisher_that_sealed_it() {
        let network = SimNetwork::new([5u8; 32]);
        let directory = build_node(&network, 1);
        let publisher = build_node(&network, 2);
        let impostor = build_node(&network, 3);
        // The directory needs to know itself to re-seal a route.
        directory.set_directory(directory.identity.info.clone());

        let route_id = [9u8; 32];
        let route = sample_route(&publisher, route_id);
        let blob = seal_route(&directory, &publisher, &route);
        // The publisher deposits its route, with the ticket the directory
        // handed it out.
        let challenge = issue_ticket(&directory, &publisher.identity.keys.public());
        let payload = RequestPayload::PublishRoute {
            route_id,
            challenge,
            blob: blob.clone(),
        };
        directory
            .handle_request(&[0u8; 32], payload)
            .expect("the publisher may publish its route");
        assert_eq!(directory.directory_routes.lock().unwrap().len(), 1);

        // An impostor that knows the route id cannot take the route over.  It
        // has no ticket of its own, and the ticket of the publisher is spent.
        let stolen = sample_route(&impostor, route_id);
        let payload = RequestPayload::PublishRoute {
            route_id,
            challenge: issue_ticket(&directory, &impostor.identity.keys.public()),
            blob: seal_route(&directory, &impostor, &stolen),
        };
        assert!(directory.handle_request(&[0u8; 32], payload).is_err());
        {
            // The lock of the table must not be held while the directory
            // handles a request, it is not a reentrant lock.
            let routes = directory.directory_routes.lock().unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(
                routes.get(&route_id).unwrap().publisher,
                publisher.identity.keys.public()
            );
            assert_eq!(routes.get(&route_id).unwrap().blob, blob);
        }

        // A blob that does not open is not published at all.
        let fresh = [11u8; 32];
        let payload = RequestPayload::PublishRoute {
            route_id: fresh,
            challenge: issue_ticket(&directory, &publisher.identity.keys.public()),
            blob: vec![0u8; 64],
        };
        assert!(directory.handle_request(&[0u8; 32], payload).is_err());
        assert_eq!(directory.directory_routes.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_compiled_route_does_not_carry_the_address_of_the_receiver() {
        // Roadmap item 1.1: the path that a sender sends over names the
        // receiver - the node id and the key, because the last layer is sealed
        // to it - and it carries no address for it.  The relay that ends the
        // route resolves the receiver in its own routing table, which is the
        // table that the directory writes, and not in the header that the
        // sender writes.
        //
        // The test is pure: it builds the path and reads the hops, so it says
        // the same thing in every run.
        let network = SimNetwork::new([8u8; 32]);
        let sender = build_node(&network, 1);
        let publisher = build_node(&network, 2);
        let relay = build_node(&network, 3);
        for info in [&publisher, &relay] {
            sender.add_node(info.identity.info.clone());
        }
        let route = PrivateRoute {
            hops: vec![RouteHop::from(&relay.identity.info)],
            exit: RouteHop::from(&publisher.identity.info),
            route_id: [21u8; 32],
        };
        let compiled = sender.build_compiled_route(&route);
        let hops = compiled.hops();
        let last = hops.last().expect("the path ends somewhere");
        // The receiver is still the last hop, and it is named by its id and
        // its key: that is what the last layer is sealed to.
        assert_eq!(last.node_id, publisher.identity.node_id);
        assert_eq!(last.public_key, publisher.identity.keys.public());
        // Its address is not in the path, and no hop of the path carries it.
        assert!(
            last.addr.host.is_empty(),
            "the path a sender builds carries the address of the receiver: {}",
            last.addr
        );
        assert!(
            !hops
                .iter()
                .any(|hop| hop.addr == publisher.identity.info.addr),
            "a hop of the path names the machine that holds the content"
        );
        // The first hop is still the relay that ends the route, so the packet
        // of the sender is addressed to a relay and never to the receiver.
        assert_eq!(hops[0].node_id, relay.identity.node_id);
        assert_ne!(hops[0].addr, publisher.identity.info.addr);
    }

    #[test]
    fn a_route_without_a_relay_is_addressed_by_the_sender() {
        // The residue of item 1.1, named instead of hidden: a route whose only
        // hop already is the receiver cannot be handed to a relay, so the
        // sender has to address the receiver itself.  The test says so, and it
        // fails if a later build silently drops the address here - the sender
        // would then send a packet nowhere.
        let network = SimNetwork::new([9u8; 32]);
        let sender = build_node(&network, 1);
        let publisher = build_node(&network, 2);
        sender.add_node(publisher.identity.info.clone());
        let route = PrivateRoute {
            hops: Vec::new(),
            exit: RouteHop::from(&publisher.identity.info),
            route_id: [22u8; 32],
        };
        let hops = sender.build_compiled_route(&route).hops();
        let last = hops.last().expect("the path ends at the receiver");
        assert_eq!(last.node_id, publisher.identity.node_id);
        assert_eq!(
            last.addr, publisher.identity.info.addr,
            "a route without a relay keeps the address of the receiver"
        );
    }

    #[test]
    fn the_directory_is_never_a_relay() {
        // The directory knows the index.  If it also relays a transfer it
        // learns the sender and the receiver of every transfer that passes
        // through it, so it must never be picked as a hop.
        let network = SimNetwork::new([7u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        let client = build_node(&network, 2);
        let provider = build_node(&network, 3);
        client.set_directory(directory.identity.info.clone());
        provider.set_directory(directory.identity.info.clone());
        // Everybody knows everybody.
        for node in [&directory, &client, &provider] {
            for other in [&directory, &client, &provider] {
                node.add_node(other.identity.info.clone());
            }
        }

        let route = PrivateRoute {
            hops: Vec::new(),
            exit: RouteHop {
                node_id: provider.identity.node_id,
                public_key: provider.identity.keys.public(),
                addr: provider.identity.info.addr.clone(),
            },
            route_id: [3u8; 32],
        };
        let compiled = client.build_compiled_route(&route);
        assert!(compiled
            .safety
            .hops
            .iter()
            .all(|hop| hop.node_id != directory.identity.node_id));

        // The reply path must not use the directory either.
        let forward: Vec<NodeId> = compiled
            .hops()
            .iter()
            .map(|hop| hop.node_id)
            .collect();
        let reply = client.build_reply_path(1, &forward);
        assert!(reply
            .iter()
            .all(|node| node.node_id != directory.identity.node_id));
    }

    #[test]
    fn the_directory_does_not_store_unbounded_routes() {
        let network = SimNetwork::new([6u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        directory.set_directory(directory.identity.info.clone());

        // Many publishers fill the registry.  A single publisher may not do
        // it alone, that is the point of the per publisher limit.
        let publishers = MAX_DIRECTORY_ROUTES / MAX_ROUTES_PER_PUBLISHER + 2;
        let mut stored = 0usize;
        for publisher_index in 0..publishers {
            let publisher = publisher_key(publisher_index as u8 + 1);
            for route_index in 0..(MAX_ROUTES_PER_PUBLISHER + 4) {
                let mut route_id = [0u8; 32];
                route_id[0] = publisher_index as u8;
                route_id[1] = route_index as u8;
                route_id[2] = (route_index >> 8) as u8;
                let route = route_of(&publisher, route_id);
                let payload = RequestPayload::PublishRoute {
                    route_id,
                    challenge: issue_ticket(&directory, &publisher.public()),
                    blob: seal_route_with_keys(&directory, &publisher, &route),
                };
                if directory.handle_request(&[0u8; 32], payload).is_ok() {
                    stored += 1;
                }
            }
        }
        assert_eq!(stored, MAX_DIRECTORY_ROUTES);
        assert_eq!(
            directory.directory_routes.lock().unwrap().len(),
            MAX_DIRECTORY_ROUTES
        );
    }

    #[test]
    fn a_publisher_cannot_fill_the_route_registry() {
        // The directory accepts a route from anybody who can seal it, so a
        // single publisher must not be able to lock every other publisher
        // out of the registry.
        let network = SimNetwork::new([8u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());
        directory.set_directory(directory.identity.info.clone());

        let flood = publisher_key(1);
        let mut stored = 0usize;
        for index in 0..(MAX_ROUTES_PER_PUBLISHER + 8) {
            let mut route_id = [0u8; 32];
            route_id[0] = index as u8;
            route_id[1] = (index >> 8) as u8;
            let route = route_of(&flood, route_id);
            let payload = RequestPayload::PublishRoute {
                route_id,
                challenge: issue_ticket(&directory, &flood.public()),
                blob: seal_route_with_keys(&directory, &flood, &route),
            };
            if directory.handle_request(&[0u8; 32], payload).is_ok() {
                stored += 1;
            }
        }
        assert_eq!(stored, MAX_ROUTES_PER_PUBLISHER);
        assert_eq!(
            directory.directory_routes.lock().unwrap().len(),
            MAX_ROUTES_PER_PUBLISHER
        );

        // Another publisher is not affected by the flood.
        let honest = publisher_key(2);
        let route_id = [77u8; 32];
        let route = route_of(&honest, route_id);
        let payload = RequestPayload::PublishRoute {
            route_id,
            challenge: issue_ticket(&directory, &honest.public()),
            blob: seal_route_with_keys(&directory, &honest, &route),
        };
        assert!(directory.handle_request(&[0u8; 32], payload).is_ok());
        assert_eq!(
            directory.directory_routes.lock().unwrap().len(),
            MAX_ROUTES_PER_PUBLISHER + 1
        );
    }

    #[test]
    fn the_directory_bounds_the_memory_of_the_route_registry() {
        // The number of routes alone does not bound the memory: a blob may
        // be up to MAX_ROUTE_BLOB bytes large, so 4096 of them would be
        // 256 MiB.  The directory keeps the bytes bounded as well.
        let network = SimNetwork::new([12u8; 32]);
        let directory = build_node(&network, 1);
        directory.set_directory(directory.identity.info.clone());

        // A route with many hops is a big blob, and a valid one.
        let publisher = publisher_key(3);
        let mut hops = 0usize;
        while hops < 1000
            && large_route_blob(&directory, &publisher, [0u8; 32], hops).len() + 1024
                <= MAX_ROUTE_BLOB
        {
            hops += 1;
        }
        let blob = large_route_blob(&directory, &publisher, [0u8; 32], hops);
        assert!(blob.len() <= MAX_ROUTE_BLOB);
        assert!(
            blob.len() > MAX_ROUTE_BLOB / 2,
            "the blob has to be big, it is {} bytes",
            blob.len()
        );

        // Every publisher contributes one big blob.  The byte limit has to
        // stop the flood long before the number of routes does.
        let mut accepted = 0usize;
        let mut bytes = 0usize;
        for publisher_index in 0..200u8 {
            let publisher = publisher_key(publisher_index + 32);
            let route_id = [publisher_index; 32];
            let blob = large_route_blob(&directory, &publisher, route_id, hops);
            let size = blob.len();
            let challenge = issue_ticket(&directory, &publisher.public());
            let payload = RequestPayload::PublishRoute {
                route_id,
                challenge,
                blob,
            };
            if directory.handle_request(&[0u8; 32], payload).is_ok() {
                accepted += 1;
                bytes += size;
            }
        }
        assert!(accepted > 0, "the flood has to be accepted at first");
        assert!(
            accepted < 200,
            "the flood was not stopped, {accepted} routes were stored"
        );
        assert!(
            bytes <= MAX_DIRECTORY_ROUTE_BYTES,
            "the directory kept {bytes} bytes"
        );
        let routes = directory.directory_routes.lock().unwrap();
        let stored: usize = routes.values().map(|route| route.blob.len()).sum();
        assert!(stored <= MAX_DIRECTORY_ROUTE_BYTES);
    }

    #[test]
    fn a_rejected_route_is_not_reported_as_published() {
        // The publisher has to see the refusal of the directory, otherwise
        // it hands out a route that nobody can fetch.
        let network = SimNetwork::new([16u8; 32]);
        let directory = build_node(&network, 1);
        let publisher = build_node(&network, 2);
        publisher.set_directory(directory.identity.info.clone());
        directory.set_directory(directory.identity.info.clone());
        // The directory knows the publisher: the first hop of the reply
        // path is the only hop that the directory sends a packet to, and a
        // hop that is not a node of the network is refused.
        directory.add_node(publisher.identity.info.clone());
        // The publisher has to poll the network while the request is
        // pending, there is no background thread in a unit test.
        let handles = vec![directory.clone(), publisher.clone()];
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &handles {
                node.poll_once();
            }
        });
        publisher.set_pump(pump);

        // The publisher fills its quota in the registry.
        for index in 0..MAX_ROUTES_PER_PUBLISHER {
            let mut route_id = [0u8; 32];
            route_id[0] = index as u8;
            let route = route_of(&publisher.identity.keys, route_id);
            let payload = RequestPayload::PublishRoute {
                route_id,
                challenge: issue_ticket(&directory, &publisher.identity.keys.public()),
                blob: seal_route_with_keys(&directory, &publisher.identity.keys, &route),
            };
            directory.handle_request(&[0u8; 32], payload).unwrap();
        }

        // The next route of the publisher is refused by the directory, and
        // the publisher has to report the refusal.
        let error = publisher
            .publish_private_route(0)
            .expect_err("the directory refuses the route");
        assert!(
            error.to_string().contains("too many routes"),
            "unexpected error: {error}"
        );
        // The route was not accepted, so it is not kept as the private
        // route of the publisher either.
        assert!(publisher.private_route().is_none());
    }

    /// Two nodes that know a third one as their directory.
    fn build_publishing_trio(network: &SimNetwork) -> (Arc<Node>, Arc<Node>, Arc<Node>) {
        let directory = build_node(network, 51);
        let publisher = build_node(network, 52);
        let client = build_node(network, 53);
        directory.set_directory(directory.identity.info.clone());
        for node in [&publisher, &client] {
            node.set_directory(directory.identity.info.clone());
            node.add_node(directory.identity.info.clone());
        }
        // The directory answers the requests of both: it relays for them, so
        // the two peers reach it through the simulated network.
        directory.add_node(publisher.identity.info.clone());
        directory.add_node(client.identity.info.clone());
        // Both directions of a relay: a reply path may use the client as a
        // relay towards the publisher, so the client has to know the
        // publisher as well.
        publisher.add_node(client.identity.info.clone());
        client.add_node(publisher.identity.info.clone());
        watch_all(&[directory.clone(), publisher.clone(), client.clone()]);
        (directory, publisher, client)
    }

    /// Let one pump poll every node of a test network.
    ///
    /// There is no background worker in a unit test: a node only receives
    /// what it polls, so every node that takes part in a request has to be
    /// polled while the request is pending.  A test that adds a publisher
    /// after the network was built calls this again with the whole set.
    fn watch_all(nodes: &[Arc<Node>]) {
        let handles = nodes.to_vec();
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &handles {
                node.poll_once();
            }
        });
        for node in nodes {
            node.set_pump(pump.clone());
        }
    }

    fn a_descriptor_of(
        alias: Option<[u8; crate::torrent::ALIAS_LEN]>,
    ) -> (crate::torrent::TorrentDescriptor, [u8; crate::torrent::SECRET_LEN]) {
        a_descriptor_named(alias, "a published documentary")
    }

    /// The descriptor of a content with a name of its own.
    ///
    /// The name is part of the content id, so two contents that only differ
    /// in their name are two different contents.
    fn a_descriptor_named(
        alias: Option<[u8; crate::torrent::ALIAS_LEN]>,
        name: &str,
    ) -> (crate::torrent::TorrentDescriptor, [u8; crate::torrent::SECRET_LEN]) {
        let secret = [7u8; crate::torrent::SECRET_LEN];
        let descriptor = crate::torrent::TorrentDescriptor::from_bytes(
            name,
            b"the payload that a publisher outside of the engine puts into the network",
            8,
        );
        let descriptor = match alias {
            Some(alias) => descriptor.with_alias(alias),
            None => descriptor,
        };
        (descriptor, secret)
    }

    #[test]
    fn a_publisher_withdraws_its_content_and_another_one_cannot() {
        // The withdrawal is the mirror of the announcement: the envelope
        // proves that the request comes from the publisher of the content,
        // the directory drops the descriptor, releases the alias and hands
        // the withdrawal to the index.  A publisher that never announced the
        // content cannot withdraw it, and neither can one that moves the
        // proof onto another content.
        let keywords = vec!["a documentary".to_string()];
        // Exactly the length of an alias, so that the claim on it is one the
        // directory would accept for any publisher.
        let alias: [u8; crate::torrent::ALIAS_LEN] = *b"a withdrawn public n";
        let network = SimNetwork::new([82u8; 32]);
        let (directory, publisher, client) = build_publishing_trio(&network);
        // The directory hands the index to two shards, like a deployment
        // does: the withdrawal has to reach both of them, and the two have to
        // agree afterwards.
        let left = Arc::new(crate::discovery::ShardHandler::new(Arc::new(
            crate::discovery::ShardDb::default(),
        )));
        let right = Arc::new(crate::discovery::ShardHandler::new(Arc::new(
            crate::discovery::ShardDb::default(),
        )));
        directory.set_index_shards(vec![
            left.clone() as Arc<dyn crate::discovery::PirBackend>,
            right.clone() as Arc<dyn crate::discovery::PirBackend>,
        ]);
        let (descriptor, secret) = a_descriptor_of(Some(alias));
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the directory accepts the descriptor");
        assert_eq!(crate::guard::lock(&directory.directory_descriptors).len(), 1);
        // The lookups are asked through the list of the directory, which is
        // the way a client of the index sees the shards.
        let asked = directory.index_shards();
        let announced = asked[0]
            .content_lookup(&content_id)
            .expect("the shard answers");
        assert!(announced.starts_with(&content_id));
        assert_eq!(
            announced,
            asked[1].content_lookup(&content_id).expect("the shard answers")
        );

        // Another publisher cannot withdraw it: the directory refuses with a
        // reason that names the publisher and not the content.
        let thief = build_node(&network, 97);
        thief.set_directory(directory.identity.info.clone());
        thief.add_node(directory.identity.info.clone());
        directory.add_node(thief.identity.info.clone());
        // Every node of the network is polled by one pump: a request of the
        // stranger travels through relays, and a relay only forwards what
        // somebody polls.
        watch_all(&[
            directory.clone(),
            publisher.clone(),
            client.clone(),
            thief.clone(),
        ]);
        let error = thief
            .withdraw_descriptor(content_id)
            .expect_err("a publisher cannot withdraw a content of another one");
        assert!(
            error.to_string().contains("another publisher"),
            "unexpected error: {error}"
        );
        // The withdrawal of a stranger did not touch the registry, and the
        // client still receives the descriptor.
        assert_eq!(crate::guard::lock(&directory.directory_descriptors).len(), 1);
        assert!(client.fetch_descriptor(content_id).is_ok());

        // The publisher withdraws its own content: the registry, the alias
        // and the lookup are gone, and the client names the withdrawal
        // instead of a missing provider.
        assert!(publisher
            .withdraw_descriptor(content_id)
            .expect("the publisher withdraws its own content"));
        assert!(crate::guard::lock(&directory.directory_descriptors).is_empty());
        assert!(crate::guard::lock(&directory.directory_aliases).is_empty());
        let error = client
            .fetch_descriptor(content_id)
            .expect_err("the descriptor is gone");
        assert!(
            error.to_string().contains("unknown content id"),
            "unexpected error: {error}"
        );
        assert!(crate::guard::lock(&directory.directory_descriptors).is_empty());

        // The withdrawal reached every shard, and every shard answers the
        // lookup with the withdrawal instead of with nothing: a client that
        // holds the link is told what happened.
        for shard in directory.index_shards() {
            let answer = shard
                .content_lookup(&content_id)
                .expect("the shard answers the lookup");
            assert!(
                answer.starts_with(crate::discovery::WITHDRAWN_ANSWER),
                "the index holds the withdrawal of the content"
            );
        }
        // The two shards of the index still commit to the same slots: a
        // withdrawal appends, it does not remove.
        assert_eq!(left.slot_digest(), right.slot_digest());
        assert_eq!(left.slot_count(), 2, "the announcement and the withdrawal");
        // A content that is already gone reports nothing to withdraw: the
        // publication is gone either way, and a second call is not an error.
        assert!(publisher
            .withdraw_descriptor(content_id)
            .expect("a repeated withdrawal answers the directory"));
    }

    #[test]
    fn a_publisher_announces_a_descriptor_and_a_client_fetches_it() {
        // The keywords of an announcement: what a blind search finds the
        // content by.  A test that announces without them is a content that
        // is reachable by its content id only.
        let keywords = vec!["a documentary".to_string()];
        // Item 2.3: a publisher outside of the engine announces a content
        // to the directory, and a client that knows the content id receives
        // the descriptor of it.  The directory hands the blob out without
        // being able to read it: it is sealed to the secret of the magnet.
        let network = SimNetwork::new([81u8; 32]);
        let (directory, publisher, client) = build_publishing_trio(&network);
        let (descriptor, secret) = a_descriptor_of(None);
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the directory accepts the descriptor");
        assert_eq!(content_id, descriptor.info_hash);
        // The directory holds it sealed and can hand it out.
        assert_eq!(crate::guard::lock(&directory.directory_descriptors).len(), 1);
        let (blob, alias) = client
            .fetch_descriptor(content_id)
            .expect("the client receives the descriptor");
        assert!(alias.is_none());
        // The client opens the blob with the secret of the magnet and finds
        // the plan that the publisher announced.
        let opened = crate::torrent::open_descriptor(&secret, &blob)
            .expect("the descriptor opens with the secret of the magnet");
        assert_eq!(opened.info_hash, descriptor.info_hash);
        assert_eq!(opened.chunk_count(), descriptor.chunk_count());
        // A content that the directory does not know is named as such.
        let error = client
            .fetch_descriptor([0xEEu8; crate::torrent::CONTENT_ID_LEN])
            .expect_err("the content is not announced");
        assert!(error.to_string().contains("unknown content id"), "{error}");
    }

    #[test]
    fn a_directory_takes_a_seed_once_and_bounded() {
        // Item 3.1: a client that finished a transfer offers itself to the
        // directory as a further source of the content.  The directory is
        // the one node that decides which offers exist, so its rules are
        // the whole of the admission: an offer for a route nobody
        // published, an offer for a content the directory does not hold, a
        // duplicate and a list that is full.
        let network = SimNetwork::new([86u8; 32]);
        let (directory_node, publisher, client) = build_publishing_trio(&network);
        let (descriptor, secret) = a_descriptor_named(None, "a seeded documentary");
        let keywords = vec!["seeded".to_string()];
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the directory accepts the descriptor");
        // The route of the seed is one that the seed published: the
        // directory knows the routes of the overlay and nothing else.
        let seed_route = client
            .publish_private_route(1)
            .expect("the client publishes a route of its own")
            .route_id;
        client
            .offer_seed(content_id, seed_route)
            .expect("the directory takes the first offer");
        // The offer of a route that nobody published leads a client into a
        // route that does not exist, and it is refused.
        let error = client
            .offer_seed(content_id, [0x5Au8; 32])
            .expect_err("a route that does not exist is refused");
        assert!(error.to_string().contains("unknown route id"), "{error}");
        // A seed of a content that the directory does not hold cannot be
        // used by anybody: there is no plan to hand out with it.
        let error = client
            .offer_seed([0x6Bu8; crate::torrent::CONTENT_ID_LEN], seed_route)
            .expect_err("a content that is not announced is refused");
        assert!(error.to_string().contains("unknown content id"), "{error}");
        // An offer that was made before is not an error and does not grow
        // the list: a client that announces itself again says nothing new.
        client
            .offer_seed(content_id, seed_route)
            .expect("a repeated offer is a no-op");
        assert_eq!(
            crate::guard::lock(&directory_node.directory_seeds)
                .get(&content_id)
                .map(|routes| routes.len()),
            Some(1),
            "the directory holds the seed once"
        );
        // The list of the seeds of a content is bounded.  A node that
        // publishes many routes and offers all of them fills it, and the
        // offer that would leave the bound is refused instead of pushing a
        // seed that is already there out of it.
        let mut offered = 1usize;
        let mut refused = false;
        for _ in 0..MAX_SEEDS_PER_CONTENT + 4 {
            let route = client
                .publish_private_route(1)
                .expect("the client publishes another route")
                .route_id;
            match client.offer_seed(content_id, route) {
                Ok(()) => offered += 1,
                Err(error) => {
                    assert!(
                        error
                            .to_string()
                            .contains("enough seeds of this content"),
                        "the list is refused for its bound: {error}"
                    );
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "the directory refuses an offer beyond its bound");
        assert!(
            offered <= MAX_SEEDS_PER_CONTENT,
            "the directory holds at most the bound: {offered}"
        );
    }

    #[test]
    fn the_sources_of_a_content_name_the_publisher_first() {
        // Item 3.1: the answer of the directory is the list a client works
        // through when a source stops answering.  The route of the
        // announcement comes first - it is the source that the link names -
        // and the seeds follow in the order they offered themselves, once
        // each.
        let network = SimNetwork::new([87u8; 32]);
        let (_directory, publisher, client) = build_publishing_trio(&network);
        let (descriptor, secret) = a_descriptor_named(None, "a listed documentary");
        let keywords = vec!["listed".to_string()];
        let provider_route = publisher
            .publish_private_route(1)
            .expect("the publisher publishes a route")
            .route_id;
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, Some(provider_route))
            .expect("the directory accepts the descriptor");
        let announced = client
            .fetch_announcement(content_id)
            .expect("the client receives the announcement");
        assert_eq!(
            announced.2, provider_route,
            "the announcement carries the route of the publisher"
        );
        // No seed offered itself yet: the answer is the publisher alone.
        assert_eq!(
            client
                .fetch_seeds(content_id)
                .expect("the directory answers the question"),
            vec![provider_route]
        );
        // Two offers, in this order.
        let mut seeds = Vec::new();
        for _ in 0..2 {
            let route = client
                .publish_private_route(1)
                .expect("the client publishes a route")
                .route_id;
            client
                .offer_seed(content_id, route)
                .expect("the directory takes the offer");
            seeds.push(route);
        }
        let routes = client
            .fetch_seeds(content_id)
            .expect("the directory answers the question");
        assert_eq!(
            routes,
            vec![provider_route, seeds[0], seeds[1]],
            "the publisher is named first, the seeds follow in their order"
        );
        // A content that the directory does not hold has no source at all,
        // and a client that asks for one is told so instead of being sent to
        // the route of another content.
        let error = client
            .fetch_seeds([0x7Cu8; crate::torrent::CONTENT_ID_LEN])
            .expect_err("an unknown content has no source");
        assert!(error.to_string().contains("unknown content id"), "{error}");
    }

    #[test]
    fn an_announced_content_is_found_by_its_content_id_and_by_a_search() {
        // The gap that item 2.3 named: an announced descriptor was reachable
        // by a client that already knew the content id, and the index never
        // learned the content.  A publisher outside of the engine announces
        // a content, the directory hands the slot to the shards, and a
        // client that never searched for anything finds it afterwards - by
        // the content id of its magnet link and by a blind search.
        let network = SimNetwork::new([84u8; 32]);
        let (directory, publisher, client) = build_publishing_trio(&network);
        let (descriptor, secret) = a_descriptor_named(None, "the announced documentary");
        // Two shards, because the split PIR needs two independent
        // operators, and the directory writes to both of them.
        let shard_a = Arc::new(crate::discovery::ShardHandler::new(Arc::new(
            crate::discovery::ShardDb::default(),
        )));
        let shard_b = Arc::new(crate::discovery::ShardHandler::new(Arc::new(
            crate::discovery::ShardDb::default(),
        )));
        directory.set_index_shards(vec![
            shard_a.clone() as Arc<dyn crate::discovery::PirBackend>,
            shard_b.clone() as Arc<dyn crate::discovery::PirBackend>,
        ]);
        let keywords = vec![
            "the announced documentary".to_string(),
            "announced".to_string(),
            "documentary".to_string(),
        ];
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the announcement is accepted");
        // The slot is in the index of every shard, and the two shards hold
        // the same index: the directory wrote to them in one order.
        assert_eq!(shard_a.slot_count(), 1);
        assert_eq!(shard_b.slot_count(), 1);
        assert_eq!(shard_a.slot_digest(), shard_b.slot_digest());
        let slot = shard_a
            .db()
            .slot_of_content(&content_id)
            .copied()
            .expect("the index knows the announced content");
        assert_eq!(slot.magnet, content_id);
        assert_eq!(slot.size, descriptor.size);
        assert_eq!(slot.flags, crate::discovery::SLOT_FLAG_ANNOUNCED);
        // A client that never searched for the content resolves it by the
        // content id of its magnet link.
        let discovery = crate::discovery::DiscoveryClient::new(
            crate::discovery::DiscoveryMode::SplitPir,
            vec![
                shard_a.clone() as Arc<dyn crate::discovery::PirBackend>,
                shard_b.clone() as Arc<dyn crate::discovery::PirBackend>,
            ],
            [85u8; 32],
        )
        .expect("the client is built");
        let found = discovery
            .resolve_content(&content_id)
            .expect("the lookup is answered")
            .expect("the content is in the index");
        assert_eq!(found.magnet, content_id);
        // And a client that only knows a word of the title finds it with a
        // blind search: the keywords of the announcement went into the
        // keyword directory as well, which is the part that a slot alone
        // never gave anybody.
        let searched = discovery
            .resolve_keyword("announced")
            .expect("the keyword of the announcement is in the index");
        assert_eq!(searched.magnet, content_id);
        // The directory still holds the plan sealed: what it hands to the
        // index is the slot and not the content.
        let (blob, alias) = client
            .fetch_descriptor(content_id)
            .expect("the descriptor is announced");
        assert!(alias.is_none());
        assert_eq!(
            crate::torrent::open_descriptor(&secret, &blob)
                .expect("the plan opens with the secret of the magnet")
                .info_hash,
            descriptor.info_hash
        );
    }

    #[test]
    fn a_repeated_announcement_moves_no_slot_and_a_second_publisher_cannot_take_one() {
        // The index is a log: a slot is appended and never moved, so a
        // repeated announcement of the same content must not append a
        // second copy and change the position that a client already saw.
        let network = SimNetwork::new([86u8; 32]);
        let (directory, publisher, _) = build_publishing_trio(&network);
        let shard = Arc::new(crate::discovery::ShardHandler::new(Arc::new(
            crate::discovery::ShardDb::default(),
        )));
        directory.set_index_shards(vec![
            shard.clone() as Arc<dyn crate::discovery::PirBackend>
        ]);
        let (descriptor, secret) = a_descriptor_named(None, "the repeated documentary");
        let keywords = vec!["repeated".to_string()];
        let content_id = publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the first announcement is accepted");
        let first = shard.slot_digest();
        publisher
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the second announcement is accepted as well");
        assert_eq!(shard.slot_count(), 1, "the content is one slot");
        assert_eq!(shard.slot_digest(), first, "the index did not move");
        assert!(shard.db().slot_of_content(&content_id).is_some());
    }

    #[test]
    fn a_taken_public_alias_is_refused_and_the_first_content_keeps_its_id() {
        // The keywords of an announcement: what a blind search finds the
        // content by.  A test that announces without them is a content that
        // is reachable by its content id only.
        let keywords = vec!["a documentary".to_string()];
        // Item 2.2: two publishers that claim the same alias.  The second
        // one is refused with a reason, and the content id of the first one
        // does not change when the second one tries.
        let network = SimNetwork::new([82u8; 32]);
        let (directory, first, client) = build_publishing_trio(&network);
        let alias = [0x33u8; crate::torrent::ALIAS_LEN];
        let (descriptor, secret) = a_descriptor_of(Some(alias));
        let first_id = first
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the first claim of the alias is accepted");
        let after_first = crate::guard::lock(&directory.directory_descriptors)
            .get(&first_id)
            .map(|entry| entry.alias);
        assert_eq!(after_first, Some(Some(alias)));

        // A second publisher claims the same alias for another content.
        let second = build_node(&network, 54);
        second.set_directory(directory.identity.info.clone());
        second.add_node(directory.identity.info.clone());
        directory.add_node(second.identity.info.clone());
        watch_all(&[
            directory.clone(),
            first.clone(),
            client.clone(),
            second.clone(),
        ]);
        let (other, other_secret) = a_descriptor_named(Some(alias), "another documentary");
        assert_ne!(other.info_hash, first_id);
        // The client cannot see the claim, so the directory has to refuse:
        // the two contents are different, only the alias is the same.
        assert!(other.claims_alias(&alias));
        let error = second
            .publish_descriptor(&other_secret, &other, &keywords, None)
            .expect_err("the alias is already claimed");
        assert!(
            error.to_string().contains("claimed by another publisher"),
            "unexpected error: {error}"
        );
        // The first content is untouched: same id, same alias, same blob.
        let entry = crate::guard::lock(&directory.directory_descriptors)
            .get(&first_id)
            .cloned()
            .expect("the first content is still announced");
        assert_eq!(entry.alias, Some(alias));
        assert_eq!(entry.content_id, first_id);
        assert_eq!(
            crate::torrent::open_descriptor(&secret, &entry.blob).unwrap().info_hash,
            descriptor.info_hash
        );
        // The second content is not announced at all.
        assert!(crate::guard::lock(&directory.directory_descriptors)
            .get(&other.info_hash)
            .is_none());
    }

    #[test]
    fn a_content_of_another_publisher_cannot_be_taken_over() {
        // The keywords of an announcement: what a blind search finds the
        // content by.  A test that announces without them is a content that
        // is reachable by its content id only.
        let keywords = vec!["a documentary".to_string()];
        // A directory that let a second publisher announce a content id
        // that is already taken would let anybody replace the plan of a
        // content with one of their own.
        let network = SimNetwork::new([83u8; 32]);
        let (directory, first, _) = build_publishing_trio(&network);
        let (descriptor, secret) = a_descriptor_of(None);
        let content_id = first
            .publish_descriptor(&secret, &descriptor, &keywords, None)
            .expect("the first announcement is accepted");

        // The thief does not go through the client helper: it builds the
        // blob itself, so the directory is the only check that is left.
        let thief = publisher_key(55);
        let (other, other_secret) = a_descriptor_named(None, "the documentary of the thief");
        let stolen = RequestPayload::PublishDescriptor {
            content_id,
            alias: None,
            blob: announcement_blob(&directory, &thief, &other_secret, &other),
            size: other.size,
            descriptor_id: crate::torrent::descriptor_id(&other),
            provider_route: [0u8; 32],
            keywords: keywords.clone(),
        };
        let error = directory
            .handle_request(&[0u8; 32], stolen)
            .expect_err("another publisher cannot take the content over");
        assert!(
            error.to_string().contains("another publisher"),
            "unexpected error: {error}"
        );
        // The directory still holds the descriptor of the first publisher.
        let entry = crate::guard::lock(&directory.directory_descriptors)
            .get(&content_id)
            .cloned()
            .expect("the first content is still announced");
        assert_eq!(entry.publisher, first.identity.keys.public());
        assert_eq!(
            crate::torrent::open_descriptor(&secret, &entry.blob)
                .unwrap()
                .info_hash,
            descriptor.info_hash
        );
    }

    #[test]
    fn the_routing_table_of_a_node_is_bounded() {
        // A directory that answers with a huge node list must not be able
        // to exhaust the memory of the client.
        let network = SimNetwork::new([14u8; 32]);
        let node = build_node(&network, 1);
        for index in 0..(MAX_ROUTING_TABLE + 32) {
            let mut public = [0u8; 32];
            public[0] = index as u8;
            public[1] = (index >> 8) as u8;
            node.add_node(NodeInfo {
                node_id: NodeId::from_public_key(&public),
                public_key: public,
                addr: NodeAddr::new("127.0.0.1", (1000 + (index % 1000)) as u16),
            });
        }
        assert_eq!(node.routing_table().len(), MAX_ROUTING_TABLE);
    }

    /// A reply path with a given number of hops.
    fn reply_path(hops: usize) -> Vec<NodeInfo> {
        (0..hops)
            .map(|index| {
                let mut public = [0u8; 32];
                public[0] = index as u8;
                public[1] = (index >> 8) as u8;
                NodeInfo {
                    node_id: NodeId::from_public_key(&public),
                    public_key: public,
                    addr: NodeAddr::new("127.0.0.1", (3000 + (index % 1000)) as u16),
                }
            })
            .collect()
    }

    /// A reply path that starts at a node the receiver knows.
    ///
    /// The first hop of a reply path is the only hop that the receiver
    /// sends a packet to, so it has to be a node of the network.
    fn reply_path_starting_at(first: &NodeInfo, hops: usize) -> Vec<NodeInfo> {
        let mut path = Vec::new();
        if hops == 0 {
            return path;
        }
        path.push(first.clone());
        for index in 1..hops {
            let mut public = [0u8; 32];
            public[0] = index as u8;
            public[1] = (index >> 8) as u8;
            path.push(NodeInfo {
                node_id: NodeId::from_public_key(&public),
                public_key: public,
                addr: NodeAddr::new("127.0.0.1", (3000 + (index % 1000)) as u16),
            });
        }
        path
    }

    /// A transport that keeps the packets that were sent.
    ///
    /// The simulator records the addresses and the sizes of the packets,
    /// not their content: a test that has to look into a packet needs the
    /// bytes themselves.
    #[derive(Clone)]
    struct CapturingNet {
        addr: NodeAddr,
        sent: Arc<Mutex<Vec<(NodeAddr, Vec<u8>)>>>,
    }

    impl CapturingNet {
        /// A transport that sends from the given address.
        fn new(addr: NodeAddr) -> Self {
            CapturingNet {
                addr,
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }

        /// The packets that were sent.
        fn packets(&self) -> Vec<(NodeAddr, Vec<u8>)> {
            crate::guard::lock(&self.sent).clone()
        }
    }

    impl Net for CapturingNet {
        fn my_addr(&self) -> NodeAddr {
            self.addr.clone()
        }

        fn send(&self, to: &NodeAddr, data: &[u8]) {
            crate::guard::lock(&self.sent).push((to.clone(), data.to_vec()));
        }

        fn poll(&self, _timeout: Duration) -> Option<(NodeAddr, Vec<u8>)> {
            None
        }

        fn now_ms(&self) -> u64 {
            0
        }
    }

    /// A node that sends its packets into a capturing transport.
    fn build_capturing_node(seed: u8) -> (Arc<Node>, CapturingNet) {
        let net = CapturingNet::new(NodeAddr::new("127.0.0.1", 41000 + seed as u16));
        let addr = net.my_addr();
        let mut node_seed = [0u8; 32];
        node_seed[0] = seed;
        let node = Node::new(
            Arc::new(net.clone()) as Arc<dyn Net>,
            addr,
            NodeConfig {
                padding: PaddingPolicy::None,
                latency: LatencyPolicy::Immediate,
                safety_hops: 0,
                private_hops: 1,
                request_timeout: Duration::from_secs(2),
                allow_sender_disclosure: true, // capturing test transport
                allow_relaying: true,          // capturing test transport
                allow_answering: true,         // capturing test transport
                cover_frames: 0,               // a capture counts what it sends
                concealed_reply: false,        // the capture watches one path
            },
            node_seed,
        )
        .expect("the node is built");
        (Arc::new(node), net)
    }

    #[test]
    fn sender_disclosure_is_refused_by_default_before_any_packet_or_session() {
        let net = CapturingNet::new(NodeAddr::new("127.0.0.1", 42000));
        let node = Node::new(
            Arc::new(net.clone()) as Arc<dyn Net>,
            net.my_addr(),
            NodeConfig::default(),
            [17u8; 32],
        )
        .expect("the node is built");
        let (destination, _) = build_capturing_node(18);
        node.set_directory(destination.identity.info.clone());
        let pump_called = Arc::new(AtomicBool::new(false));
        let pump_observer = pump_called.clone();
        node.set_pump(Arc::new(move || {
            pump_observer.store(true, Ordering::Relaxed);
        }));
        let hops = vec![RouteHop::from(&destination.identity.info)];
        for version in [0, wire::WIRE_VERSION] {
            let error = node
                .request_version(&hops, RequestPayload::DirectoryPing, Duration::from_millis(1), version)
                .expect_err("a revealing request requires explicit permission");
            assert!(error.to_string().contains("allow_sender_disclosure"));
            assert!(net.packets().is_empty());
            assert!(crate::guard::lock(&node.sessions).is_empty());
            assert!(crate::guard::lock(&node.pending).is_empty());
            assert_eq!(node.stats().messages_sent, 0);
        }
        for result in [
            node.refresh_routing_table().map(|_| ()),
            node.fetch_private_route([1u8; 32]).map(|_| ()),
            node.publish_private_route(1).map(|_| ()),
        ] {
            let error = result.expect_err("directory helpers must respect the same guard");
            assert!(error.to_string().contains("allow_sender_disclosure"));
        }
        assert!(!pump_called.load(Ordering::Relaxed));
        assert!(net.packets().is_empty());
        assert!(node.private_route().is_none());
        assert!(crate::guard::lock(&node.sessions).is_empty());
        assert!(crate::guard::lock(&node.pending).is_empty());
    }

    #[test]
    fn explicit_sender_disclosure_permission_allows_legacy_requests_to_be_sent() {
        let (node, net) = build_capturing_node(19);
        let (destination, _) = build_capturing_node(20);
        let hops = vec![RouteHop::from(&destination.identity.info)];
        // The capturing transport never responds. The opt-in permits a send;
        // it does not promise successful delivery or sender anonymity.
        let _ = node.request(&hops, RequestPayload::DirectoryPing, Duration::ZERO);
        assert!(!net.packets().is_empty(), "opted-in requests must reach the transport");
        assert!(crate::guard::lock(&node.sessions).is_empty());
        assert!(crate::guard::lock(&node.pending).is_empty());
    }

    /// A request of a peer with the given reply path.
    fn request_frame(peer: &Node, reply_path: Vec<NodeInfo>) -> Frame {
        let message = Message::Request {
            session_pub: peer.identity.keys.public(),
            reply_path,
            request_id: 7,
            payload: RequestPayload::NodeList,
            wire_version: 0,
            reply_box: None,
        };
        Frame {
            channel: CONTROL_CHANNEL,
            kind: FrameKind::Control,
            payload: serde_json::to_vec(&message).expect("the message is serialisable"),
        }
    }

    #[test]
    fn a_request_with_an_oversized_reply_path_is_dropped() {
        // The reply path is chosen by the peer on the other side.  The
        // answer is wrapped into one onion layer per hop and every layer
        // copies the whole onion, so an unbounded path is a way to burn the
        // cpu of the node that answers.
        let network = SimNetwork::new([21u8; 32]);
        let node = build_node(&network, 1);
        let peer = build_node(&network, 2);
        node.set_directory(node.identity.info.clone());

        let before = node.stats().packets_sent;
        let frame = request_frame(&peer, reply_path(MAX_REPLY_PATH + 1));
        let error = node
            .handle_frame(&frame)
            .expect_err("the request is malformed");
        assert!(
            error.to_string().contains("reply path"),
            "unexpected error: {error}"
        );
        assert_eq!(
            node.stats().packets_sent,
            before,
            "the node must not answer a request with an oversized reply path"
        );

        // A reply path that is still inside the bounds is answered as
        // usual.  Its first hop is a node that the receiver knows.
        node.add_node(peer.identity.info.clone());
        let frame = request_frame(
            &peer,
            reply_path_starting_at(&peer.identity.info, MAX_REPLY_PATH),
        );
        node.handle_frame(&frame)
            .expect("a reply path inside the bounds is answered");
        assert!(
            node.stats().packets_sent > before,
            "the node has to answer a request with a valid reply path"
        );
    }

    #[test]
    fn a_request_whose_reply_path_starts_at_a_stranger_is_refused() {
        // The first hop of the reply path is the only hop that the receiver
        // sends a packet to, and the peer chooses it.  A hop that is not a
        // node of the network would turn the receiver into a launcher of
        // packets for the peer.
        let network = SimNetwork::new([26u8; 32]);
        let node = build_node(&network, 1);
        let peer = build_node(&network, 2);
        node.set_directory(node.identity.info.clone());
        // The peer is a node of the network, the stranger is not.
        node.add_node(peer.identity.info.clone());

        let before = node.stats().packets_sent;
        let refused_before = node.stats().reply_paths_refused;
        let stranger = NodeInfo {
            node_id: NodeId::from_public_key(&[0xC7u8; 32]),
            public_key: [0xC7u8; 32],
            addr: NodeAddr::new("127.0.0.1", 9),
        };
        let frame = request_frame(&peer, vec![stranger]);
        let error = node
            .handle_frame(&frame)
            .expect_err("the request is refused");
        assert!(
            error.to_string().contains("reply path"),
            "unexpected error: {error}"
        );
        assert_eq!(
            node.stats().packets_sent,
            before,
            "the node must not send a packet to a host that is not a node of the network"
        );
        assert_eq!(
            node.stats().reply_paths_refused,
            refused_before + 1,
            "the refusal has to be counted"
        );

        // A reply path that starts at a node of the network is answered.
        let frame = request_frame(
            &peer,
            reply_path_starting_at(&peer.identity.info, 2),
        );
        node.handle_frame(&frame)
            .expect("a reply path that starts at a known node is answered");
        assert!(
            node.stats().packets_sent > before,
            "the node has to answer a request with a known first hop"
        );
    }

    /// A request of a peer that carries a reply box instead of a path.
    fn request_frame_with_box(peer: &Node, reply_box: ReplyBox) -> Frame {
        let message = Message::Request {
            session_pub: peer.identity.keys.public(),
            reply_path: Vec::new(),
            request_id: 11,
            payload: RequestPayload::NodeList,
            wire_version: wire::WIRE_VERSION,
            reply_box: Some(reply_box),
        };
        Frame {
            channel: CONTROL_CHANNEL,
            kind: FrameKind::Control,
            payload: serde_json::to_vec(&message).expect("the message is serialisable"),
        }
    }

    #[test]
    fn the_answer_of_a_request_with_a_box_names_a_rendezvous_and_not_the_sender() {
        // The regression below shows the revealing way home: the peer that
        // answers reads the identity and the address of the sender, because
        // the reply path of the request ends at it.  A request that carries
        // a reply box has no reply path at all: the answer goes to a relay
        // of the box, and the peer that answers learns a rendezvous instead
        // of the sender.
        let network = SimNetwork::new([28u8; 32]);
        let (server, net) = build_capturing_node(1);
        let first_relay = build_node(&network, 2);
        let second_relay = build_node(&network, 4);
        let client = build_node(&network, 3);
        server.set_directory(server.identity.info.clone());
        // The server knows the relays of the box and nothing else: it does
        // not know the sender.
        server.add_node(first_relay.identity.info.clone());
        server.add_node(second_relay.identity.info.clone());
        // The box names relays of the network and the client names no hop of
        // it: `build_reply_box` leaves the client out of its own box.  The
        // relays are named here explicitly, so that the test shows the
        // header of the letter and not the choice of the routing table.
        let reply_box = ReplyBox {
            relays: vec![
                first_relay.identity.info.clone(),
                second_relay.identity.info.clone(),
            ],
            box_id: [9u8; 32],
            reply_key: crate::crypto::KeyPair::generate()
                .expect("a key")
                .public(),
            expires_in: 60,
        };
        assert!(
            reply_box
                .relays
                .iter()
                .all(|relay| relay.node_id != client.identity.node_id),
            "a box of a client never names the client itself"
        );
        let frame = request_frame_with_box(&client, reply_box.clone());
        server
            .handle_frame(&frame)
            .expect("the request is answered");
        let packets = net.packets();
        assert_eq!(packets.len(), 1, "the peer answers with a single packet");
        // The answer was sent to a relay of the box, and it opens with the
        // key of that relay: the header of the layer names the relay itself,
        // so the letter stops there - it does not travel on to the sender.
        let (relay_info, packet) = reply_box
            .relays
            .iter()
            .find_map(|relay| {
                packets
                    .iter()
                    .find(|(addr, _)| *addr == relay.addr)
                    .map(|(_, packet)| (relay, packet))
            })
            .expect("the letter goes to a relay of the box");
        // The node that keeps the box: the relays of the test network, by
        // id.  The letter names one of them, and its key opens the layer.
        let relay = [&first_relay, &second_relay]
            .into_iter()
            .find(|node| node.identity.node_id == relay_info.node_id)
            .expect("the relay of the box is a node of the test network");
        let (next_addr, next_id, inner) = unwrap_onion(
            &relay.identity.keys.secret_bytes(),
            relay.identity.node_id,
            packet,
        )
        .expect("the layer of the letter opens for the relay");
        assert_eq!(next_id, relay_info.node_id, "the letter stops at the relay");
        assert_eq!(next_addr, relay_info.addr);
        // The relay opens the layer and finds a frame, exactly like an answer
        // of a reply path: the letter is a message of the tunnel like every
        // other, and it travels in the compact format because its body is raw
        // bytes and not text.
        let (frame, _consumed) =
            crate::transport::decode_frame(&inner).expect("the layer carries a frame");
        let letter = crate::wire::decode_request(&frame.payload)
            .expect("the frame carries a letter");
        match letter {
            Message::Letter {
                box_id,
                body,
                expires_in,
            } => {
                assert_eq!(box_id, reply_box.box_id);
                assert!(expires_in <= MAX_BOX_LIFETIME_SECS);
                assert!(body.len() > 32, "the body carries the seal of the peer");
            }
            other => panic!("the relay does not receive a letter: {other:?}"),
        }
        // Nothing that the server sent names the sender.
        assert_ne!(relay_info.node_id, client.identity.node_id);
        assert_ne!(relay_info.addr, client.identity.info.addr);
    }

    #[test]
    fn the_answer_of_a_peer_carries_the_identity_of_the_sender() {
        // The reply path ends at the sender and travels inside the
        // request: the peer that answers reads the identity and the
        // address of the sender, and it writes them into the answer.
        // The relays of the reply path learn who asked, and the peer that
        // answers can link the requests of the same sender together.
        //
        // The safety route hides the sender from the relays of the
        // *request*.  It does not hide it from the peer that answers it,
        // and the README says so.
        let network = SimNetwork::new([27u8; 32]);
        let (server, net) = build_capturing_node(1);
        let relay = build_node(&network, 2);
        let client = build_node(&network, 3);
        server.set_directory(server.identity.info.clone());
        // The server knows the first hop of the reply path and nothing
        // else: it does not know the sender.
        server.add_node(relay.identity.info.clone());

        let frame = request_frame(
            &client,
            vec![
                relay.identity.info.clone(),
                client.identity.info.clone(),
            ],
        );
        server
            .handle_frame(&frame)
            .expect("the request is answered");
        let packets = net.packets();
        assert_eq!(
            packets.len(),
            1,
            "the peer answers with a single packet"
        );
        assert_eq!(
            packets[0].0,
            relay.identity.info.addr,
            "the answer starts at the first hop of the reply path"
        );
        // The first relay opens the layer and reads the header: the
        // header names the sender of the request.
        let (next_addr, next_id, _inner) =
            unwrap_onion(&relay.identity.keys.secret_bytes(), relay.identity.node_id, &packets[0].1)
                .expect("the layer opens for the relay");
        assert_eq!(
            next_id,
            client.identity.node_id,
            "the header of the answer names the sender of the request"
        );
        assert_eq!(
            next_addr,
            client.identity.info.addr,
            "the header of the answer carries the address of the sender"
        );
    }

    #[test]
    fn a_request_without_a_reply_path_is_not_answered() {
        // An empty reply path cannot carry an answer, so the node must not
        // build an onion for it.
        let network = SimNetwork::new([22u8; 32]);
        let node = build_node(&network, 1);
        let peer = build_node(&network, 2);
        let before = node.stats().packets_sent;
        let frame = request_frame(&peer, Vec::new());
        assert!(node.handle_frame(&frame).is_err());
        assert_eq!(node.stats().packets_sent, before);
    }

    #[test]
    fn a_packet_that_cannot_be_understood_is_counted() {
        // A packet that is not for this node, or that is broken, is dropped
        // without an answer.  It is counted as well: a packet that
        // disappears without a trace is a failure nobody can see.
        let network = SimNetwork::new([24u8; 32]);
        let node = build_node(&network, 1);
        let attacker = network.create_node("127.0.0.1");
        let target = node.net.my_addr();
        assert_eq!(node.stats().packets_dropped, 0);

        // A packet of twelve bytes that is not an onion at all.
        attacker.send(&target, &[0u8; 12]);
        assert!(node.poll_once(), "the packet arrives");
        assert_eq!(
            node.stats().packets_dropped,
            1,
            "the packet that was dropped has to be counted"
        );
        assert_eq!(
            node.stats().packets_delivered,
            0,
            "a packet that cannot be understood is not delivered"
        );
    }

    #[test]
    fn the_diagnostics_of_a_node_stay_bounded() {
        // A node that relays a lot of traffic must not collect one entry
        // per packet for the whole lifetime of the process.  The counter
        // stays exact, the list of the sizes is a sample.
        let network = SimNetwork::new([23u8; 32]);
        let node = build_node(&network, 1);
        let total = MAX_EMITTED_FRAME_SIZES + 64;
        {
            let mut stats = crate::guard::lock(&node.stats);
            for size in 0..total {
                stats.record_frame(size);
            }
            assert_eq!(stats.emitted_frame_sizes.len(), MAX_EMITTED_FRAME_SIZES);
            assert_eq!(stats.emitted_frames, total as u64);
            // The most recent frames are the ones that are kept.
            assert_eq!(
                *stats.emitted_frame_sizes.back().expect("the sample is not empty"),
                total - 1
            );
        }
    }

    #[test]
    fn the_registry_of_the_directory_is_bounded() {
        // The registry of the directory grows with every node that joins the
        // network.  Without a bound a directory would empty the memory of
        // the process, and the answer of a node list would grow with it.
        let network = SimNetwork::new([46u8; 32]);
        let node = build_node(&network, 1);
        for index in 0..MAX_DIRECTORY_NODES + 8 {
            let mut public = [0u8; 32];
            public[0] = (index % 251) as u8;
            public[1] = (index / 251) as u8;
            let info = NodeInfo {
                node_id: NodeId::from_public_key(&public),
                public_key: public,
                addr: NodeAddr::new("127.0.0.1", (4000 + (index % 1000)) as u16),
            };
            let accepted = node.register_node(info);
            assert_eq!(
                accepted,
                index < MAX_DIRECTORY_NODES,
                "the node {index} must not be accepted"
            );
        }
        assert_eq!(node.directory_node_count(), MAX_DIRECTORY_NODES);
        // The answer of a node list is bounded by the size of the routing
        // table of the client.
        let response = node
            .handle_request(&[0u8; 32], RequestPayload::NodeList)
            .expect("the node list is answered");
        match response {
            ResponsePayload::Nodes { nodes } => {
                assert_eq!(nodes.len(), MAX_ROUTING_TABLE);
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn serving_copies_are_wiped_on_drop_and_on_partial_batch_error() {
        // Capture the allocation after the actual Drop wipe, before free.
        WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let single = WipeResponse(Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunk { index: 0, data: vec![9; 8] },
        });
        drop(single);
        let batch = WipeResponse(Message::Response {
            request_id: 2,
            payload: ResponsePayload::Chunks { chunks: vec![
                ChunkData { index: 0, data: vec![7; 4] },
                ChunkData { index: 1, data: vec![8; 6] },
            ] },
        });
        // This represents an early error while sending the response.
        fn failed_send(_reply: WipeResponse) -> Result<()> {
            Err(Error::Protocol("test failure".into()))
        }
        assert!(failed_send(batch).is_err());

        // A valid first chunk followed by a bad proof used to drop the first
        // serving copy without wiping it.
        let source = vec![13; 16];
        let bad = [0u8; 32];
        let error = serve_chunk_batch(
            &TEST_SECRET, &TEST_INFO_HASH, 8, &source, 0, &test_proof(0),
            &[ChunkRequest { index: 1, proof: bad }],
        );
        assert!(error.is_err());
        // The caller owns the source and it must not be wiped.
        assert_eq!(source, vec![13; 16]);
        let wiped = WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![8, 4, 6, 8]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn malformed_compact_batches_wipe_partially_decoded_chunks() {
        WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let message = Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunks {
                chunks: vec![
                    ChunkData { index: 0, data: vec![11; 4] },
                    ChunkData { index: 1, data: vec![12; 5] },
                ],
            },
        };
        let encoded = wire::encode(&message).unwrap();
        // The first chunk is already copied when the second is truncated.
        assert!(wire::decode(&encoded[..encoded.len() - 1], 1).is_err());
        // Trailing bytes are rejected after both chunks have been copied.
        let mut trailing = encoded.clone();
        trailing.push(99);
        assert!(wire::decode(&trailing, 1).is_err());
        let wiped = WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![4, 4, 5]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        // Success transfers ownership to the caller without wiping the data.
        match wire::decode(&encoded, 1).unwrap() {
            Message::Response { payload: ResponsePayload::Chunks { chunks }, .. } => {
                assert_eq!(chunks[0].data, vec![11; 4]);
                assert_eq!(chunks[1].data, vec![12; 5]);
            }
            _ => panic!("unexpected response"),
        }
    }

    #[test]
    fn undeliverable_responses_wipe_their_chunks() {
        WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let message = || Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunk { index: 0, data: vec![5; 8] },
        };
        deliver_response(None, message());
        let (sender, receiver) = channel();
        drop(receiver);
        deliver_response(Some(sender), Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunks {
                chunks: vec![
                    ChunkData { index: 0, data: vec![6; 3] },
                    ChunkData { index: 1, data: vec![7; 4] },
                ],
            },
        });
        let wiped = WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![8, 3, 4]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        // Successful delivery transfers ownership without wiping the data.
        WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let (sender, receiver) = channel();
        deliver_response(Some(sender), message());
        match receiver.recv().unwrap().into_message() {
            Message::Response { payload: ResponsePayload::Chunk { data, .. }, .. } => {
                assert_eq!(data, vec![5; 8]);
            }
            _ => panic!("unexpected response"),
        }
        let wiped = WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert!(wiped.is_empty());
    }

    #[test]
    fn queued_responses_are_wiped_if_the_receiver_is_dropped() {
        WIPED_CHUNKS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let (sender, receiver) = channel();
        deliver_response(Some(sender), Message::Response {
            request_id: 1,
            payload: ResponsePayload::Chunks {
                chunks: vec![
                    ChunkData { index: 0, data: vec![42; 3] },
                    ChunkData { index: 1, data: vec![43; 6] },
                ],
            },
        });
        // Sending succeeded, but the requester times out before receiving.
        assert!(WIPED_CHUNKS.with(|watch| watch.borrow().as_ref().unwrap().is_empty()));
        drop(receiver);
        let wiped = WIPED_CHUNKS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![3, 6]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    /// A shard that answers every blind query with a fixed transformation.
    struct EchoShard;

    impl RequestHandler for EchoShard {
        fn handle(
            &self,
            _node: &Node,
            _session_key: &[u8; 32],
            payload: &RequestPayload,
            _budget: usize,
        ) -> Result<ResponsePayload> {
            match payload {
                RequestPayload::BlindQuery { scalars, .. } => Ok(ResponsePayload::BlindAnswer {
                    answer: scalars.iter().map(|scalar| scalar ^ 0xFF).collect(),
                }),
                other => Err(Error::Unsupported(format!("{other:?}"))),
            }
        }
    }

    #[test]
    fn a_blind_query_leaves_no_scalars_or_answers_behind() {
        // The scalars of a blind query name the bucket or the slot of the
        // index when they are combined, and the answer of the shard names
        // it when it is combined with the query.  The copies of the
        // overlay are wiped: the clone inside the envelope of the sender,
        // the payload that was handed over, the parsed copy of the shard
        // and the answer that the shard built.  The answer that the
        // caller receives stays intact.
        let network = SimNetwork::new([73u8; 32]);
        let (client, server) = build_pair(&network);
        server.set_handler(Arc::new(EchoShard));
        let hops = vec![RouteHop::from(&server.identity.info)];
        let scalars = vec![0xA5u8; 24];
        WIPED_MESSAGES.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let response = client
            .request(
                &hops,
                RequestPayload::BlindQuery {
                    kind: 2,
                    scalars: scalars.clone(),
                },
                Duration::from_secs(2),
            )
            .expect("the query is answered");
        match response {
            Message::Response {
                payload: ResponsePayload::BlindAnswer { answer },
                ..
            } => {
                assert_eq!(
                    answer,
                    scalars.iter().map(|scalar| scalar ^ 0xFF).collect::<Vec<_>>()
                );
            }
            other => panic!("unexpected answer: {other:?}"),
        }
        let wiped = WIPED_MESSAGES.with(|watch| watch.borrow_mut().take().unwrap());
        // The clone of the sender, the copy of the shard, the answer of
        // the shard and the payload that was handed over.
        assert_eq!(wiped.len(), 4);
        assert!(wiped.iter().all(|part| part.len() == scalars.len()));
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn a_refused_blind_query_wipes_its_scalars() {
        // A query that announces more scalars than the protocol allows is
        // refused, and the refusal wipes the scalars like every other path
        // that the payload takes through the node.
        let network = SimNetwork::new([74u8; 32]);
        let node = build_node(&network, 1);
        let scalars = vec![0x5Au8; crate::discovery::MAX_BLIND_SCALARS + 1];
        WIPED_MESSAGES.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let error = node
            .handle_request(&[0u8; 32], RequestPayload::BlindQuery { kind: 2, scalars })
            .expect_err("the query is too large");
        assert!(
            error.to_string().contains("at most"),
            "unexpected error: {error}"
        );
        let wiped = WIPED_MESSAGES.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), 1);
        assert_eq!(wiped[0].len(), crate::discovery::MAX_BLIND_SCALARS + 1);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn undeliverable_responses_wipe_blind_answers_and_descriptor_secrets() {
        // The answer of a blind query and the secret of a descriptor are
        // wiped when no requester is waiting: the answer names the slot
        // the client asked for, the secret is the magnet secret itself.
        // The blob of the descriptor is ciphertext and stays untouched.
        WIPED_MESSAGES.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        deliver_response(None, Message::Response {
            request_id: 1,
            payload: ResponsePayload::BlindAnswer { answer: vec![7u8; 11] },
        });
        deliver_response(None, Message::Response {
            request_id: 2,
            payload: ResponsePayload::Descriptor {
                blob: vec![0xCCu8; 9],
                secret: Some([9u8; 20]),
            },
        });
        let wiped = WIPED_MESSAGES.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.iter().map(Vec::len).collect::<Vec<_>>(), vec![11, 20]);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    /// The secret of the content that the test server serves.
    const TEST_SECRET: [u8; crate::torrent::SECRET_LEN] = [5u8; 20];
    /// The content id of the content that the test server serves.
    const TEST_INFO_HASH: [u8; crate::torrent::CONTENT_ID_LEN] = [6u8; 64];
    /// The size of a chunk of the test content.
    const TEST_CHUNK_SIZE: u32 = 32 * 1024;

    /// A server that hands out the chunks of a fixed payload.
    struct ChunkServer {
        data: Vec<u8>,
    }

    impl RequestHandler for ChunkServer {
        fn handle(
            &self,
            _node: &Node,
            _session_key: &[u8; 32],
            payload: &RequestPayload,
            budget: usize,
        ) -> Result<ResponsePayload> {
            match payload {
                RequestPayload::Chunk {
                    index,
                    proof,
                    extra,
                } => serve_chunk_batch_within(
                    &TEST_SECRET,
                    &TEST_INFO_HASH,
                    TEST_CHUNK_SIZE,
                    &self.data,
                    *index,
                    proof,
                    extra,
                    budget,
                ),
                other => Err(Error::Unsupported(format!("{other:?}"))),
            }
        }
    }

    /// The proof of a chunk of the test content.
    fn test_proof(index: u64) -> [u8; 32] {
        crate::torrent::chunk_proof(&TEST_SECRET, &TEST_INFO_HASH, index)
    }

    /// Two nodes that can talk to each other.
    ///
    /// The pump drives the network of both nodes while a request is
    /// pending, exactly like the background worker of a real client.
    fn build_pair(network: &SimNetwork) -> (Arc<Node>, Arc<Node>) {
        build_pair_with(network, test_config(), test_config())
    }

    /// Two nodes that can talk to each other, each with its own
    /// configuration.
    fn build_pair_with(
        network: &SimNetwork,
        client_config: NodeConfig,
        server_config: NodeConfig,
    ) -> (Arc<Node>, Arc<Node>) {
        let client = build_node_with(network, 41, client_config);
        let server = build_node_with(network, 42, server_config);
        // The two nodes know each other: the first hop of the reply path
        // is the only hop that the receiver sends a packet to, and a hop
        // that is not a node of the network is refused.  A client of the
        // overlay is known to the directory and to the other nodes.
        client.add_node(server.identity.info.clone());
        server.add_node(client.identity.info.clone());
        let handles = vec![client.clone(), server.clone()];
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &handles {
                node.poll_once();
            }
        });
        client.set_pump(pump.clone());
        server.set_pump(pump);
        (client, server)
    }

    /// Three nodes: a client with a box, a relay of the box, and a peer.
    ///
    /// The pump drives every node of the group while a request is pending,
    /// so the collection of the box runs while the answer is being written.
    fn build_boxed_trio(network: &SimNetwork) -> (Arc<Node>, Arc<Node>, Arc<Node>) {
        let client_config = NodeConfig {
            concealed_reply: true,
            ..test_config()
        };
        let client = build_node_with(network, 51, client_config);
        let relay = build_node_with(network, 52, test_config());
        let server = build_node_with(network, 53, test_config());
        // Every node knows every other one: the overlay reaches a peer
        // through relays that the directory listed.
        for (node, other) in [
            (&client, &relay),
            (&client, &server),
            (&relay, &client),
            (&relay, &server),
            (&server, &client),
            (&server, &relay),
        ] {
            node.add_node(other.identity.info.clone());
        }
        let handles = vec![client.clone(), relay.clone(), server.clone()];
        let driven = handles.clone();
        let pump: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            for node in &driven {
                node.poll_once();
            }
        });
        for node in &handles {
            node.set_pump(pump.clone());
        }
        (client, relay, server)
    }

    #[test]
    fn a_request_with_a_reply_box_is_answered_and_the_answer_is_collected() {
        // The whole anonymous round trip: the client asks the peer without a
        // reply path, the peer leaves the answer in a relay of the box, and
        // the client collects it.  The answer is the answer of the request -
        // the session of the request opens it - and the peer never saw the
        // identity or the address of the client.
        let network = SimNetwork::new([45u8; 32]);
        let (client, relay, server) = build_boxed_trio(&network);
        server.set_handler(Arc::new(Answering));
        let hops = vec![RouteHop::from(&server.identity.info)];
        let answer = client
            .request(&hops, RequestPayload::DirectoryPing, Duration::from_secs(2))
            .expect("the request is answered through the box");
        assert!(
            matches!(
                answer,
                Message::Response {
                    payload: ResponsePayload::Ok,
                    ..
                }
            ),
            "the answer of the peer arrives at the client: {answer:?}"
        );
        let client_stats = client.stats();
        assert_eq!(client_stats.boxes_deposited, 1, "one box per request");
        assert_eq!(client_stats.boxes_collected, 1, "one letter was collected");
        assert_eq!(server.stats().boxes_answered, 1, "the peer wrote one letter");
        // The relay took the letter and handed it over; it is not the peer
        // and it is not the client.
        assert_eq!(relay.stats().boxes_collected, 0);
        // The box is thrown away with the request: a collected letter leaves
        // nothing behind, and the relay forgets the box.
        assert!(
            crate::guard::lock(&relay.letterbox).is_empty(),
            "the relay handed the letter over and forgot the box"
        );
    }

    #[test]
    fn a_request_over_a_box_survives_the_padding_of_the_engine() {
        // The engine pads every frame and shapes its latency, and a request
        // that carries a box does not fit into a small frame: it travels as
        // a JSON document.  The walk of the engine is reproduced here with
        // the nodes of the test, so that every count of both sides is in the
        // failure and not only the count of the client.
        let network = SimNetwork::new([45u8; 32]);
        let engine_config = NodeConfig {
            padding: PaddingPolicy::Fixed(crate::transport::DEFAULT_FRAME_SIZE),
            latency: LatencyPolicy::MidLatency { rate: 6.0 },
            safety_hops: 1,
            private_hops: 2,
            request_timeout: Duration::from_secs(8),
            allow_sender_disclosure: false,
            allow_relaying: true,
            allow_answering: true,
            cover_frames: 0,
            concealed_reply: true,
        };
        let nodes: Vec<Arc<Node>> = (0..8)
            .map(|index| build_node_with(&network, 100 + index, engine_config.clone()))
            .collect();
        let directory = nodes[0].clone();
        for node in &nodes {
            node.set_directory(directory.identity.info.clone());
            for other in &nodes {
                node.add_node(other.identity.info.clone());
            }
        }
        let client = nodes.last().expect("a client").clone();
        let hops = vec![RouteHop::from(&directory.identity.info)];
        let answer = client.request(
            &hops,
            RequestPayload::NodeList,
            Duration::from_secs(8),
        );
        if let Err(error) = &answer {
            let mut seen = String::new();
            for (index, node) in nodes.iter().enumerate() {
                let stats = node.stats();
                seen.push_str(&format!(
                    "\n  node {index}: sent={} received={} relayed={} dropped={} answered={} deposited={} collected={} undelivered={} last={:?}",
                    stats.packets_sent,
                    stats.packets_received,
                    stats.packets_relayed,
                    stats.packets_dropped,
                    stats.boxes_answered,
                    stats.boxes_deposited,
                    stats.boxes_collected,
                    stats.boxes_undelivered,
                    stats.last_box_failure
                ));
            }
            panic!("the directory did not answer over a box: {error}{seen}");
        }
    }

    #[test]
    fn a_letter_that_is_left_at_a_relay_is_collected_again() {
        // The narrowest walk of the anonymous way home, without the engine
        // and without a content in between: a node leaves a letter at a
        // relay whose box it named, and reads it back by collecting the box.
        // Every failure of the boxed path of the engine shows up here first,
        // with a reason that names the part that broke.
        let network = SimNetwork::new([44u8; 32]);
        let relay = build_node(&network, 51);
        let sender = build_node(&network, 52);
        sender.add_node(relay.identity.info.clone());
        let box_id = [3u8; 32];
        let body = b"the answer of the test".to_vec();
        relay
            .keep_letter(Message::Letter {
                box_id,
                body: body.clone(),
                expires_in: 60,
            })
            .expect("the relay takes the letter");
        let answer = sender.request(
            &[RouteHop::from(&relay.identity.info)],
            RequestPayload::CollectLetter { box_id },
            Duration::from_secs(2),
        );
        match answer {
            Ok(Message::Response {
                payload: ResponsePayload::Letter { body: collected },
                ..
            }) => assert_eq!(collected, body, "the letter comes back unchanged"),
            Ok(other) => panic!("unexpected answer: {other:?}"),
            Err(error) => panic!("the collection of the box failed: {error}"),
        }
    }

    #[test]
    fn a_relay_does_not_keep_more_boxes_than_it_can_hold() {
        // A sender that deposits boxes in a loop must not be able to empty
        // the memory of a relay: the number of the boxes is bounded, and a
        // box that was not collected before the bound is reached is dropped
        // with a count.
        let network = SimNetwork::new([46u8; 32]);
        let relay = build_node(&network, 61);
        let mut dropped = 0;
        for index in 0..(MAX_LETTERBOXES + 8) {
            let mut box_id = [0u8; 32];
            box_id[0] = index as u8;
            box_id[1] = (index >> 8) as u8;
            let letter = Message::Letter {
                box_id,
                body: vec![7u8; 64],
                expires_in: 60,
            };
            relay
                .keep_letter(letter)
                .expect("the relay takes the letter");
            if relay.stats().boxes_dropped > dropped {
                dropped = relay.stats().boxes_dropped;
            }
        }
        assert!(
            dropped >= 8,
            "the relay drops the oldest box when its bound is reached"
        );
        assert_eq!(crate::guard::lock(&relay.letterbox).len(), MAX_LETTERBOXES);
    }

    #[test]
    fn a_letter_that_does_not_fit_into_the_box_of_a_relay_is_refused() {
        // The number of the boxes, their size and the bytes of all of them
        // bound a relay.  A letter that the relay cannot keep is refused
        // with a reason and counted: a peer that believes that its answer
        // arrived would never offer it to the next relay of the box, and
        // the answer of a request would be taken by a relay that is full.
        let network = SimNetwork::new([48u8; 32]);
        let relay = build_node(&network, 71);
        // The number of letters that the budget of the relay allows, at the
        // largest size that a letter may have.
        let room = MAX_LETTERBOX_BYTES / MAX_LETTER_BYTES;
        assert!(room > 0, "a relay has to hold at least one letter");
        assert!(
            room < MAX_LETTERBOXES,
            "the bytes of the letters, and not only their number, are the bound this test shows"
        );
        for index in 0..room {
            let mut box_id = [0u8; 32];
            box_id[0] = index as u8;
            let letter = Message::Letter {
                box_id,
                body: vec![9u8; MAX_LETTER_BYTES],
                expires_in: 60,
            };
            relay
                .keep_letter(letter)
                .expect("the relay takes a letter that fits");
        }
        let before = relay.stats().boxes_dropped;
        let mut box_id = [0u8; 32];
        box_id[0] = 0xAA;
        let error = relay
            .keep_letter(Message::Letter {
                box_id,
                body: vec![9u8; MAX_LETTER_BYTES],
                expires_in: 60,
            })
            .expect_err("the relay refuses a letter that does not fit");
        assert!(
            error.to_string().contains("no room"),
            "the refusal names the reason: {error}"
        );
        assert_eq!(
            relay.stats().boxes_dropped,
            before + 1,
            "the refused letter is counted"
        );
        // The letters that were already there are untouched: a letter that
        // cannot be kept does not push the answers of the other peers out.
        assert_eq!(crate::guard::lock(&relay.letterbox).len(), room);
    }

    #[test]
    fn a_box_with_a_reply_path_is_refused() {
        // The two ways home are exclusive: a request that carries both would
        // hand the same answer to two places, and the box would be a decoy
        // for the peer that reads the reply path.
        let network = SimNetwork::new([47u8; 32]);
        let node = build_node(&network, 1);
        let peer = build_node(&network, 2);
        node.set_directory(node.identity.info.clone());
        node.add_node(peer.identity.info.clone());
        // The box of the test names the node that receives the request: the
        // request is refused before the relays are looked at, so a box of a
        // single hop is enough to show the refusal.
        let reply_box = ReplyBox {
            relays: vec![node.identity.info.clone()],
            box_id: [4u8; 32],
            reply_key: crate::crypto::KeyPair::generate()
                .expect("a key")
                .public(),
            expires_in: 60,
        };
        let message = Message::Request {
            session_pub: peer.identity.keys.public(),
            reply_path: vec![peer.identity.info.clone()],
            request_id: 12,
            payload: RequestPayload::NodeList,
            wire_version: wire::WIRE_VERSION,
            reply_box: Some(reply_box),
        };
        let frame = Frame {
            channel: CONTROL_CHANNEL,
            kind: FrameKind::Control,
            payload: serde_json::to_vec(&message).expect("the message is serialisable"),
        };
        let before = node.stats().packets_sent;
        let error = node
            .handle_frame(&frame)
            .expect_err("a request with both ways home is malformed");
        assert!(
            error.to_string().contains("reply path and a reply box"),
            "unexpected error: {error}"
        );
        assert_eq!(node.stats().packets_sent, before);
    }

    /// A handler that answers every request with a single frame.
    ///
    /// The test counts messages, not bytes: an answer of one short
    /// acknowledgement is one frame, so the number of the frames of a
    /// session is the number of the messages plus the cover.
    struct Answering;

    impl RequestHandler for Answering {
        fn handle(
            &self,
            _node: &Node,
            _session_key: &[u8; 32],
            _payload: &RequestPayload,
            _budget: usize,
        ) -> Result<ResponsePayload> {
            Ok(ResponsePayload::Ok)
        }
    }

    /// A provider of a test: it answers every chunk request with a chunk.
    ///
    /// The payload is the one of a real answer, so the answer is a message
    /// of the size that a chunk has - the count of the frames of the session
    /// of the provider follows the size of the answer.
    struct Serving {
        chunk: Vec<u8>,
    }

    impl RequestHandler for Serving {
        fn handle(
            &self,
            _node: &Node,
            _session_key: &[u8; 32],
            payload: &RequestPayload,
            _budget: usize,
        ) -> Result<ResponsePayload> {
            match payload {
                RequestPayload::Chunk { index, .. } => Ok(ResponsePayload::Chunk {
                    index: *index,
                    data: self.chunk.clone(),
                }),
                _ => Ok(ResponsePayload::Ok),
            }
        }
    }

    /// One session of `messages` round trips over a fresh pair of nodes.
    ///
    /// Every request is one message and one frame, and its answer is
    /// another one.  The session is closed by the client, which fills it up
    /// to the level of its own; the count that is returned is the one of
    /// both nodes, together with the cover frames the client sent.
    fn frames_of_a_session(messages: u64, cover_frames: usize) -> (u64, u64) {
        let network = SimNetwork::new([44u8; 32]);
        let config = NodeConfig {
            cover_frames,
            ..test_config()
        };
        let (client, server) = build_pair_with(&network, config.clone(), config);
        server.set_handler(Arc::new(Answering));
        let hops = vec![RouteHop::from(&server.identity.info)];
        for _ in 0..messages {
            client
                .request(&hops, RequestPayload::DirectoryPing, Duration::from_secs(2))
                .expect("the request is answered");
        }
        // The end of the session: the rest of it is cover traffic.
        client.close_session(&hops).expect("the session is closed");
        let client_stats = client.stats();
        let server_stats = server.stats();
        assert_eq!(client_stats.messages_sent, messages);
        let frames = client_stats.emitted_frames + server_stats.emitted_frames;
        let cover = client_stats.cover_frames_sent;
        (frames, cover)
    }

    #[test]
    fn the_number_of_the_packets_of_a_session_does_not_describe_the_transfer() {
        // Item 2.4: the frames are padded, but a session that is counted by
        // its frames still said how many chunks a transfer has.  A client
        // fills its session up to a level of its own, and the count of the
        // frames of a session is that level instead of the number of the
        // messages: two transfers that fit into one session are the same
        // count on the wire, whatever the content behind them is.
        let session = 8;
        let (one_frames, one_cover) = frames_of_a_session(1, session);
        let (three_frames, three_cover) = frames_of_a_session(3, session);
        // The frames of the two transfers are the same, and the difference
        // between them is carried by the cover frames: the count of the
        // session is the level of the client, not the number of its
        // messages.
        assert_eq!(
            one_frames,
            session as u64 + 1,
            "the client fills its half of the session, the answer is one frame"
        );
        // The two transfers differ by two messages, and that is exactly the
        // difference of the cover: one of them hides two more messages than
        // the other one.
        assert_eq!(three_frames, one_frames + 2);
        assert_eq!(
            one_cover,
            three_cover + 2,
            "the two messages that one transfer has less are two more cover frames"
        );
        // A transfer that is twice as big as the session still lands on the
        // grid of the session, and it needs cover frames as well.
        let (wide_frames, wide_cover) = frames_of_a_session(13, session);
        assert_eq!(wide_frames, 2 * session as u64 + 13);
        assert!(wide_cover > 0, "the second session is filled as well");

        // Without the setting nothing changes: the count follows the number
        // of the messages, and no cover frame is sent.
        let (bare_one, bare_cover) = frames_of_a_session(1, 0);
        let (bare_three, _) = frames_of_a_session(3, 0);
        assert_eq!(bare_cover, 0, "the default sends no cover traffic");
        assert_eq!(bare_one, 2, "a request and its answer, and nothing else");
        assert_eq!(bare_three, 6);
    }

    /// One round of chunk requests over a fresh pair of nodes.
    ///
    /// The client asks for `chunks` chunks in one round - that is one
    /// session of its cover traffic - and the provider answers every one of
    /// them.  What is returned is the count of the frames of the client and
    /// the cover frames of the client.
    fn frames_of_a_chunk_round(
        chunks: u64,
        cover_frames: usize,
        payload: RequestPayload,
    ) -> (u64, u64) {
        let network = SimNetwork::new([46u8; 32]);
        let config = NodeConfig {
            cover_frames,
            ..test_config()
        };
        let (client, server) = build_pair_with(&network, config.clone(), config);
        server.set_handler(Arc::new(Serving {
            chunk: vec![7u8; 16],
        }));
        let hops = vec![RouteHop::from(&server.identity.info)];
        // The client opens the session of the round the way the engine does:
        // before the first frame of the round, never after a single message.
        client.begin_session();
        for _ in 0..chunks {
            client
                .request(&hops, payload.clone(), Duration::from_secs(2))
                .expect("the request is answered");
        }
        client.close_session(&hops).expect("the session is closed");
        let client_stats = client.stats();
        assert_eq!(client_stats.messages_sent, chunks);
        (
            client_stats.emitted_frames,
            client_stats.cover_frames_sent,
        )
    }

    #[test]
    fn a_round_of_chunks_is_one_session_of_cover_traffic() {
        // Item 2.4, the half that the engine was missing: the node could fill
        // a session, but a round of two chunks and a round of four chunks were
        // different counts on the wire.
        //
        // A round of the engine asks for a batch, and a batch is at most
        // `MAX_CHUNK_BATCH` chunks.  With a session of that width every round
        // of the engine lands on the same count, and the difference is carried
        // by cover frames.  Without the setting the count follows the round,
        // which is what the client did before.
        let request = |index: u64| RequestPayload::Chunk {
            index,
            proof: [0u8; 32],
            extra: Vec::new(),
        };
        let session = MAX_CHUNK_BATCH;
        let (bare_one, _) = frames_of_a_chunk_round(1, 0, request(0));
        let (bare_two, _) = frames_of_a_chunk_round(2, 0, request(0));
        assert_eq!(
            bare_two,
            bare_one * 2,
            "without cover the count follows the round"
        );

        let (one, one_cover) = frames_of_a_chunk_round(1, session, request(0));
        let (two, two_cover) = frames_of_a_chunk_round(2, session, request(0));
        assert_eq!(
            one, two,
            "two rounds of a different size are the same count on the wire"
        );
        assert_eq!(
            one,
            session as u64,
            "the round lands on the grid of the session"
        );
        assert!(
            one_cover > two_cover,
            "the smaller round hides the difference in cover frames"
        );
        assert_eq!(
            one_cover - two_cover,
            1,
            "the one message that the smaller round has less is one cover frame"
        );
    }

    #[test]
    fn a_cover_frame_is_dropped_by_the_peer_and_opens_no_session() {
        // A cover frame has no message, so the peer must not answer it, and
        // it must not leave a buffer behind that a later frame completes.
        let network = SimNetwork::new([45u8; 32]);
        let (client, server) = build_pair(&network);
        let hops: Vec<RouteHop> = vec![RouteHop::from(&server.identity.info)];
        let before = server.stats();
        client.send_cover_frame(&hops).expect("the cover frame is sent");
        for _ in 0..8 {
            client.poll_once();
            server.poll_once();
        }
        let after = server.stats();
        assert_eq!(after.cover_frames_received, before.cover_frames_received + 1);
        assert_eq!(after.packets_delivered, before.packets_delivered + 1);
        assert_eq!(
            after.packets_sent, before.packets_sent,
            "a cover frame is not answered"
        );
        assert_eq!(after.packets_dropped, before.packets_dropped);
        assert_eq!(
            crate::guard::lock(&server.mux).pending_messages(),
            0,
            "a cover frame opens no reassembly buffer"
        );
    }

    #[test]
    fn a_batch_of_chunks_is_answered_in_one_message() {
        // The chunks of a batch travel in a single answer: the number of
        // messages - and with it the number of delays of the mid latency
        // shaping - does not grow with the number of chunks.
        let network = SimNetwork::new([43u8; 32]);
        let (client, server) = build_pair(&network);
        let data: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        server.set_handler(Arc::new(ChunkServer { data: data.clone() }));
        let hops = vec![RouteHop::from(&server.identity.info)];

        let response = client
            .request(
                &hops,
                RequestPayload::Chunk {
                    index: 0,
                    proof: test_proof(0),
                    extra: vec![
                        ChunkRequest {
                            index: 1,
                            proof: test_proof(1),
                        },
                        ChunkRequest {
                            index: 2,
                            proof: test_proof(2),
                        },
                    ],
                },
                Duration::from_secs(2),
            )
            .expect("the batch is answered");
        match response {
            Message::Response {
                payload: ResponsePayload::Chunks { chunks },
                ..
            } => {
                assert_eq!(chunks.len(), 3, "the whole batch has to be answered");
                assert_eq!(chunks[0].index, 0);
                assert_eq!(chunks[1].index, 1);
                assert_eq!(chunks[2].index, 2);
                assert_eq!(chunks[0].data, data[0..32 * 1024].to_vec());
                assert_eq!(chunks[2].data, data[64 * 1024..96 * 1024].to_vec());
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn a_batch_with_a_wrong_proof_is_refused() {
        // Every chunk of a batch carries its own proof.  A peer that does
        // not know the secret must not get any chunk of the batch.
        let network = SimNetwork::new([44u8; 32]);
        let (client, server) = build_pair(&network);
        let data: Vec<u8> = (0..96 * 1024u32).map(|i| (i % 251) as u8).collect();
        server.set_handler(Arc::new(ChunkServer { data }));
        let hops = vec![RouteHop::from(&server.identity.info)];

        let response = client
            .request(
                &hops,
                RequestPayload::Chunk {
                    index: 0,
                    proof: test_proof(0),
                    extra: vec![ChunkRequest {
                        index: 1,
                        proof: [0u8; 32],
                    }],
                },
                Duration::from_secs(2),
            )
            .expect("the request is answered");
        match response {
            Message::Error { message, .. } => assert!(
                message.contains("does not prove"),
                "unexpected message: {message}"
            ),
            other => panic!("the batch must be refused: {other:?}"),
        }
    }

    #[test]
    fn a_batch_that_is_too_large_is_refused() {
        // The batch is bounded, so a request cannot make the provider build
        // an endless answer.
        let data: Vec<u8> = vec![0u8; 1024];
        let extra: Vec<ChunkRequest> = (0..MAX_CHUNK_BATCH)
            .map(|offset| ChunkRequest {
                index: offset as u64 + 1,
                proof: test_proof(offset as u64 + 1),
            })
            .collect();
        let error = serve_chunk_batch(
            &TEST_SECRET,
            &TEST_INFO_HASH,
            TEST_CHUNK_SIZE,
            &data,
            0,
            &test_proof(0),
            &extra,
        )
        .expect_err("the batch is too large");
        assert!(
            error.to_string().contains("at most"),
            "unexpected error: {error}"
        );
    }

    /// Send a raw request to a peer and measure the traffic it caused.
    fn measure(
        network: &SimNetwork,
        client: &Node,
        server: &Node,
        wire_version: u8,
        payload: RequestPayload,
    ) -> usize {
        // The server has to know the client: the first hop of the reply
        // path is the only hop that the server sends a packet to, and a hop
        // that is not a node of the network is refused.
        server.add_node(client.identity.info.clone());
        let message = Message::Request {
            session_pub: client.identity.keys.public(),
            reply_path: vec![client.identity.info.clone()],
            request_id: 0x1234,
            payload,
            wire_version,
            reply_box: None,
        };
        let bytes = serde_json::to_vec(&message).expect("the message is serialisable");
        let mut mux = Mux::new();
        let frames = mux
            .encode_frames(CONTROL_CHANNEL, FrameKind::Control, &bytes, None)
            .expect("the frames are built");
        let hops = vec![RouteHop::from(&server.identity.info)];
        network.clear_log();
        for frame in &frames {
            let onion = wrap_onion(&hops, frame).expect("the onion is built");
            client.net.send(&hops[0].addr, &onion);
        }
        for _ in 0..64 {
            client.poll_once();
            server.poll_once();
        }
        network.log().iter().map(|record| record.size).sum()
    }

    #[test]
    fn the_two_generations_of_the_protocol_talk_to_each_other() {
        // A client of the first protocol version announces the wire version
        // zero and has to receive the JSON document that it understands.
        // A client of the second version announces the compact format and
        // has to receive the compact answer.  Both have to receive the
        // chunk itself.
        let network = SimNetwork::new([47u8; 32]);
        let (client, server) = build_pair(&network);
        let data: Vec<u8> = (0..32 * 1024u32).map(|i| (i % 251) as u8).collect();
        server.set_handler(Arc::new(ChunkServer { data: data.clone() }));
        let hops = vec![RouteHop::from(&server.identity.info)];
        let request = || RequestPayload::Chunk {
            index: 0,
            proof: test_proof(0),
            extra: Vec::new(),
        };

        let legacy = client
            .request_version(&hops, request(), Duration::from_secs(2), 0)
            .expect("the request of the first version is answered");
        assert_eq!(server.stats().answers_legacy, 1);
        assert_eq!(server.stats().answers_compact, 0);
        match legacy {
            Message::Response {
                payload: ResponsePayload::Chunk { index, data: decoded },
                ..
            } => {
                assert_eq!(index, 0);
                assert_eq!(decoded, data);
            }
            other => panic!("unexpected answer: {other:?}"),
        }

        let compact = client
            .request_version(
                &hops,
                request(),
                Duration::from_secs(2),
                wire::WIRE_VERSION,
            )
            .expect("the request of the second version is answered");
        assert_eq!(server.stats().answers_compact, 1);
        assert_eq!(server.stats().answers_legacy, 1);
        match compact {
            Message::Response {
                payload: ResponsePayload::Chunk { index, data: decoded },
                ..
            } => {
                assert_eq!(index, 0);
                assert_eq!(decoded, data);
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn an_answer_that_the_compact_format_does_not_know_falls_back_to_json() {
        // The compact format carries the bulk data.  An answer that it does
        // not know - the list of the nodes of the directory, for example -
        // is written as the JSON document of the first protocol version.
        // The receiver detects the format by the first byte of the answer,
        // so the peer that asked for it still gets its answer.
        let network = SimNetwork::new([48u8; 32]);
        let (client, server) = build_pair(&network);
        server.set_directory(server.identity.info.clone());
        server.register_node(server.identity.info.clone());
        let hops = vec![RouteHop::from(&server.identity.info)];

        let response = client
            .request_version(
                &hops,
                RequestPayload::NodeList,
                Duration::from_secs(2),
                wire::WIRE_VERSION,
            )
            .expect("the node list is answered");
        assert_eq!(server.stats().answers_legacy, 1);
        assert_eq!(server.stats().answers_compact, 0);
        match response {
            Message::Response {
                payload: ResponsePayload::Nodes { nodes },
                ..
            } => {
                assert!(
                    !nodes.is_empty(),
                    "the directory has to answer with its nodes"
                );
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn the_compact_format_is_negotiated() {
        // The answer of the first protocol version is a JSON document: a
        // chunk of 32 KiB becomes 181 KiB of text.  The compact format
        // carries the bytes as they are, and a peer that announces it gets
        // the cheap answer.
        let network = SimNetwork::new([45u8; 32]);
        let (client, server) = build_pair(&network);
        let data: Vec<u8> = (0..32 * 1024u32).map(|i| (i % 251) as u8).collect();
        server.set_handler(Arc::new(ChunkServer { data }));

        let request = || RequestPayload::Chunk {
            index: 0,
            proof: test_proof(0),
            extra: Vec::new(),
        };
        let legacy = measure(&network, &client, &server, 0, request());
        let compact = measure(&network, &client, &server, wire::WIRE_VERSION, request());
        assert!(
            compact * 2 < legacy,
            "the compact answer ({compact} bytes) has to be much cheaper than the JSON answer ({legacy} bytes)"
        );
        assert!(
            compact < 64 * 1024,
            "the answer of a chunk of 32 KiB must not cost {compact} bytes"
        );
    }

    #[test]
    fn relaying_is_refused_by_default_before_the_routing_table_is_consulted() {
        // A node that never opted in must not forward traffic for others:
        // the previous and the next hop would observe that it participates,
        // and an observer of both sides could correlate the traffic.  The
        // layer is dropped silently and counted, even though the next hop is
        // a node of the routing table.
        let network = SimNetwork::new([63u8; 32]);
        let handle = network.create_node("127.0.0.1");
        let addr = handle.my_addr();
        let relay = Arc::new(
            Node::new(Arc::new(handle) as Arc<dyn Net>, addr, NodeConfig::default(), [23u8; 32])
                .expect("the node is built"),
        );
        let next = build_node(&network, 2);
        relay.add_node(next.identity.info.clone());
        let hop = RouteHop::from(&relay.identity.info);
        let mut inner = crate::transport::ONION_MAGIC.to_vec();
        inner.extend_from_slice(&[0u8; 64]);
        let layer = crate::transport::wrap_layer(
            &hop,
            &next.identity.info.addr,
            next.identity.node_id,
            &inner,
        )
        .expect("the layer is built");

        let dropped_before = relay.stats().packets_dropped;
        let sent_before = relay.stats().packets_sent;
        relay.net.send(&relay.identity.info.addr, &layer);
        for _ in 0..16 {
            relay.poll_once();
        }
        let stats = relay.stats();
        assert_eq!(stats.relays_refused, 1, "the refusal has to be counted");
        assert_eq!(stats.packets_relayed, 0, "nothing may be relayed");
        assert_eq!(stats.packets_dropped, dropped_before, "a policy refusal is not a malformed packet");
        assert_eq!(stats.packets_sent, sent_before, "the refusal must not emit a packet");
        let delivered = network
            .log()
            .iter()
            .filter(|record| record.to == next.identity.info.addr)
            .count();
        assert_eq!(delivered, 0, "nothing reaches the next hop");
    }

    #[test]
    fn answering_is_refused_by_default_before_the_reply_path_is_looked_at() {
        // A node that never opted in must not answer requests: an answer
        // reveals that the node is alive and participates, the work is
        // spent on the request of the peer, and the answer travels over a
        // reply path the requester chose.  The request is dropped silently
        // and counted, whatever its reply path looks like.
        let network = SimNetwork::new([67u8; 32]);
        let handle = network.create_node("127.0.0.1");
        let addr = handle.my_addr();
        let node = Arc::new(
            Node::new(Arc::new(handle) as Arc<dyn Net>, addr, NodeConfig::default(), [29u8; 32])
                .expect("the node is built"),
        );
        let peer = build_node(&network, 2);
        node.add_node(peer.identity.info.clone());

        let sent_before = node.stats().packets_sent;
        let dropped_before = node.stats().packets_dropped;
        // A well formed request whose reply path starts at a known node, and
        // a request with an absurd reply path, are refused the same way: the
        // policy is checked before the path.
        let known_path = request_frame(&peer, reply_path_starting_at(&peer.identity.info, 2));
        let absurd_path = request_frame(&peer, reply_path(MAX_REPLY_PATH + 1));
        for frame in [known_path, absurd_path] {
            node.handle_frame(&frame)
                .expect("a refused request is dropped silently, without an error");
        }
        let stats = node.stats();
        assert_eq!(stats.answers_refused, 2, "both refusals have to be counted");
        assert_eq!(stats.reply_paths_refused, 0, "the reply path is never looked at");
        assert_eq!(stats.packets_sent, sent_before, "the refusal must not emit a packet");
        assert_eq!(
            stats.packets_dropped, dropped_before,
            "a policy refusal is not a malformed packet"
        );
    }

    #[test]
    fn an_outbound_request_leaves_no_cleartext_behind() {
        // The cleartext of a request lives in the serialized message and in
        // every padded frame that is made of it.  Every one of these
        // buffers is wiped as soon as its onion exists.  The request times
        // out because the capturing transport never answers: the wiping
        // must not depend on an answer.
        let (node, net) = build_capturing_node(21);
        let (destination, _) = build_capturing_node(22);
        let hops = vec![RouteHop::from(&destination.identity.info)];
        WIPED_OUTBOUND.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let _ = node.request(&hops, RequestPayload::DirectoryPing, Duration::ZERO);
        assert!(!net.packets().is_empty(), "the request reached the transport");
        let wiped = WIPED_OUTBOUND.with(|watch| watch.borrow_mut().take().unwrap());
        // Three attempts, one padded frame and one serialized message each.
        assert_eq!(wiped.len(), 6, "every attempt wipes its padded frame and its message");
        assert!(
            wiped.iter().flatten().all(|byte| *byte == 0),
            "the wipe really zeroes the buffers"
        );
    }

    #[test]
    fn a_request_round_trip_leaves_no_key_material_behind() {
        // A round trip derives key material on both sides: the session of
        // the requester, the layer keys of the onions, the session of the
        // answer and the ciphers that work with them.  Every one of these
        // values is wiped as soon as the value derived from it exists -
        // the sessions table keeps its own copy and wipes it when the
        // entry is removed.
        let network = SimNetwork::new([71u8; 32]);
        let (client, server) = build_pair(&network);
        let hops = vec![RouteHop::from(&server.identity.info)];
        crate::crypto::WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let response = client
            .request(&hops, RequestPayload::DirectoryPing, Duration::from_secs(2))
            .expect("the request is answered");
        assert!(matches!(
            response,
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            }
        ));
        let wiped = crate::crypto::WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        // Requester: seed and secret of the session pair, the shared
        // secret, the local session key, and for the request onion the
        // seed and the secret of the ephemeral pair, the shared secret,
        // the layer key and the copy inside the cipher (9).  Server: the
        // pair of the local secret, the shared secret, the layer key and
        // the cipher of the request layer (4), then the shared secret of
        // the answer session, the session cipher, for the answer onion
        // the seed and the secret of the ephemeral pair, the shared
        // secret, the layer key and its cipher, and the local session
        // key (8).  Requester again: the pair of the local secret, the
        // shared secret, the layer key and the cipher of the answer
        // layer (4), the session cipher and the copy of the session
        // key (2).
        assert_eq!(wiped.len(), 9 + 4 + 8 + 4 + 2, "every derived key is wiped exactly once");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        // The sessions table gave its entry back when the answer arrived.
        assert!(crate::guard::lock(&client.sessions).is_empty());
    }

    #[test]
    fn an_answered_request_forgets_who_asked() {
        // The reply path of a request ends at the node that asked: its
        // last hop names the sender.  The path is wiped on every copy that
        // the two nodes hold - the clone inside the envelope of the sender,
        // the parsed path of the node that answered, and the route hops it
        // built from the path to send the answer.  The caller still gets
        // its answer.
        let network = SimNetwork::new([75u8; 32]);
        let (client, server) = build_pair(&network);
        // Only the server is known: the single private hop of the reply
        // path is exactly one path ending at the client.
        let hops = vec![RouteHop::from(&server.identity.info)];
        WIPED_REPLY_PATHS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let response = client
            .request(&hops, RequestPayload::DirectoryPing, Duration::from_secs(2))
            .expect("the request is answered");
        assert!(matches!(
            response,
            Message::Response {
                payload: ResponsePayload::Ok,
                ..
            }
        ));
        let wiped = WIPED_REPLY_PATHS.with(|watch| watch.borrow_mut().take().unwrap());
        // One attempt suffices: the sender wipes the path of its envelope,
        // the answering node the parsed path and the hops of its answer.
        assert_eq!(wiped.len(), 1 + 1 + 1, "every copy of the path is wiped");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        assert_eq!(server.stats().answers_refused, 0);
    }

    #[test]
    fn a_refused_request_forgets_who_asked() {
        // A node that refuses to answer drops the request, and it forgets
        // who asked as well: the parsed reply path is wiped on every
        // refusal, just like on the path that answers.
        let network = SimNetwork::new([76u8; 32]);
        let mut refusing = test_config();
        refusing.allow_answering = false;
        let (client, server) = build_pair_with(&network, test_config(), refusing);
        let hops = vec![RouteHop::from(&server.identity.info)];
        WIPED_REPLY_PATHS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        client
            .request(&hops, RequestPayload::DirectoryPing, Duration::from_millis(300))
            .expect_err("the node refuses to answer");
        let wiped = WIPED_REPLY_PATHS.with(|watch| watch.borrow_mut().take().unwrap());
        // Every attempt of the sender wipes its envelope path, and every
        // attempt is refused with the parsed path wiped: three attempts.
        assert_eq!(wiped.len(), 3 + 3, "every copy of the path is wiped");
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
        assert_eq!(
            server.stats().answers_refused,
            3,
            "every attempt of the sender is refused"
        );
    }

    #[test]
    fn an_unresolvable_reply_path_is_wiped_before_the_refusal() {
        // A reply path whose first hop is not in the routing table is
        // refused, and the refusal wipes the path: the node does not keep
        // the description of a peer that named an unknown neighbour.
        let network = SimNetwork::new([77u8; 32]);
        let node = build_node(&network, 1);
        let unknown = build_node(&network, 2);
        let path = vec![NodeInfo {
            node_id: unknown.identity.node_id,
            public_key: unknown.identity.info.public_key,
            addr: unknown.identity.info.addr.clone(),
        }];
        WIPED_REPLY_PATHS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let error = node
            .resolve_reply_path(path)
            .expect_err("the hop is unknown");
        assert!(error.to_string().contains("not a node of the network"));
        let wiped = WIPED_REPLY_PATHS.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(wiped.len(), 1);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn an_inbound_request_leaves_no_cleartext_behind() {
        // The cleartext of an inbound request travels through three owned
        // buffers: the payload of the unwrapped onion layer, the payload of
        // the decoded frame and the reassembled message.  All three are
        // wiped as soon as the decoding is done with them.  The observer
        // sees the allocations after the wipe and before the free.
        let network = SimNetwork::new([69u8; 32]);
        let node = build_node(&network, 1);
        let peer = build_node(&network, 2);
        node.add_node(peer.identity.info.clone());
        let frame = request_frame(&peer, reply_path_starting_at(&peer.identity.info, 2));
        let encoded = crate::transport::encode_frame(&frame, None).expect("the frame is encoded");
        let hop = RouteHop::from(&node.identity.info);
        let layer = crate::transport::wrap_layer(
            &hop,
            &node.identity.info.addr,
            node.identity.node_id,
            &encoded,
        )
        .expect("the layer is built");

        WIPED_INBOUND.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        node.net.send(&node.identity.info.addr, &layer);
        for _ in 0..16 {
            node.poll_once();
        }
        let wiped = WIPED_INBOUND.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(
            wiped.len(),
            3,
            "the layer payload, the frame payload and the message are wiped"
        );
        assert!(
            wiped.iter().flatten().all(|byte| *byte == 0),
            "the wipe really zeroes the buffers"
        );
        // The wiping must not break the protocol: the node answered.
        let stats = node.stats();
        assert_eq!(stats.packets_delivered, 1);
        assert!(stats.packets_sent > 0, "the node answered the request");
    }

    #[test]
    fn a_relay_drops_a_packet_that_names_a_node_it_does_not_know() {
        // The next hop of a layer travels inside the header of the onion,
        // and everybody may build a layer for a node whose public key is
        // known.  A relay that forwarded to the address of the header
        // could be used to reach a host that is not part of the network,
        // so the relay forwards to the nodes of its own routing table and
        // drops every packet that names a node it does not know.
        let network = SimNetwork::new([59u8; 32]);
        let relay = build_node(&network, 1);
        // The host of the attacker: it is not a node of the network.
        let stranger = NodeAddr::new("127.0.0.1", 9);
        let stranger_id = NodeId::from_public_key(&[0xA5u8; 32]);
        let hop = RouteHop::from(&relay.identity.info);
        // The inner payload looks like an onion, so that the relay
        // treats the packet as a packet that it has to forward.
        let mut inner = crate::transport::ONION_MAGIC.to_vec();
        inner.extend_from_slice(&[0u8; 64]);
        let layer = crate::transport::wrap_layer(&hop, &stranger, stranger_id, &inner).unwrap();

        let dropped_before = relay.stats().packets_dropped;
        let sent_before = relay.stats().packets_sent;
        relay.net.send(&relay.identity.info.addr, &layer);
        for _ in 0..16 {
            relay.poll_once();
        }
        let dropped = relay.stats().packets_dropped - dropped_before;
        let sent = relay.stats().packets_sent - sent_before;
        assert_eq!(dropped, 1, "the packet has to be dropped and counted");
        assert_eq!(sent, 0, "the relay must not send the packet anywhere");
        let to_the_stranger = network
            .log()
            .iter()
            .filter(|record| record.to == stranger)
            .count();
        assert_eq!(
            to_the_stranger, 0,
            "no packet of the relay may reach the host of the attacker"
        );
    }

    #[test]
    fn a_relay_forwards_to_a_node_of_its_own_routing_table() {
        // The other side of the rule: a relay that knows the next hop
        // forwards the packet to it, and it uses the address of its own
        // table.
        let network = SimNetwork::new([61u8; 32]);
        let relay = build_node(&network, 1);
        let next = build_node(&network, 2);
        // The relay knows the next hop: the directory told it.
        relay.add_node(next.identity.info.clone());
        let hop = RouteHop::from(&relay.identity.info);
        let mut inner = crate::transport::ONION_MAGIC.to_vec();
        inner.extend_from_slice(&[0u8; 64]);
        let layer =
            crate::transport::wrap_layer(&hop, &next.identity.info.addr, next.identity.node_id, &inner)
                .unwrap();

        let dropped_before = relay.stats().packets_dropped;
        relay.net.send(&relay.identity.info.addr, &layer);
        for _ in 0..16 {
            relay.poll_once();
        }
        assert_eq!(
            relay.stats().packets_dropped,
            dropped_before,
            "a packet for a node of the routing table must not be dropped"
        );
        let delivered = network
            .log()
            .iter()
            .filter(|record| record.to == next.identity.info.addr)
            .count();
        assert_eq!(delivered, 1, "the packet has to reach the next hop");
    }
}

# The roadmap of BlackBox - anonymous torrents

This document says what comes next and **in which order**.  The order is
not a wish list: it is the order of the promise of the project.

The promise is this: *the metadata lookup and the data transfer must not
reveal who is talking to whom — not to the index, not to the peers and not
to the relays.  The operator of the local network sees the address of the
client and the first hop, and item 1.9 below is about that gap.  The peer
that answers a request used to read the identity and the address of the
client; a request can carry a reply box now, and item 1.10 below is about
that way home and what it does not cover.  A client that downloads a
content used to learn the machine that serves it; a route no longer carries
that address, and item 1.1 below says what is closed and what the directory
still knows.  The directory used to accept a route from anybody who could
seal a blob; a route costs a ticket and the work that answers it now, and
item 1.2 below says what that prices and what it does not.  A seeding node
holds a whole content in its memory in the clear; every copy of it that the
client makes is wiped now, and item 1.5 below says what that leaves and what
it does not.*

Two rules decide the order of every item below.

1. **A gap in the promise comes first.**  Everything that weakens the
   anonymity of the overlay is ahead of everything that makes the client
   more capable.
2. **A gap in the truth comes before a gap in the protocol.**  A text that
   overstates what the client does is worse than a missing feature: the
   user believes in a privacy that the client does not have.  The public
   network of BitTorrent is therefore not part of the client at all, and
   every surface of the project says so.

The [Honest limitations](README.md#honest-limitations) of the README
describe what is true **today**.  This document describes what is **next**.
The two are read together, and the pipeline checks that they do not
contradict each other (`scripts/check-anonymity-claims.py`).

---

## The decision that shapes this roadmap

The client used to carry a second mode: the ordinary, public protocol of
BitTorrent, with its trackers, its distributed hash table and its
connections to the peers of a public swarm.  That mode was honest about
what it was — it said, on every screen that offered it, that it was **not
anonymous** — but honesty is not a protection.

A tracker of a public swarm learns the address of the client and the
identifier of the content.  Every peer of a public swarm learns the
address of the client.  A node of the public distributed hash table learns
both.  These are not edge cases of a mode, they are the way that protocol
works, and there is no setting of the client that turns them off.

So the public path was not labelled and kept: it was **removed**.  There is
no tracker client, no distributed hash table, no peer connection to a
stranger and no piece store of a public swarm anywhere in the source of the
product, and the public network of BitTorrent is never contacted.  The
pipes that carry the address of a client to somebody who does not know it
are not closed behind a warning, they are not built.

What replaces it is not a warning but a path:

* a magnet link of the public network is **accepted** and mapped onto an
  identifier of the overlay,
* it is resolved **inside** the overlay, with the blind queries of the
  discovery plane, so that the operator of a public tracker never learns
  what was looked for,
* the content travels over a compiled private route and is blinded on the
  disk, like every other content of the overlay.

The rule that keeps the public path closed is in the pipeline:
`scripts/check-anonymity-claims.py` reads the sources of the product and
fails when a path to the public network reappears, and it compares the
texts of the project with the code, so that no surface can promise
something that the client does not do.

---

## 1. The promise of the overlay stays true

These are the places where the overlay is not yet what it says it is.
Every one of them is a hole in the promise of the project, and every one
of them is closed before anything is made more capable.  An item whose
hole is closed stays in the list with its state written down, so that the
numbering of the items does not move under the references of the texts.

### 1.1 The directory knows which machine serves a content

The private route is sealed to the publisher and to the directory, but the
directory has to open it to hand it out to a sender, so the exit of the
route *is* the receiver, and the directory reads it.  The slot of the index
names the provider as well.  The directory and the index therefore know
whom they serve.

A sender used to learn that as well: the route it received carried the
address of the receiver, so every client that downloaded a content knew
where the machine that holds it lives.  **That half is closed.**  What
stays is the directory, and that is a real limit: the operator of the
directory can tell which machine of the overlay serves a content it handed
out a route for.

**What is now closed.**  `Node::fetch_private_route` clears the address of
the exit when a relay stands in front of it, and
`Node::build_compiled_route_with_safety` clears it again, so a route that a
caller holds in full - the receiver's own route, one a test built by hand -
cannot put it back into a path this node sends over.  The route still names
the receiver: the node id and the public key, because the last layer of the
path is sealed to it.  The address is what the relay that ends the route
resolves, and it resolves it out of its own routing table - the table the
directory writes, not the header the sender writes (item 1.3).  So the
packet of a sender never names the receiver, and the one packet that does is
the packet of the last relay.

**What is still open.**  The directory, as above: the blob of a route still
opens into a route whose exit names the machine, and the directory opens it.
Closing that needs a route whose opened form does not name its last hop,
which changes `PrivateRoute` and every place that compares the exit.  Two
smaller residues are named rather than hidden: a route whose first hop
already is the receiver - a receiver that picked the sender as its only
relay, or a `private_hops` of zero with no safety hop left - has no relay to
hand the layer over, and the sender still addresses the receiver there; and
the relay that ends a route learns the address of the receiver, which the
directory told it anyway when the receiver joined.  Hiding the receiver from
the *answering peer* is a different half, and it is item 1.10, which the
reply box closes.

**How it is proved.**  `sim::scenario_receiver_of_a_route` is the twelfth
scenario of the self test, and it measures the closed half: the route that a
sender receives carries no address of the receiver, no packet of the *client*
reaches that address, and the content is served all the same - the relay
forwards, so the request arrives.  It appears in the report that the console
and the application show.
`sim::tests::the_sender_is_not_handed_the_address_of_the_receiver` is the
tripwire in the other direction: a build that puts the address back into the
route of a sender fails there, with the metrics of the scenario.  The node
regressions
`node::tests::a_compiled_route_does_not_carry_the_address_of_the_receiver`
and `node::tests::a_route_without_a_relay_is_addressed_by_the_sender` prove
the same two facts without a network, so the residue is pinned as well.

### 1.2 The directory accepts a route from everybody

**What it was.**  A route was accepted from every publisher that could seal a
blob, so an attacker could fill the registry with useless routes.  The
registry is bounded — number of routes, number of routes per publisher,
number of bytes — so the damage was bounded and the memory of the directory
stayed finite, but an attacker with many identities could still push
legitimate routes out: each new identity brought the whole allowance of a
publisher with it.

**What it is now.**  A route costs a ticket.  The publisher asks the directory
for one (`RequestRouteChallenge`, answered by `ResponsePayload::Challenge`),
the directory files the ticket under the public key of the publisher that
asked, and the publisher grinds its route identifier until the digest over
the ticket, the publisher and the identifier starts with
`ROUTE_WORK_BITS` (12) zero bits.  `PublishRoute` carries the ticket; the
directory takes it out of the book *before* it checks anything, so a ticket
buys one attempt and no more, and it refuses the route unless the ticket
exists, names the same publisher, is younger than `CHALLENGE_LIFETIME_SECS`
(120 s), and the identifier answers it.  The book of the tickets is bounded
too (`MAX_ISSUED_CHALLENGES`, 4096, the oldest evicted, the expired dropped
on every issue), so a publisher that asks a million times costs the directory
nothing it cannot forget.

**What it costs.**  Every publisher pays a few thousand hashes per route —
a fraction of a second, and once per route, not once per identity.  The wire
changed: a `PublishRoute` of an older build carries no ticket and is refused,
and a `RequestPayload` of an older build does not know the question.  There
is no transitional window, and the roadmap says so rather than pretending to
a graceful one.  The switch `Node::requires_route_work` is on in every product
path; it exists so that a QA scenario can put the directory of this item
before the change next to the guarded one, and a build that turned it off
would be that older directory.

**What it does not close.**  The work is a price, not an identity, and it
prices a place rather than an identity: a ticket is free to draw, so an
attacker that grinds *one* identifier and deposits *n* blobs — the dud routes
of different identities, kept from earlier attempts — spends *n* times nothing
on the work and fills *n* places, up to `MAX_DIRECTORY_ROUTES`.  What the work
costs is the identifier: a route id has to answer its ticket and its publisher,
so the attacker can neither grind once and publish under many keys nor take a
route over.  The other cost is the deposit itself, which still needs a request
per route from an address the directory sees.  Against a table that is full,
the registry still refuses the honest publisher that arrives after it.  What the ticket removes is the part that was free: with the
quota alone, one machine and one script bought thousands of places at no cost
at all.  Three observers remain.  The address of a publisher is known to the
directory when it asks for a ticket and when it publishes — the request of a
ticket travels over the overlay like every other request, but the directory
itself sees who speaks unless the publisher reaches it through a relay.  The
directory learns that one publisher publishes *n* routes, because the tickets
are filed under its key; it learns nothing about the content of them, and the
alias of a content is what links a route to a name when the publisher claims
one.  And
the work itself is visible to the directory that checks it, though only to
the directory: the ticket is drawn fresh per route and is random, so two
routes of one publisher are not linkable by their work.

**How it is proved.**  `sim::scenario_route_flood` floods an overlay with 24
identities.  Each of them draws its ticket from the directory through the
request the directory itself answers, files it under its own key, grinds an
identifier, and deposits the route; the ticket is drawn without a network in
between, because the wire is the one every other request already covers — so
the scenario proves the ticket, the work and the registry, and not the routing
of a request.  It measures the digests the flood had to compute, that the 4
places of two honest publishers are untouched (same count, same bytes) after
the flood, that the registry stayed inside its bounds, that a ticket the
directory never drew is refused, that an identifier without the work is
refused, and that a spent ticket is refused.  What it does **not** show: the
flood is smaller than the registry, so the honest places were never pressed by
a full table — the bound is what keeps that case, and
`node::tests::the_registry_of_the_directory_is_bounded` is its witness.

Three tests hold the scenario's feet to the fire.
`sim::tests::the_work_is_the_price_of_a_place_in_the_registry` floods a
directory with the switch off — the directory of this item before the change —
and shows it takes every route of the same flood while the guarded one refuses
the identifier that carries no work, so the scenario is measuring the work and
not the quota.
`sim::tests::every_ticket_is_answered_within_the_bound_of_the_work` shows that
no ticket of the flood runs into the bound of the grind, which is the honest
publisher's side of the same price.
And `sim::tests::the_work_binds_a_route_to_the_publisher_that_ground_it` shows
that the work of one publisher does not publish the route of another.
The node regressions
`node::tests::the_leading_zero_bits_of_a_digest_are_counted`,
`node::tests::a_route_id_carries_its_work_and_nothing_else`,
`node::tests::a_ticket_is_spent_once_and_only_by_its_publisher`,
`node::tests::a_route_without_the_work_of_its_ticket_is_refused` and
`node::tests::the_directory_keeps_its_tickets_inside_their_bounds` prove the
same facts without a network.

### 1.3 A relay forwards to the nodes of its own routing table

The next hop of a layer travels inside the header of the onion, and every
node publishes its public key, so anybody can build a layer that makes a
relay forward a packet to a host of the choice of the attacker.  The size
of such a packet is bounded by the size of a datagram, so there is no
amplification — but a node that forwards to addresses it does not know can
be used to reach hosts that are not part of the network.

**What it is now.**  The gap is closed.  A relay forwards to the nodes of
its own routing table and to nothing else: it uses the address of the
table and not the address of the header, because the table is written by
the directory and the header is written by the sender.  A packet that
names a node the relay does not know is dropped, and the drop is counted
like every other packet that cannot be handed over.

**What it costs.**  Availability and not privacy: a relay whose routing
table is stale drops the packets of the nodes it has not heard of yet, and
the client retries over another route.  The directory hands out the node
list again.

Whether a node relays at all is a separate, explicit choice:
`NodeConfig::default()` sets `allow_relaying` to `false`, and a node that
never opted in drops every layer it would have to forward, counts the
refusal in `NodeStats::relays_refused` and sends nothing.  A relay emits
packets it did not originate; its previous and next hops observe that it
participates, and an observer of both sides can correlate the traffic.
The simulated engine and QA opt in because their overlay only works when
the nodes relay.  This guard is not an anonymous mode: it does not cover
answering requests, and it does not remove the correlation risk for nodes
that opt in.

**How it is proved.**  The `relay_to_a_stranger` scenario builds the layer
that an attacker builds — the header names a host that is not a node of
the network — and the relay drops it: no packet of the overlay reaches
the host of the attacker, the drop is counted, and the overlay still
serves its content.

### 1.4 The first hop of the reply path is checked against the routing table

The reply path is part of the request, so the peer decides where the
answer starts.  The receiver could not verify that the peer really owns
that host, so a request could be used to make the node emit a packet to an
arbitrary address.

**What it is now.**  The gap is closed.  The first hop of the reply path
is looked up in the routing table of the receiver, and the address of the
table is the one that is used: the table is written by the directory, the
message is written by the peer.  A hop that is not in the table is refused
with a reason, the request is not answered, and the refusal is counted so
that it does not disappear without a trace.

**What it costs.**  Availability and not privacy: a receiver whose routing
table is stale refuses the requests whose first hop it has not heard of
yet, and the client retries over another route.

**How it is proved.**  The `reply_path_to_a_stranger` scenario builds the
reply path that an attacker builds — the first hop is a host that is not a
node of the network — and the provider refuses it: it sends no packet to
the host of the attacker, it counts the refusal, and the overlay still
serves its content.  The unit test
`a_request_whose_reply_path_starts_at_a_stranger_is_refused` proves the
same rule on a single node.

### 1.5 The blinded store protects the disk and not the memory

A process dump of the running client can contain cleartext. The store on
the disk is blinded, but the memory is not. Some transient buffers are
now explicitly wiped: the received chunk after processing, serving copies
after a reply or a partial-batch error, partially decoded compact batches,
responses that cannot be delivered or are abandoned in the request channel,
unexpected chunk responses rejected by internal directory, descriptor and
shard callers, encoded and decrypted response buffers, the store's
temporary blinding buffers, and the buffers of the blind discovery queries:
the two scalar vectors of a query (which name the bucket or the slot when
combined), the two answers of the shards, the reconstructed bucket block
and the raw slot.  The slot value itself is handed to the caller; its
assembly buffer is wiped.  The reassembly buffers of the transport are
wiped as well: a fragmented message holds its plaintext while it is
reassembled, and eviction, replacement by a reused message id, refusal of
an over-scattered message and the drop of the receiver all wipe the pieces
before they are released.  A completed message is handed over, not wiped.
On the inbound path of a node, the payload of the unwrapped onion layer,
the payload of the decoded frame and the reassembled message hold the
request or the answer of a peer in cleartext; all three are wiped as soon
as their decoding is done, whatever the decoding decided.  On the outbound
path, the serialized request and every padded frame made of it are wiped
as soon as the onion exists, and building the onion wipes every superseded
layer - the first of them is the plaintext itself.  The key material is
wiped as well: a dropped key pair zeroes its secret and a dropped cipher
its key, a generated pair wipes its seed as soon as the pair has copied
it, and every shared secret, session key and layer key is wiped as soon as
the value derived from it exists - the sessions table keeps its own copy
and wipes it when the entry is removed.  The sensitive fields of the
messages themselves are wiped as well: the scalars of a blind query on
both sides of the overlay (the envelope clone and the handed-over payload
of the sender, the parsed copy of the shard, also when the query is
refused), the answer of a shard and the secret of a descriptor when a
response cannot be delivered or was served.  The primitives below the
layers wipe their own material as well: a keyed hash wipes the padded key
block and the prepared inner and outer blocks that its digest was built
from, and a derivation wipes the pseudo random key and every block that it
carries to the next round.  In the store, the buffers that hash the key of
a content into a file name, the unmasked ciphertext of a descriptor and
the file content that is written to the disk are guarded the same way.  The
reply path of a request -
the list of relays that ends at the node that asked - is wiped as soon as
the answer is on its way or the request is refused, together with the
route hops that were built from it, so that a node does not keep the
description of the peer that asked.  The descriptor itself is the
cleartext of a provider answer: sealing and opening it go through one
helper each, so that every seeder and every client wipes the serialized
copy and the local copy of the descriptor key as soon as the cipher holds
them, on the refusal path as well. Serialized descriptor and journal entry buffers,
the unmasked journal, its mask and keystream blocks are guarded on drop;
the descriptor writer also borrows rather than cloning the descriptor. Chunk
keystream generation avoids overshooting its requested length and wipes its
block buffers; an oversized reconstructed chunk has its discarded tail wiped.
Export buffers are also wiped after use, but the exported file is intentionally
cleartext.

The **payload of a seeded content** is guarded now as well, and that is the
largest of the remaining copies: a node that seeds holds the whole of a
content in the clear, and it used to hold it in a plain `Vec<u8>` that walked
out of scope and left its bytes in a freed allocation.  It is a
[`SeedPayload`] now.  A publication keeps the copy that the store of the served
contents holds under the guard, and the buffer that a caller hands to
`Engine::publish` or to the C ABI and the JNI bridge is guarded for the
duration of the call, so the path that fails — an announcement that the
directory refuses, a plan that does not fit — wipes it too.  The copy that a
serving request makes of a slice is guarded and is not the caller's buffer, and
a withdrawal, a cancellation and the drop of the engine all wipe the content
they release.

**What it still needs.**  The rest of the item, unchanged and unclosed: live
data.  While a node seeds a content, that content is in its memory in the
clear, and a process dump of a seeding node holds it — no wipe of a copy that
has already been released changes that, and the guard does not pretend to.
The same holds for the cleartext of a transfer while it is in flight, for the
allocator and serialization copies that a `Vec` makes on its own, for swap, and
for a dump that was taken before the wipe ran.  What is left to do is to move
the seed out of the memory rather than to wipe it faster: a seeded content that
is read from the blinded store chunk by chunk, and a transfer that writes each
chunk before the next arrives, would leave no whole content in the process at
all.  That is a change of the shape of the store and of the serving path, not a
wipe, and it is the part of this item that is open.

**How it is proved.**  Focused regressions inspect owned buffers immediately
after the wipe and before deallocation, including partial serving and compact
decoding errors, failed delivery and responses abandoned in the channel. The
descriptor and shard regressions exercise unexpected chunk responses through
the simulated overlay; storage tests check keystream compatibility and the
truncated-tail wipe. For the payload of a seed,
`engine::tests::the_payload_of_a_seed_is_wiped_when_the_last_copy_is_dropped`
watches the allocation between the wipe and the free for a served slice, the
payload itself and the payload of a withdrawn content, and
`engine::tests::a_seeded_payload_is_never_printed` proves that a payload cannot
reach a log line through a formatting call.  Metadata serialization and
malformed-journal tests check format compatibility and error behavior, not the
memory contents after drop.  These tests do not inspect all process memory or
establish that a transfer leaves no plaintext behind, and the residue above is
the reason: a memory-forensics regression over the whole process is still the
work this item needs.

### 1.6 The discovery plane needs two operators

The keyword index is split over **two** independent shards.  The two
operators must not collude: the blind query is only information
theoretically blind against an operator that does not know the answer of
the other one.  A configuration that asks for fewer than two shards is
refused with a reason, and a single server lattice PIR with client hints is
**not** implemented: the configuration has no mode for it, so a caller
cannot ask for one.

The keyword directory itself is never handed out.  The client finds its
keyword with a blind query over the buckets of the directory, and the
bucket of a keyword is a public function of its hash, so the client does
not have to know the directory to ask for it.  An operator that is asked
for the directory gets nothing.

A client that walks every bucket in turn can still rebuild the directory
for itself.  The blind queries of that walk look like any other blind
query, so the operator does not learn which keyword the client was
interested in, but it does learn how many queries the client made.  The
catalogue is protected against the operators of the *other* shards and
against a casual reader, not against a client that is willing to pay for
the whole directory.

**What it needs.**  A single server PIR with client hints, so that one
operator is enough and the operator cannot correlate the queries by the
number of the shard that was chosen.

**How it is proved.**  The algebra of the new scheme is proved over
`GF(2^8)` like the split scheme, and the configuration keeps refusing a
single shard until the new scheme is in place.  It also refuses shards
that provably reach the same operator before anything is contacted: the
same backend twice, the same overlay node and the same in-process
database.  For a direct endpoint the comparison is made on a canonical
identity rather than on the text of an address, so the spellings of one
endpoint are one operator as well: the IPv4 address and its
IPv4-mapped IPv6 form, the compressed and the expanded IPv6 form, and a
loopback name that is known to stand for the loopback of either family.
A name that stands for nothing provable yields no identity, and then
nothing is deduced from it.  Two distinct operators that secretly
collude cannot be detected this way and remain a property of the
deployment.

### 1.7 Nobody outside the project has read the protocol

The protocol has never been reviewed by an independent cryptographer, and
the implementation has only been tested against its own adversary model.
Side channels (timing, memory access patterns, the behaviour of the
operating system) are not covered.

**What it needs.**  An independent review of the protocol and of the
implementation, and a description of the adversary model that is precise
enough to be disagreed with.

**How it is proved.**  A review that is published, and the scenarios of
the self test extended to the side channels that the review names.

### 1.8 The index shard is reached through a relay (sender still disclosed)

The blind query hides the keyword and nothing else.  The blind query travels
**inside** the overlay now, the way the chunks travel: the client sends it
over a compiled private route, so the immediate source is the address
of a *relay*. This does not hide the sender in the reply path. The operator sees
the size of the query and the time of it, and it can link the queries that
travel over the same relay together.  It can link them to the client that
asked for them as well, as long as the reply path of the request ends at the
client: the shard then reads the identity and the address of the client.  A
request can carry a reply box instead (item 1.10), and the shard reads a
rendezvous then — the index of this version keeps the revealing path, so
the client of the demo still hands its identity to a shard that answers a
blind query.

**What is still open.**  A shard that is operated *outside* of the overlay
and reached over TCP — the protocol of the command line tool
`blackbox-node search` — still sees the source address of the connection.
The command requires `--allow-direct-ip-exposure` before any hostname
resolution or connection. Separately, `TcpShard::new` refuses requests by
default; `TcpShard::new_allowing_direct_ip_exposure` permits direct TCP and
possible local DNS resolution. Neither opt-in makes the connection anonymous
or controls other transports. Existing `TcpShard::new` callers must migrate
to the explicit constructor if they still want direct operation. The
operator of such a shard has to be deployed inside the overlay, and the
deployment of the directory, of the shards and of the relays is the last
item of the second group.

**How it is proved.**  The regression
`anonymity::tests::the_blind_query_travels_through_the_overlay` checks the
immediate source in the simulated network log, not sender anonymity. The
answering shard can read the sender from the reply path (item 1.10).

### 1.9 The first hop of the route sees the address of the client

A safety route hides the sender from the *relays of the request*, not from
the operator that observes the first packet — and not from the peer that
answers the request either, which is item 1.10 below.  Without a network
level anonymiser, the local operator learns that *somebody* talked to
*somebody*.  This is a property of every onion routing scheme, and the
project does not pretend otherwise: the first hop is the weak point of
the promise.

**What it needs.** A reviewed network-level anonymity design and an
explicit threat model for what each observer can see.  A request discloses
the sender to the answering peer unless it carries a reply box (item 1.10);
there is no general sender-anonymity guarantee either way, and the local
observer stays.

**What it is now.**  The gap itself stays — it is a property of every
onion routing scheme, and a network level anonymiser is not part of this
project.  The *statement* is made: the README and the interface of the
client name the operator of the local network as an observer that the
client does not hide.  The peer that answers a request is named next to it:
a reply box keeps its identity out of the request, but the peer still learns
where the answer has to wait and when it leaves (item 1.10).  The checker
requires both surfaces to name the observers, so the statement cannot be
dropped silently. The direct `UdpNet::bind` now refuses
by default; `bind_allowing_direct_ip_exposure` explicitly permits a direct
socket, whose packets expose the source IP to the next hop. `net::resolve`
accepts IP literals only; `resolve_allowing_local_dns` explicitly permits
system hostname resolution. These Rust API behavior changes do not cover
raw sockets or provide a system kill switch. On dropping the last `UdpNet`
owner, the reader and writer are signalled and joined and their socket
handles close. Queued packets are not deliberately flushed, but a send
already racing with shutdown may finish and packets already sent cannot be
recalled. Shutdown still depends on OS behavior and worker scheduling.

**How it is proved.**  The statement of the promise in the README and in
the interface of the client names the operator of the first hop as an
observer, and the adversarial scenarios of the self test say which of the
observers they model.

### 1.10 The peer that answers a request learns who is talking to it — closed

The reply path is part of the request, and it ended at the sender: the
provider of a content and the operator of an index shard read the node id
and the address of the sender, and the header of the answer carried them to
the relays of the reply path.  A peer that keeps the node id of a sender
could link every request of that sender together, and it knew the address of
the sender as well.  The safety route never helped: it hides the sender from
the relays of the *request*, not from the peer that answers it.

**What closes it.**  A request can carry a reply box instead of a reply path:

- the box names a handful of relays, a random identifier and a public key
  that exists for this box alone.  It is built for one request and thrown
  away with it;
- the peer that answers has no reply path to read.  It seals the frames of
  the answer to the key of the box and sends the sealed body to a relay of
  it, as a `Message::Letter`.  It learns the relays of the box and the
  identifier of it, and neither the node id nor the address of the sender;
- the relay stores the letter and cannot read it.  The boxes of a relay are
  bounded in number, in size and in lifetime (the sender asks for a lifetime
  and the relay bounds it on its own), and the oldest box makes room for a
  new one: a relay is not a mailbox for the network;
- the client asks the relays of the box until one of them hands the letter
  over, opens it with the key of the box and hands the frames to the
  ordinary inbound path.  The answer travels through the same decoding as on
  the way back, and the session of the request is what identifies it.

`NodeConfig::concealed_reply` turns the box on, and a node that enables both
ways prefers the box: the revealing path is the fallback that an operator has
to opt in to explicitly (`allow_sender_disclosure`), and it is what a peer of
the first protocol version can use - such a peer cannot answer to a box,
because it has no reply path to send to, and a box request to it is refused
with a reason rather than silently dropped.

**What it does not cover.**  A request with a box is two exchanges of the
overlay instead of one, and the relays of the box learn that a client
collects an answer, when, and from which address.  The peer that answers
still learns that a request arrived and what it asked for; what it no
longer learns is who asked.

**What the surface of the product does.**  The engine of the client asks
over the box and does not enable the revealing path: a box that fails
fails the transfer with a reason instead of quietly handing the identity of
the user to the peer.  The regression
`engine::tests::the_engine_asks_with_a_reply_box_and_never_with_a_reply_path`
holds that decision in place, so a later change of the configuration
literal is a failing test and not a silent regression in the product.

A request that carries a box is a JSON document - the compact format has no
room for a box - and the document is wider than an empty frame.  A
configuration whose `frame_size` cannot carry it is therefore refused, so
that a client which cannot ask is told so at the start instead of failing
its first transfer (`MIN_CONCEALED_FRAME_SIZE`).

An answer that travels in a letter has to fit into one: the budget of a
batch of chunks that is asked over a box is
`MAX_CONCEALED_BATCH_BYTES` - smaller than `MAX_BATCH_BYTES`, which is what
a peer that asked over a reply path may be served - and both sides read the
same constant.  The cost is that a transfer over a box needs a few more
rounds than the same transfer over a path, and the gain is that the answer
arrives at all.

The simulated QA still counts the packets of one reply path: a scenario
that measures a route is a scenario about the route, and the box has its
own round trip.  The engine's own path is covered by the regressions above
and by the transfer tests of the engine, which now run over the box.

**How it is proved.**  The regression
`node::tests::the_answer_of_a_peer_carries_the_identity_of_the_sender` still
shows the revealing path, so the gap and the way it is closed can be
compared side by side.  The engine asks over the box
(`engine::tests::the_engine_asks_with_a_reply_box_and_never_with_a_reply_path`),
the budget of a boxed batch is proved against the budget of a letter
(`engine::tests::a_batch_over_a_box_fits_into_a_letter`), and a frame that
cannot carry a box is a configuration the engine refuses
(`engine::tests::a_frame_that_cannot_carry_a_box_is_refused`).  `node::tests::the_answer_of_a_request_with_a_box_names_a_rendezvous_and_not_the_sender`
sends the same request with a box and shows what the peer sends instead: the
first relay opens the layer of the letter, the header of it names the relay
itself, the body is opaque to the relay, and nothing of the client appears.
`node::tests::a_request_with_a_reply_box_is_answered_and_the_answer_is_collected`
runs the whole round trip through a relay and counts the two exchanges;
`node::tests::a_relay_does_not_keep_more_boxes_than_it_can_hold` and
`node::tests::a_box_with_a_reply_path_is_refused` show the bounds of a relay
and the exclusivity of the two ways home, and
`node::tests::a_letter_that_does_not_fit_into_the_box_of_a_relay_is_refused`
shows the byte budget of a letterbox: a letter that the relay cannot keep is
an answer with a reason, so the peer offers it to the next relay instead of
believing that the answer arrived.

### 1.11 The legacy keyed hash is not standard HMAC-SHA3-512

The function named `hmac_sha3_512` uses 128-byte pads, not the 72-byte
block size of SHA3-512. Its HKDF-like expansion is therefore not standard
HKDF-HMAC-SHA3-512; its counter also wraps after 255 blocks. This custom
construction has not been independently reviewed. It is used to derive
protocol and storage keys, so changing it in place would break existing
peers and persisted data.

**What it needs.** A reviewed, standards-compliant replacement with
explicit protocol and store versions, bounded expansion, compatibility and
migration plans. Do not silently reinterpret existing data.

The compatibility boundary is wider than one helper: `derive_key` feeds
onion, session and directory keys as well as descriptor and storage keys;
the legacy keyed hash also generates chunk proofs, chunk masks and the
metadata journal keystream. Existing routes and peers therefore need an
authenticated version choice with downgrade protection, while stored
metadata, journal entries, chunk masks and key-derived paths need a
crash-safe migration. A missing or unknown algorithm version must not
silently select a weaker algorithm. The existing metadata-layout reader now
refuses unknown layout versions instead of treating them as version 1, and
writing refuses to overwrite existing unreadable or unknown-version metadata.
Legacy metadata without a version still means layout version 0. Replacing it
can resume an existing journal only if its authenticated records exactly match
a prefix of the old entries, including duplicate indices. It appends missing
entries, then reads back and compares every staged record before replacing the
descriptor. A torn, unauthenticated, extra or divergent record is rejected
without modifying either file. Journal readers also require the authenticated
header index to match the decoded entry index. A failed append or verification
leaves the old descriptor in place; retry is possible only with a complete
matching prefix. This check does not validate chunk contents, prove durability,
or protect against a backend that lies about its reads. These are partial
safeguards, not algorithm versioning or a crash-safe migration. The filesystem
backend synchronizes a temporary encrypted descriptor before renaming it in
the same directory, but rename semantics depend on the platform and filesystem;
custom backends may still tear writes. For migrations with entries, the
filesystem backend synchronizes the journal before replacement, and on Linux
and Android also synchronizes its directory at that point. A failed barrier
leaves the old descriptor and staged journal in place; the default custom
backend barrier is a no-op. On Linux and Android the filesystem backend also
synchronizes the descriptor directory after rename; if that fails, the method
returns an error even though the descriptor has already been replaced. Other
platforms skip that directory barrier. Persistence depends on the filesystem
and hardware, ordinary chunk and journal writes have separate durability limits,
and no power-loss test proves durability. Concurrent modifications must be
serialized externally. A failed cleanup or crash may leave an encrypted
temporary file. Back up the store first.
A complete migration must keep the old copy recoverable until the new one is
verified and durably committed. The exact negotiation and migration design
still needs review; no new format is implemented yet.

`crypto::standard` now provides isolated standard HMAC-SHA3-512 and bounded
HKDF-HMAC-SHA3-512 helpers using RustCrypto libraries. They are preparation
only: no existing protocol, key derivation, chunk proof or store path uses
them. Their existence does not fix the deployed legacy construction.

The metadata-layout guard above protects the *layout* of the store, not the
*algorithm* of a single file. An AES-GCM descriptor file carries its nonce
and its tag, but nothing names the key or the cipher that produced it: a file
written by an algorithm-versioned build could not be told apart from a legacy
one, and a wrong guess is only visible as an authentication failure. The
reader therefore cannot refuse an unknown algorithm today; the layout version
is the only version that a file carries.

**How it is proved.** The regression
`crypto::tests::legacy_keyed_hash_is_not_standard_hmac_sha3_512` compares
the current output with independently calculated legacy and standard
vectors. `tests/legacy_crypto.rs` records compatibility vectors for key
derivation, descriptor and store keys, chunk proofs and journal masking.
`tests/standard_crypto.rs` checks a published HMAC vector, independently
cross-checked HKDF output and expansion boundaries. Activating a replacement
still needs authenticated negotiation, migration, interruption and
interoperability tests and independent review.

---

## 2. The one network stays one network

These items make the overlay more useful **without** opening a path to the
public network.  They are the work that the removed mode would have
needed, done in the only way that keeps the promise.

### 2.1 A magnet link of the public network needs the index to resolve it

A magnet link of the public network is mapped onto an identifier of the
overlay today: the bytes of the `btih` field are hashed with SHA3-512, and
the result is the content id of the overlay.  The transfer then needs a
provider for that content id.

**What is there.**  The discovery plane answers a lookup of a content id
(`OP_CONTENT_LOOKUP`).  The lookup is deliberately **not** blind: the
content id travels in the link that the user pasted, so the shard learns
nothing that the client did not bring.  The shard keeps the position of
every content id in its slot vector - the first announcement wins, so a
lookup cannot flip between two providers - and answers with the slot, or
with an empty answer when the index does not know the content.  The
client asks one shard (no halves to combine, the shard is picked at random
so that no operator sees every lookup), binds the answer to the id that
was asked for, and refuses a shard that answers with another content.  A
deployment whose shards do not answer the lookup reports the missing
feature instead of turning it into a protocol error.  `add_torrent` uses
the cache of the last search first and falls back to the lookup, then
remembers the slot like one of a search.
A user who pastes a link that the overlay does not know still gets a
transfer that fails with a reason that names the missing provider.

**What it needs.**  A lookup of a content id in the discovery plane that
does not need a prior search: the content id is not a secret — it is in
the link that the user pasted — so the lookup does not leak anything that
the client does not already know, and it can be asked without a keyword.

**How it is proved.**  A regression that pastes a magnet link of the
public network into an engine that never searched for anything, and a
transfer that starts when the overlay knows the content.

### 2.2 The alias of a public magnet link is not part of the descriptor

A provider of the overlay publishes a content under the identifier of the
overlay.  A user who knows the content by the identifier of the public
network cannot ask for it by that name, because the alias is not carried
by the descriptor: the descriptor is sealed to the secret of the magnet
and the provider cannot claim an alias that another provider claims as
well.

**What it needs.**  The alias of the public network is part of the
descriptor, it is covered by the content id, and a provider that claims an
alias that is taken is refused with a reason.

**What is there.**  The descriptor carries the alias (format version 4),
and the content id is computed over it: a content that is reachable under
a public identifier has an id of its own, a provider cannot move the alias
of one content onto another without changing the id that the magnet link
names, and a content without an alias is not the same commitment as one
whose alias is all zeroes.  An empty alias is refused as a descriptor.
The refusal of a *taken* alias needs a publishing path that does not exist
yet (item 2.3): until a provider can announce a content to the directory,
there is no place at which a claim could be refused.  The alias itself
arrives with the publishing path as well — the descriptor of the
demonstration has no public identifier to carry.

**How it is proved.**  Two providers that claim the same alias: the
second one is refused, and the content id of the first one does not change
when the second one tries.

### 2.3 The content of the overlay cannot be published by anybody

The overlay of the demonstration serves a catalogue that is fixed in the
code.  There is no way for a publisher outside of the project to put a
content into the network, so there is no network to join.

**What it needs.**  A publishing path: a provider announces a descriptor
to the directory, the directory hands the descriptor to the senders that
know the content id, and the descriptor is sealed to the secret of the
magnet of the publisher.

**What is there.**  The announcement and the fetch exist.  A publisher
announces the descriptor with `Node::publish_descriptor`: the descriptor
is sealed to the secret of the magnet, so the directory hands it out
without being able to read the plan, and the sealed blob is bound to the
publisher through the same envelope that a route uses.  The directory keeps
the descriptor inside the envelope — sealed to the magnet secret, unreadable
for the directory — and not the envelope itself, which only it could open.
It refuses a descriptor that is truncated, too large, or sealed to somebody
else, it refuses a content id that another publisher already announced, and
it refuses a public alias that another publisher already claimed — the
first claim wins and the content id of the first content does not change.
The registries are bounded three times: by the number of descriptors, by
the number of descriptors of one publisher and by the bytes.  A client
fetches with `Node::fetch_descriptor` and opens the plan with the secret of
its magnet link.

**The engine uses the path.**  The seeder of the demonstration announces the
plan of its content to the directory before it serves a chunk
(`Engine::new`), and the client checks the plan that the seeder hands out
against that announcement before it stores anything.  The secret of an
announcement is derived from the content id alone
(`torrent::announcement_secret`), so a magnet link of either shape carries
everything a client needs to check it, and a search result can check the plan
before it knows the secret of the content.  The check runs after the
identity of the plan, so a plan of another content is still named as such,
and a content that nobody announced is refused with the announcement as the
reason.  This closes the part of item 2.3 that was about *the engine trusting
its own seeder* — for the plan that a seeder serves over its route; a plan
that keeps the content id of the magnet and only changes its public alias is
still caught, because the alias is part of the content id.

**The announcement is indexed.**  The directory hands the slot of every
announcement that it takes to the shards of the index
(`Node::set_index_shards`), so an announced content is no longer reachable by
its content id alone: the lookup of the content id answers with the slot, and
the keywords of the announcement go into the keyword directory, which is what
a blind search finds a content by.  The directory cannot read the sealed plan,
so the publisher states the size, the identifier of the sealed plan
(`torrent::descriptor_id`, a function of the plan alone) and the keywords; a
client trusts none of them and checks the plan it opens against the content
id.  The shard grew for this: `ShardDb` keeps the entries and derives the
layout from them, `publish_slot` appends a slot and the keywords that point at
it, and the layout — the buckets, the capacity, the position of every content
id — is derived again, so the two commitments of a shard follow an
announcement the same way on every shard.  A slot is appended and never moved,
because its position is the PIR index of it; a content that a shard already
holds is not appended twice, so a repeated announcement moves nothing.  The
order of the announcements is the order that the directory took them in, which
is the only order that every shard sees; a publisher that wrote to the shards
itself would race with the next one and the shards would commit to different
indexes.  The shard is bounded at the query (`MAX_SLOTS`), it appends only a
slot that a directory handed over, and a directory that hands out an
announcement the shard refuses names the shard and the reason.

**A node publishes a content of its own.**  `Engine::publish(name, data,
keywords, discoverable)` is the path a user drives: it builds the plan of the
bytes, refuses an empty content and one that is larger than the index can
address, draws the secret of the content from the random source of the node,
publishes a private route if the node has none (the announcement carries the
route, so the route comes first), announces the plan to the directory — which
hands the slot and the keywords to the shards — and only then takes the content
into its own store and answers chunks from it.  The order is the order of the
protocol: a slot that named a route nobody published would be a content that
cannot be reached, and a seeder that announced before it could serve would
answer the first client with a failure.

The content is cut in the blocks of the blinded store (`POOL_BLOCK_SIZE`), not
in the chunks of a transfer: the store refuses a chunk that is larger than a
page of its pool, and a publication is stored the way every other content is
stored.  The publisher's own client is a peer of the content at once
(`adopt_own_content`): the descriptor is checked like a descriptor of a
provider is checked — it has to fit together, it has to be the content that the
link names and it has to be the plan that the directory announced — the chunks
are written into the blinded store under the key of the secret, and the
transfer is complete.  Without that a publisher would send a request over a
private route that points at itself, which the route check of the transport
refuses, and rightly so.

`Engine::served()` answers what the node serves, and `PublishOutcome` answers
the magnet link, the content id, the identifier of the plan, the size, the
number of the chunks and the keywords that were indexed.

**The path has a surface.**  The C ABI exports `bb_publish`, `bb_served` and
`bb_withdraw`, the JNI bridge exports `nativePublish`, `nativeServed` and
`nativeWithdraw`, and the WebAssembly binding exports `publish`, `served` and
`withdraw`, so the same path runs in the Android application and in the
browser QA console.  The list of the served contents carries the content id
in the spelling of a publication, because the id is what a withdrawal names:
a surface that had to ask another screen for it could take back a
publication that the user did not mean.  The Android client has
a screen of its own: a file picker, a title, the words for the blind search, a
switch for the discoverable secret and the link of the last publication; the
limits of a publication stand next to the button that publishes.  The payload
crosses the JNI bridge as hexadecimal text — the bridge is a text surface, and
a byte array would need a second copy of the same size on both sides of the
boundary.

**A second engine downloads it over the overlay.**  The transfer of a
publication was proved on the engine that published it, which is the node
that already holds the bytes; a download it is not.  Two engines that were
built on their own share nothing — each has its own directory, its own shards
and its own seeder — and a client of the second one cannot reach an
announcement of the first one.  `Engine::overlay_handle` hands the shape of a
running overlay out (the network, the directory, the shards with the ids of
their private routes, the nodes) and `Engine::join(config, handle)` builds an
engine that is one node of *that* overlay, with its own store, its own keys
and its own seed.  The joining node is registered at the directory and in the
routing tables of the overlay, because a reply travels back over a blind path
whose relays only forward to nodes they know; without a thread the pump of the
joining engine moves the nodes of the overlay as well, because a packet of the
seeder leaves its queue only when somebody polls it.  This is where the
simulation shows: the handle carries the in-process network, so the path runs
inside one process and it is not reachable from the C ABI, the JNI bridge or
the WebAssembly build.  Two devices still do not form one overlay — that is
the deployment of the network, and it stays open.

**A publisher can take its publication back.**  `Node::withdraw_descriptor`
is the mirror of `Node::publish_descriptor`: the publisher seals the content id
to the key of the directory, bound to the withdrawal of that content
(`withdrawal_aad`), and the directory opens the seal and compares the content
id inside it with the one the request names.  A withdrawal of a content that
another publisher announced is refused; a withdrawal of a content that the
directory does not hold any more answers like a success, because a directory
that said "there was nothing to withdraw" would be an oracle for who announced
what.  The directory drops the sealed plan, releases the alias if it was the
publisher's, and hands the withdrawal to every shard of the index in the order
it took the announcements in.

The index records a withdrawal as a slot: the shard appends the content id with
the withdrawal flag (`SLOT_FLAG_RETRACTED`), zeroed descriptor id and size, and
the keywords that pointed at the live slot leave the directory.  Nothing is
erased and no position moves — the position of a slot is the PIR index and the
commitment of a shard covers the slot vector, so a removal would send the two
shards of a pair apart and invalidate a query that is in flight.  Appending the
same content id in the same order on every shard keeps the two commitments
equal, which
`discovery::tests::the_shards_of_the_index_withdraw_a_content_together` checks.

A client is told the difference between *unknown* and *withdrawn*: the lookup
of a content id answers with the slot, with nothing, or with the marker of a
withdrawal (`WITHDRAWN_ANSWER`), and `Engine::add_torrent` reports the
withdrawal as the reason instead of leaving the transfer waiting for a provider
that is gone.  A blind search skips a slot that carries the withdrawal flag, so
a title that was taken back is not offered any more.  `Engine::withdraw` then
stops serving the chunks of the content, and a withdrawal that the directory
refuses leaves the content served and indexed — a publisher that is told that
its content is gone while a client can still download it would act on a lie.

What a withdrawal does not do is in README item 23: a client that already has
the bytes keeps them, a magnet link is not revoked (only its answer changes),
and a shard that misses the withdrawal answers with the old slot until it hears
it again.

**What it still needs.**  The keywords are indexed, but a search hit alone does
not download a content that the publisher did not mark discoverable — the hit
carries no secret of the magnet, and the secret is what the holder of a link
has.  The whole payload is read into the memory of the process before it is
published, so a file that does not fit into the memory of the device cannot be
published.  A withdrawal is not propagated by a peer: the shards of an index
only learn what their directory hands over, so a client that keeps a withdrawn
content alive by seeding it again is not prevented — that is the swarm of item
3.1, and it is not something a directory can decide.

**How it is proved.**  `node::tests::an_announced_content_is_found_by_its_content_id_and_by_a_search`
publishes from a node that is not the engine, checks that the slot landed in
every shard with the same commitment, and resolves the content afterwards both
by its content id and by a word of its title over a client that never searched
for it.  `a_repeated_announcement_moves_no_slot_and_a_second_publisher_cannot_take_one`
proves that a second announcement appends nothing,
`engine::tests::a_content_that_a_node_publishes_is_found_and_downloaded` drives
the whole path — publish, parse the link, serve, add the link, transfer,
compare the exported bytes with the published ones — and
`engine::tests::a_published_content_is_found_by_a_blind_search` proves that the
word of the title and the keyword of the caller both reach the index while an
unknown word finds nothing,
`engine::tests::a_second_client_downloads_a_published_content_over_the_overlay`
builds a second engine over the handle of the first one, adds the link there,
moves both engines and compares the exported bytes of the second engine with
the published ones (and checks that the publisher's own list of transfers
stayed empty), and
`node::tests::a_publisher_withdraws_its_content_and_another_one_cannot` proves
that a publisher takes its own publication back — the registry, the alias, the
index answer and the refusal of another publisher — and
`engine::tests::a_withdrawn_publication_is_not_served_and_not_found` drives the
same path from the engine: served, found, withdrawn, no longer served, no longer
found, and a link that names the withdrawal.
`engine::tests::a_publication_that_the_node_cannot_serve_is_refused` keeps an
empty publication out, `ffi::tests::a_publication_over_the_c_abi_answers_with_its_link`
drives the C ABI — publish, list what is served, refuse an empty payload, name
keywords that are not an array — and the browser QA console publishes a content
in Chromium (`web/tests/console.spec.js`) and finds it again with a blind
search.  The last step needed a repair of the index itself: a
blind keyword query returned the **first** entry of a bucket whose hash
matched, so two contents that shared a word hid each other — invisible with the
catalogue, where no word occurred twice, and immediate with the first
publication.  The query returns every matching position now, and the client
reads the shape of the index again after an announcement, because the index
grows by a slot and the shape is the length of a blind query, and
`a_publisher_announces_a_descriptor_and_a_client_fetches_it` with the two
regressions next to it keep the directory itself in check — the sealed plan,
the taken alias and the took-over content id.  The transfer of the chunks of
such a content is the part that the engine drives, and the second engine of
`a_second_client_downloads_a_published_content_over_the_overlay` is the proof
that the chunks travel from the publisher to somebody else.

### 2.4 The traffic of the overlay leaks the number of the chunks

The frames are padded and the packets have a fixed size, but the number
of the packets still leaks how many chunks a transfer has.  The size of
the answer of the descriptor no longer names the size of the content: the
blob is padded to a fixed step (see "What is there").

**What it needs.**  Cover traffic: the client sends packets that carry no
content, so that the number of the packets of a session does not describe
the transfer that is running inside it.

**What is there.**  The answer of a descriptor no longer describes the
content.  A descriptor is sealed into a plaintext that is padded with
random bytes up to the next step of `DESCRIPTOR_PADDING_STEP` (4 KiB); the
first four bytes of the plaintext carry the length of the JSON document,
so the client does not have to search for its end, and a blob of the older,
unpadded format is still opened.  Two plans that fall into the same step
produce an answer of exactly the same length.  The blob never grows by more
than one step, so a plan that is bigger than a step still shows which step
it falls into — the answer names the size class of the content, not its
exact size — and a padding that grew with the content would defeat the
bound of the registry.

**What is there (cover traffic).**  A node fills a session up to a level of
its own.  `NodeConfig::cover_frames` is the level of one session: its number
of frames is a multiple of it, whatever the traffic inside it needed.  A
client closes its session with `Node::close_session` after the messages that
it wanted to look like, and the rest of the session is cover frames.  A
cover frame is as long and as random as a padded frame and travels the same
route, but it is marked as a cover frame in the header, so the receiver
drops it before it allocates a reassembly buffer, does not answer it and
never lets it complete a message.  The session is *not* filled after every
frame: a node that did that would pad every message to a whole session, and
the count would follow the number of the messages again.
`node::tests::the_number_of_the_packets_of_a_session_does_not_describe_the_transfer`
shows that a transfer of one batch (eight chunks) and a transfer of five
batches (forty chunks) send the same number of frames, and that the
difference is carried by cover frames.

**The engine asks for it.**  `EngineConfig::cover_frames` carries the level
into the node configuration.  A round of the transfer - one batch request, at
most `MAX_CHUNK_BATCH` chunks - is one session: `Engine::pump_transfers`
opens the session before the first frame of the round and closes it after the
last one, so the level is compared with what this round needed and not with
the history of the node.

A session is the unit of the **client**.  The answering side was tried and is
not part of this: a provider cannot know where a round of a client starts, so
a session on the answering side either levels one answer (and the count
follows the transfer again) or catches a round of the next client by
accident.  The frames of the answers of a seeder are therefore one per
answer, and the packet count of a download is levelled on the side of the
client only.  The attempt is in the history of this item: a test of two
rounds of a different size found it immediately.

A level of one is refused: every message would be a session of its own and
the count would follow the transfer again.  The level is capped at
`MAX_COVER_FRAMES` (512), because every cover frame is a real packet over a
real route.

The default stays `0`: a node sends no cover traffic unless its operator asks
for it, and without the setting the count of the frames follows the transfer
as before.  Cover traffic costs traffic and battery on a device, and it is the
operator's trade to make.

**The clients offer the trade.**  The mechanism was reachable from the Rust
API and from no surface, so every client the project ships ran with a count
of frames that described its transfer.  `RECOMMENDED_COVER_FRAMES` is the
level of one session for this protocol version: a round of the engine asks
for one batch of at most `MAX_CHUNK_BATCH` chunks, and the request and the
answer add `CHUNK_ROUND_MARGIN` frames, so a session of that width covers a
round of any size.  The diagnostics of the engine carry the level that is in
force (`cover_frames`) next to the recommendation
(`recommended_cover_frames`), and the surfaces read both: the settings screen
of the Android application has a field for the level - read as it is written,
zero or at least two, a session of one frame is refused with its reason - and
so has the browser QA console, which shows the recommendation and the level
that the running engine reports.  The app still starts at zero: the trade is
the operator's, the field is the place where the operator makes it.

**The scenario of the self test.**  `sim::scenario_packet_count` makes three
transfers of one, two and four chunks and counts the frames of the client with
and without cover.  The answers of the provider are frames of their own - see
the limit above - and the scenario says so instead of counting both sides and
calling the count levelled.  The level of the session is not a constant of the scenario:
it is twice the cost of one chunk, as the scenario measures it, so that a
request that grows a field does not silently break the scenario.  Without cover
the three counts differ and follow the transfer; with cover the two transfers
that fit into one session produce the *same* count and every count is a
multiple of the session; the whole content lands on the next session, whatever
a chunk costs.  The scenario names its own limits in the summary: the count is
the one of the client, and the grid is only as fine as the level of a session,
so it says roughly how much a session carried and not nothing.

**What it still needs.**  The mechanism is available, and it is the default
nowhere: the demonstration and the app start with `cover_frames: 0`, so their
count of the frames follows the transfer until an operator switches the
setting on.  A default is a decision about a device that pays for the traffic,
and the project does not make it for the operator.  And the
grid is only as fine as the level of a session: cover traffic levels the
count per session, it does not hide the number of the sessions, the timing of
the frames inside a session, or the fact that a client is downloading at
all.  It levels the count per session, it does not make a transfer invisible.

**How it is proved.**  The tests of this item are the ones of the mechanism
and of the two sides of it:
`node::tests::the_number_of_the_packets_of_a_session_does_not_describe_the_transfer`
keeps the session itself in check; `a_round_of_chunks_is_one_session_of_cover_traffic`
shows a round of one chunk and a round of two chunks landing on the same count
from the client, on the grid, with the message that the smaller round has
less carried by one more cover frame;
`engine::tests::the_frames_of_a_download_do_not_describe_the_transfer` drives
a real download of the demonstration with the setting and shows that it lands
on the grid, and that the same download without the setting does not, and
`engine::tests::a_session_of_one_frame_is_refused` keeps a level of one and a
level above the cap out; `engine::tests::the_recommended_level_of_cover_traffic_covers_a_whole_round`
proves that the recommendation is a level that covers a round and that the
engine accepts, and that the diagnostics name the level in force next to it;
`ParsersTest` and `SettingsInputTest` read the two numbers and refusals of the
settings of the app, and the scenario of the console switches the level on and
reads it back from the engine that runs.  `sim::scenario_packet_count` is the adversarial
scenario: it measures the frame count of three transfers of a different size
with and without cover, calibrates the level from the measured cost of one
chunk instead of a constant, and reads both sides of the exchange.

---

## 3. The overlay gets complete

These items do not weaken anything.  They make the anonymous network
usable at a scale that the demonstration does not reach.

### 3.1 The content distribution of the overlay is a single seeder — a list of sources

**What is there now.**  A content has a list of sources instead of one
seeder.  A client that finished a transfer offers itself to the directory as
a further source of the content, the directory answers the clients that look
the content up with the route of the announcement and the routes of the
seeds, and a client that transfers works through that list: the descriptor
is asked of the source of the link first and of the seeds after it, a source
that does not answer or answers without a chunk costs its own timeout and
not the transfer, and the rounds rotate over the sources.  A content whose
publisher went offline is reachable from whoever downloaded it and kept it
(`engine::tests::a_content_outlives_the_publisher_that_went_offline`), and
a seed of the overlay answers a peer while its own transfer loop is idle,
because the engine that built the overlay moves the clients that joined it.

The gap that is left is the rest of a swarm, and it is not smaller than it
was: there is no piece selection that is blind, no incentive to keep a
content seeded, and no proof that a seed holds what it says it holds.  A
swarm is not only a technical question: a swarm of the public network would
give the address of the client to every peer of it, so a swarm of the
overlay has to be built first, over the private route, with a blind choice
of the pieces.

**What it needed first.**  A content with more than one source at all.
Before this item the publisher was the only node that served a content: if
it went offline the content was not reachable, whatever the clients that
held the bytes would have been willing to do.  A link that came out of a
blind search carried no route of a provider either, so a client had to be
told where the sources are.

**The second source.**  A client that finished a transfer holds every
chunk of the content in the blinded store of its own disk.  It offers
itself to the directory as a further source of that content: it publishes
a private route the way a publisher does, it answers the plan and the
chunks out of its own store under the same proofs, and the directory
remembers the route of the seed next to the route of the publisher.

The protocol grows two requests, `OfferSeed` and `FetchSeeds`, and the
announcement carries the route of the publisher as well
(`PublishedDescriptor::provider_route`), so that a link without a provider
can resolve at all.  The offer carries the content id and the route id of
the seed and **nothing else**: the plan of a content is the plan that the
publisher announced, sealed to the secret of the content id, and a seed
that announced a plan of its own could hand out another plan under the
name of the content.  The directory takes an offer only for a content it
holds and only for a route that exists; a seed that is already named is a
no-op, and a list that holds `MAX_SEEDS_PER_CONTENT` routes refuses the
offer instead of pushing an older seed out, so one node cannot take the
seeds of a content over.  `FetchSeeds` answers the route of the
announcement first and the seeds after it, without duplicates, and it
skips a route of the announcement that no longer exists.

The client side is a list of sources per transfer.  The descriptor is
asked of the source of the link first and of the seeds after it; a source
that does not answer, or answers without a chunk, is dropped from the
rotation and the next one is tried before the transfer is counted as
failed; the directory is asked for the list at most once per transfer, and
again after a retry.  A source that answered is where the next round
starts, and a round that brought chunks moves on to the next source, so
the chunks of a content come from several peers in one transfer.

**What it does not cover.**  This is reachability of the bytes, not a
swarm.  The choice of the pieces is the neighbour of the blind choice of
the keyword and it is not built: a source that answers a round learns how
many chunks the round asked for and how often it was asked, so the peers of
one transfer can count a part of it.  There is no incentive to keep a
content seeded, the seeds are whoever downloaded it and kept it, and
nothing keeps them online.  The list holds at most 32 seeds per content and
the directory is the one node that knows all of them and which client asked
for which content id and when.  The offers are not signed beyond the route
they name: a client that publishes plenty of routes can name a content it
never downloaded, and the directory cannot tell what a seed holds.  A
content that nobody downloaded is still reachable from one machine.

**How it is proved.**
`engine::tests::a_content_outlives_the_publisher_that_went_offline`
publishes a content, has a first client download it from the publisher,
reads the offered route out of the directory's seed list, takes the
endpoint of the publisher out of the network, and then has a second client
download the same link: the plan and the chunks come from the seed, and
the exported bytes are the bytes of the publisher.
`node::tests::a_directory_takes_a_seed_once_and_bounded` keeps the offers
in check (a duplicate, an offer for a route nobody published, an offer for
a content the directory does not hold, and a full list),
`node::tests::the_sources_of_a_content_name_the_publisher_first` keeps the
order of the answer and the source of the announcement in check, and
`engine::tests::a_failed_source_is_dropped_and_not_asked_again` shows that a
route that failed this transfer is not handed back by a later question for
the sources.

### 3.2 The overlay of the demonstration is simulated

The default configuration starts an in-process overlay (directory, seeder,
relays), so that the application is usable without external
infrastructure.  A real deployment needs a directory operator, the
operators of the shards of the index and a set of relays.  The client part
of the protocol does not change.

**What it needs.**  A deployment of the directory, of the shards and of
the relays, and a client that talks to an overlay that runs somewhere else.

### 3.3 The operators of the shards are not deployed

The split PIR needs **two** operators that do not collude, and the
repository contains the client and the algebra, not the operators.  A
deployment that runs both shards under one roof has the privacy of a
single operator, and the client cannot tell the difference.

**What it needs.**  A description of the operator that says what it may
and may not see, and a way to run the two shards under different owners.

**How it is proved.**  The audit of the deployment, and a client that
refuses a configuration whose shards share an owner.

---

## What is not on this list

* **A classical anonymity network.**  There is no Tor, no VPN and no
  proxy, and none of them is planned: the privacy comes from the
  protocol itself, and the protocol is the thing that is built here.
* **A public BitTorrent mode.**  The public network of BitTorrent gives
  the address of the client to a tracker and to every peer of a swarm.
  A client that wants that has a different promise, a different name and
  a different repository; it does not belong in this one.
* **A tracker of the public network behind a relay.**  A relay in front of
  a tracker hides the address of the client from that tracker and not
  from the operator of the relay, and the content that is looked for is
  still named to the tracker.  That is a weaker promise than the one of
  this project, and it is not this promise.
* **An anonymity claim for the overlay that is not proved.**  Every
  property of the client is claimed in the README next to the limit that
  it has, and the properties that are not proved are named as gaps in the
  first section of this roadmap.

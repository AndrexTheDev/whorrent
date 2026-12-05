# BlackBox - anonymous torrents

BlackBox - anonymous torrents is an experimental **torrent client for
Android**: it searches for content by keyword or by magnet link, downloads
the content in chunks, keeps it and seeds it again.  What makes it
different is the network it speaks.  It is a torrent client of **one**
network and of no other: the private overlay of this project.  It never
talks to the public network of BitTorrent — no tracker, no distributed
hash table, no peer of a public swarm.

It is built around one idea: the metadata lookup and the data transfer
must not reveal who is talking to whom — not to the index, not to the
peers and not to the relays.  The exceptions are named in the
[honest limitations](#honest-limitations) section: the operator of the
local network sees the address of the client and the first hop, and the
peer that answers a request reads the identity and the address of the
client (limitation 21).

The project is a *research prototype*.  It is written to be audited, not to be
trusted blindly.  Read the [Honest limitations](#honest-limitations) section
before you rely on any of it.

---

## What it is

* A **torrent client**.  It works like one: a content is identified by an
  identifier, a magnet link names it together with the secret that unlocks
  it, the content is transferred in chunks, verified chunk by chunk against
  the plan of the content, stored, and served to other peers afterwards.
  Chunk size, batching, proofs, resume of an interrupted transfer and
  seeding are the parts of a torrent client that this one has.
* A client of **one** torrent network: the private overlay of this project.
  The public network of BitTorrent is never contacted — see
  [The one network](#the-one-network) and
  [What it is **not**](#what-it-is-not).
* An **Android application** (Kotlin + Jetpack Compose) with an English user
  interface: blind search, transfers, a privacy dashboard, an adversarial
  self test and the settings.
* A **Rust core** that implements the whole protocol.  The Android application
  only renders state; every cryptographic and network decision is taken in
  Rust and reached through a small JNI bridge.
* A **publisher** in the core and on both screens.  `Engine::publish` takes
  the bytes of a file, cuts them in the blocks of the blinded store, announces
  the plan to the directory — which hands the slot and the keywords to the
  shards of the index — and serves the content from that moment on; the
  returned magnet link is the whole answer.  The Android application has a
  screen of its own for it (a file picker, a title, the words for the blind
  search and the discoverable switch), the browser QA console has the same
  panel, and the C ABI exports `bb_publish`, `bb_served` and `bb_withdraw`
  for a consumer that does not use the Rust API.
* A **browser QA console** that runs the very same core through a WebAssembly
  binding, so the behaviour can be validated with Chromium.
* A **landing site** that carries the mark of the project and plays the same
  intro animation as the application.
* **One network.**  The client speaks the private overlay of BlackBox and
  nothing else: it never asks a tracker of the public network, never joins
  the public distributed hash table and never connects to a peer of a public
  swarm.  See [The one network](#the-one-network).
* A **roadmap** that says what comes next and in which order.  The order
  is the order of the promise: a gap in the anonymity of the overlay comes
  before a gap in its completeness, and a text that overstates what the
  client does comes before both.  See [Roadmap](#roadmap).

## What it is **not**

* It is **not** a client of the public network of BitTorrent, although it is
  a torrent client.  The difference is the network, not the kind of
  program: the same content model, the same idea of chunks, the same
  seeding — over a private overlay instead of a public swarm.  The tracker
  of a public swarm and the peers of that swarm see the address of the
  client, and the content of a public swarm is public to everybody who
  knows its identifier.  A client that keeps the promise of this project
  cannot speak that protocol, so it does not speak it at all.
* The **container format of the overlay is private**.  Its discovery, its
  transport and its format are private; no other client can join it.
* It does **not** use Tor, a VPN, a proxy or any other classical anonymity
  network.  There is no onion routing, no bridge and no exit node.
* It does **not** guarantee anonymity.  See [Honest limitations](#honest-limitations).
* It has **not** been audited by an independent party and it has **not** been
  reviewed for side channels beyond the deterministic self test.

---

## The one network

The client speaks **one** protocol: the private overlay of BlackBox.

| | the overlay of BlackBox | the public network of BitTorrent |
|---|---|---|
| network | the private overlay | the public swarm |
| container | private, blinded on the disk | ordinary, plain text on the disk |
| discovery | blind search over two shards | tracker (BEP 3 / BEP 15) and the table (BEP 5) |
| peers | compiled private route | ordinary peer protocol (BEP 3) |
| metadata | the descriptor of the content | the info dictionary of the torrent (BEP 9) |
| anonymity | the promise of the overlay | **none** |
| in this client | **yes** | **never contacted** |

The right column is not an aspiration and not a plan of a later version:
it is the list of the paths that **do not exist** in the client.  There is
no tracker client, no distributed hash table, no peer connection to a
stranger and no piece store of a public swarm anywhere in the source.  The
pipes that carry the address of a client to somebody who does not know it
are not closed behind a warning, they are not built.

A magnet link of the public network is still accepted.  The link is mapped
onto an identifier of the overlay and it is resolved **inside** the
overlay, with the blind queries of the discovery plane; the operator of a
public tracker never learns that the link was looked for.  The overlay has
to know the content: a link that it does not know is refused with a reason,
and the [roadmap](#roadmap) says what has to be built for that to stop
being the case.

Two regressions keep it that way, and both of them run in the pipeline.
`cargo test --workspace` reads the sources of the Rust workspace and fails
when a path to the public network reappears in them, and when a path that
would hand out the catalogue of the overlay or the hash of a keyword comes
back, and `python3 scripts/check-anonymity-claims.py` does the same for the
whole product — the core, the JNI bridge, the client and the site — and then
compares the texts with the code, so that no surface can promise
something that the client does not do.

---

## Architecture

The core follows the requested four layer structure (A: private discovery,
B: private transport) and adds the two operational layers around them.

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Android application (Kotlin, Jetpack Compose)                       │
│  Search · Transfers · Privacy · Audit · Settings                     │
└───────────────────────────┬──────────────────────────────────────────┘
                            │ JNI (JSON in, JSON out)
┌───────────────────────────▼──────────────────────────────────────────┐
│  Rust core                                                          │
│                                                                      │
│  Layer 1  Zero knowledge discovery                                  │
│           split PIR over two independent shards, GF(2^8),            │
│           information theoretically blind queries                     │
│                                                                      │
│  Layer 2  Embedded private transport                                │
│           safety route (sender) + private route (receiver)           │
│           → compiled route, one onion layer per hop,                 │
│           X25519 key agreement + ChaCha20-Poly1305                   │
│                                                                      │
│  Layer 3  Plausible deniability storage                             │
│           XOR blinded chunks, shared mask pool, encrypted and        │
│           blinded descriptors, forensic audit                        │
│                                                                      │
│  Layer 4  Adaptive mid latency mode                                 │
│           fixed size tunnel frames, per hop jitter, rate shaping     │
└──────────────────────────────────────────────────────────────────────┘
```

### Layer 1 — private discovery

The keyword index is split over **two independent shards**.  A query is split
into two random vectors `u_A` and `u_B = u_A XOR e_i`; shard A answers with
`XOR_j slot_j * u_j` and shard B with the same expression for `u_B`.  The
client combines both answers and recovers the requested slot.  The vector
`u_A` is drawn uniformly and without any reference to the wanted slot, so
the answer of a shard is distributed independently of the keyword it asks
for — this is the classic single server, information theoretically blind
construction over `GF(2^8)`.

This is **not** a single server PIR scheme in the strict sense: the client
talks to two operators, and the two operators must not collude.  A *single
server* lattice PIR with client hints is **not** implemented; the
configuration has no mode for it, so a caller cannot ask for one.  There is
no degraded fallback either: a single operator would learn the hash of the
keyword, and the hash of a file name is found again by trying the words of a
dictionary.  A configuration that asks for fewer than two shards is refused
with a reason.

The client does not download the keyword directory.  The catalogue of a
private overlay is not handed out: the directory is cut into buckets, the
bucket of a keyword is a public function of its hash (`bucket(h) = h mod N`),
and the client finds its keyword with a blind query over the buckets, in
exactly the same way as it asks for the slot.  An operator that is asked for
the directory gets nothing.  The two shards of the index are compared with
the commitment of their directory, which is a digest of it and hands out no
keyword.

A client that walks every bucket in turn can still rebuild the directory
for itself.  Every one of those blind queries looks like any other blind
query, so the operator does not learn which keyword the client was
interested in — but it does learn how many queries the client made, and a
client that asks for every bucket has told the operator that it took the
whole catalogue.  The catalogue is therefore expensive to collect and not
invisible while it is collected; the *interest* of a client that searches
for one word stays hidden either way.

The blind query is designed to hide the **keyword** from each non-colluding
shard. The blind query travels **inside the overlay**, the way the chunks
travel: the immediate network source is a relay, not the client. However,
the answering shard can read the sender's node identity and advertised
address in the reply path (limitation 21). It also sees query size and
timing. An advertised address is not necessarily the public source IP.

A shard that is operated *outside* of the overlay and reached over TCP —
the protocol of the command line tool `blackbox-node search` — still sees
the source address of the connection. That command refuses to connect or
resolve shard hostnames unless `--allow-direct-ip-exposure` is explicitly
provided, and warns when it is. This is consent to direct exposure, not an
anonymity feature. At the Rust API, `TcpShard::new` now refuses all requests
before hostname resolution or socket connection. Callers who accept the
risk can use `TcpShard::new_allowing_direct_ip_exposure`; that method does
not protect DNS, the source address or other network paths. Existing callers
of `TcpShard::new` must change their code to retain direct operation. The
client of the application takes the path of the overlay, where the reply
path still exposes the sender.

The client refuses to ask a shard that has no relay in front of it.  The
two halves of a route can each come up empty — the publisher of a private
route may have picked the client as its relay, and an overlay that is too
small has nobody left for a safety route — and a query that went straight
to the operator would hand it the address of the client.  Such a query is
refused with a reason instead of being sent.

The operators are not trusted to be well behaved.  The size of the index is
a number of the shard, and it decides the size of the blind query (one
scalar per slot), so the client refuses an index that announces more than
`2^20` slots — before anything is allocated.  The number of buckets of the
keyword directory is bounded as well, because it decides the size of the
blind keyword query, and a keyword that points outside of the slot vector is
refused with a reason instead of taking the process down.  The capacity of a
bucket is announced together with the number of buckets: a directory whose
buckets do not fit into the block of the protocol grows the capacity instead
of losing a keyword.

The client keeps the provider of every content that was found, so that a
magnet link without a provider can be resolved.  That cache is bounded: a
client that searches a million keywords does not fill the memory of the
process with the answers.

### Layer 2 — embedded private transport

* The **receiver** publishes a *private route*: a chain of relays that ends in
  the receiver.  The chain is sealed to the publisher and the directory, the
  directory hands it out to the senders that ask for it.  The directory
  opens it to seal it for the requester, so it learns the receiver of a
  route — that is the price of a route that is available without the
  publisher being online.
* The **sender** allocates a *safety route*: a chain of random relays that
  hides the sender.
* Both halves are combined into a **compiled route**.  The payload is wrapped
  into an onion with one encrypted layer per hop, so every relay knows only
  its immediate successor.
* The request carries a **reply path**, so the answer travels back through
  the network instead of straight to the sender.  The reply path ends at
  the sender, and it travels inside the request: the peer that answers
  reads the identity and the address of the sender.  The safety route
  hides the sender from the relays of the *request*, not from the peer
  that answers it.
* The two halves are disjoint, the reply path never reuses a forward hop: a
  node that appears on both sides would learn both endpoints.
* The **descriptor is bound to the content id** that was asked for.  The
  content id is the hash of the whole chunk plan of the descriptor — the
  index and the length of every chunk, its hash, the size of the content
  and its name — so a provider that seals the descriptor of a *different*
  content — it knows the secret of its own content and can therefore
  encrypt whatever it likes — is rejected, and a chunk that the accepted
  descriptor does not describe is never written to the disk.  Because the
  plan is part of the content id, a provider cannot change the length of a
  chunk either: the exported file always matches the content id that was
  asked for.  A descriptor whose plan does not fit together is refused
  with a reason the user can see.
* The **descriptor carries a format version**.  Version 3 binds the whole
  chunk plan into the content id, version 2 bound only the hashes of the
  chunks and the name.  The two are not compatible: a content that was
  shared with a client of version 2 has to be shared again.  A client
  refuses a descriptor of another version with a clear reason instead of
  misreading it.
* The **export is staged**.  The cleartext of a content is written to a
  temporary file next to the target and moved into place only after every
  chunk was verified against the plan.  A failure in the middle removes
  the temporary file, so a half written file of cleartext does not stay
  on the disk.  A process that is killed while it writes leaves the
  temporary file behind — it is not scavenged at startup.
* The **directory asks for work and is bounded**.  A route costs a ticket:
  the publisher draws a challenge that the directory files under its public
  key, grinds its route identifier until a digest over the challenge, the
  publisher and the identifier starts with twelve zero bits, and spends the
  ticket with the route.  The ticket is random per route and it is spent once,
  so a place in the registry costs an amount of hashing that does not fall
  when an attacker brings many identities.  The registry limits the number of
  routes, the number of routes of a single publisher and the number of bytes
  it keeps, and the book of the tickets is bounded as well.  What the price
  does **not** buy: it is paid per route id and not per identity, so an
  attacker that answers one ticket and keeps depositing the dud routes of many
  identities pays the work once and still fills the table, and a registry that
  is full still refuses the honest publisher that arrives after it.  Roadmap
  §1.2 names the observers and the residues.
* The **chunks are only served to a holder of the magnet secret**.  The
  route of a content is not a secret — the directory stores it and the
  index knows its identifier — so every chunk request carries a proof
  that the requester holds the secret of the content.  A peer that learns
  a route id therefore cannot download the content of a torrent that was
  never shared with it, unless the provider chooses to hand out the
  secret of a *discoverable* content — which is what the demo catalogue
  does, so that a blind search is able to download it.  The index of the
  requested chunk is checked as well: it is a number of the network, and
  the range of the chunk is computed with a checked multiplication, so a
  huge index is refused instead of wrapping around into another part of
  the content.
* The **reply path is bounded**.  The reply path is chosen by the sender,
  but it reaches the receiver through the network, so every peer decides
  how long it is.  The answer is wrapped into one onion layer per hop and
  every layer copies the whole onion, so a reply path of thousands of hops
  would keep the receiver busy for minutes.  A reply path of more than
  16 hops is therefore malformed and is dropped before any work is done;
  the same bound applies to every onion of the transport.  The
  diagnostics of a node keep a sample of the most recent frame sizes
  instead of one entry per packet, so a relay cannot grow the memory of
  a node without a bound either.
* The **wire format is compact and versioned**.  The messages of the tunnel
  were JSON documents, and a JSON array of bytes spends up to four
  characters per byte: a chunk of 32 KiB became 181 KiB of text, was split
  into nineteen frames of ten KiB, and every frame was wrapped into a fresh
  onion with a fresh key agreement per hop.  The tunnel carries the bulk
  data as raw bytes now.  The format is *negotiated*: a request announces
  the wire version that the sender understands, a peer that does not know
  the version answers with the JSON document of the first protocol version,
  and the format of an answer is detected by its first byte.  A new client
  can therefore still talk to an old peer and the other way round.  The
  confidentiality of the tunnel is not touched by the format: the compact
  document is encrypted and authenticated exactly like the JSON document
  was.
* The **chunks are asked for in batches**.  One message carries the request
  of several chunks and one message carries their answer, so the number of
  messages — and with it the number of delays of the mid latency shaping
  and the number of onion headers — does not grow with the number of
  chunks.  Every chunk of a batch carries its own proof of the knowledge
  of the secret, so a batch that contains a wrong proof is refused as a
  whole and a peer that may read one chunk learns nothing about the
  others.  The batch is bounded (at most 16 chunks and at most 1 MiB of
  answer), so a request cannot make a provider build an endless answer.
* The **reassembly is bounded**.  A message that does not fit into a single
  frame is split into fragments, and the receiver keeps the fragments of a
  message until the message is complete.  The buffer never reserves the
  length that the peer announces — only the bytes that really arrived are
  kept, and a fragment that arrives twice is not stored twice.  The number
  of fragments of a message, the number of messages that are reassembled at
  the same time and the memory that all the buffers may occupy are bounded
  as well, so a peer cannot make a receiver reserve gigabytes by announcing
  a huge message and then sending a few bytes.  A message that is spread
  over more fragments than that is malformed and is dropped.
* The **packet queues of the UDP transport are bounded**.  A node that is
  flooded with packets drops the ones that do not fit into its queue, the
  same way a socket drops the packets that do not fit into its own buffer.
  A queue that grows without a bound would let a peer that sends faster
  than the node processes exhaust the memory of the node.  Every packet
  that the transport cannot hand over is counted: a packet that
  disappears without a trace is a failure nobody can see.
* The **reader of the UDP socket survives its read timeout**.  The socket
  wakes up every 200 milliseconds while it waits for a packet; a reader
  that treated that as an error would stop the node from receiving
  anything after the first pause of half a second. When the last owner of
  `UdpNet` is dropped, it signals and joins the reader and writer before
  closing their cloned sockets. Queued packets are not deliberately flushed;
  an already racing send may finish and packets already sent cannot be
  recalled. Shutdown may wait on the OS and worker scheduling, and is not a
  system-wide kill switch. The in-process engine does not use this UDP
  transport.
* A **provider that does not answer fails the transfer**.  Three attempts
  in a row that reach nobody are enough: the transfer is failed with a
  reason the user can see and the user can start it again.  Without the
  counter a transfer would wait for a provider that is gone for the whole
  lifetime of the client, without ever telling anybody that it is stuck —
  and it would hold up every other transfer while it waits for a timeout.

### Layer 3 — plausible deniability storage

Every byte that reaches the disk is blinded: a chunk `s` is stored as
`s XOR r1 XOR r2 XOR k`, where `r1` and `r2` come from a **shared pool** of
random blocks that is reused by different contents and `k` is a keystream
that belongs to the chunk.  The pool has a fixed size, so the number of
blocks on the disk does not reveal how many chunks a content has, and the
keystream makes the effective mask of every chunk unique — a known plaintext
does not unblind the other chunks that share the same pair of blocks.

The keystream is derived from the **magnet secret** and from the nonce of
the chunk, not from the nonce alone.  This matters: the pool is in the clear
on the disk, so an attacker who owns it can try every pair of blocks and
compute what the chunk would look like for a file they suspect.  With a
short nonce that repeats, the remainder of such an attempt is the nonce,
which is recognisable — the attacker would be able to *confirm* that the
store holds the file they suspect and to read it.  A keystream that only the
holder of the secret can compute leaves them with bytes that do not confirm
the file they suspect.
The `disk_forensics` scenario runs that attack against the store and fails
if a pair of blocks confirms the suspected file.

The key of the store is derived from the **magnet secret**, not from the
content id: the content id is public, and a key that was derived from it
would let anybody who knows the content id compute the names of the blinded
files.  File names are the SHA3-512 digest of that secret, the descriptor is
encrypted *and* blinded (`[32 byte random padding][blinded ciphertext]`).  A
forensic analysis of the directory finds no readable name and no plaintext
chunk, and the pool of the masks does not confirm a suspected file — those
are the properties the `disk_forensics` scenario asserts.  They are not a
proof that the store is indistinguishable from random data: nobody outside
this project has audited that claim.

A store that was written by an older version cannot be read by a newer one:
the mask of a chunk is derived from the secret of the content now, so such a
store has to be downloaded again.  The hash of the descriptor protects the
user from a silent mix-up — a chunk that does not match the plan is refused
instead of being written into an exported file.

The **metadata of a content is not rewritten after every chunk**.  The file
of the descriptor holds the descriptor, the entries of the chunks live in a
**journal** that is appended to.  The journal is masked with a keystream
that is derived from the key of the content and that depends on the
position of the byte, so a record can be appended without rewriting the
file and the journal looks like the random data of the pool.  Every entry is
encrypted on its own and bound to the index of its chunk, and the decoded
index must agree with the authenticated record header. Compatible version 0
metadata embeds the chunk entries. Migration can resume an existing journal
only when its authenticated records are an exact prefix of those entries,
including duplicate indices. It appends the missing entries, then reads back
and compares every record before replacing the descriptor. A truncated,
unauthenticated, divergent or longer journal is refused without modifying
either file; keep both for recovery rather than deleting either blindly. The
read-back check does not validate chunk contents, detect a backend that lies
about reads, or prove durable storage.

The filesystem backend writes the encrypted, blinded descriptor to a unique
file in the same directory, synchronizes that file and renames it over the
destination. On Linux and Android it then synchronizes the directory. A staging
error leaves the existing descriptor untouched; rename atomicity depends on
the filesystem and platform. If the post-rename directory synchronization fails,
the call reports an error **after the descriptor was replaced**; its durability
is uncertain, so inspect the store before retrying. Failed cleanup or a crash
can leave a temporary encrypted file. The in-memory backend replaces it under
a lock; a custom backend using the default method can still tear writes.

For a version 0 migration with entries, the filesystem backend now synchronizes
the staged journal before replacing the descriptor; on Linux and Android it
also synchronizes the journal's directory before replacement. A failure at
this barrier leaves the old descriptor and the staged journal in place; a
later attempt can resume only if the journal is a complete matching prefix.
On other platforms the directory is not synchronized; custom backends can use
the default no-op barrier. Regular journal appends do not use this migration
barrier.

This is **not a proven crash-safe migration**: directory synchronization after
rename is only attempted on Linux and Android, and persistence depends on the
filesystem, platform and hardware. Ordinary chunk and journal writes have their
own durability limits. No power-loss test proves durability. Concurrent changes
to the same store must be serialized by the caller, including across processes.
Keep a backup before migrating.

### Layer 4 — adaptive mid latency mode

Tunnel frames are padded to a fixed size (10 KiB by default), so the packet
sizes on the wire do not depend on the payload.  On top of that the sender
paces its packets and adds jitter, so the *timing* of a transfer does not leak
the size of the content either.  The **number** of the frames does: every
chunk of a transfer is an answer, and a session that is counted by its frames
describes the transfer inside it.  The core has the mechanism against that —
a node can fill its sessions up to a level of its own with *cover frames*,
which are as long and as random as a padded frame, are dropped by the
receiver before any buffer is allocated and never complete a message — and
the engine can switch it on: `EngineConfig::cover_frames` is the level of one
session, the client opens a session before the first request of a round of
the transfer and closes it after the last one.  A value of one is refused (it
would make every message a session of its own, and the count would follow the
transfer again), and the level is capped at 512.  The default is **zero**, and
a node that is not asked for cover traffic sends none.  The core names the
level it recommends for this protocol version — a session wide enough for a
whole round of a transfer, one batch of chunks plus the request and the answer
(`RECOMMENDED_COVER_FRAMES`) — and the diagnostics carry it next to the level
that is actually in force, so a surface offers the number of the protocol and
not a constant of its own.  Both clients the project ships offer the setting:
the settings screen of the Android application reads the number as it is
written (zero, or at least two — the core refuses a session of one frame) and
the browser QA console does the same, and both say what the trade is, because
every cover frame is a real packet over a real route.  A client that leaves
the field at zero still has the count of the frames of its transfer follow the
transfer.  The levelling covers the side of the **client**: a provider cannot
know where a round of a client starts, so the frames of its answers are still
one per answer.  The invariants are checked by
`node::tests::the_number_of_the_packets_of_a_session_does_not_describe_the_transfer`,
`node::tests::a_round_of_chunks_is_one_session_of_cover_traffic` (two rounds
of a different size are the same count from the client),
`engine::tests::the_frames_of_a_download_do_not_describe_the_transfer` (a
download of the engine lands on the grid) and
`engine::tests::the_recommended_level_of_cover_traffic_covers_a_whole_round`
(the recommendation is a level for a round and the diagnostics name it).

The configuration of the engine is checked before anything is allocated: the
frame size (64 bytes to 1 MiB), the number of nodes of the overlay (at most
64) and the number of index shards (at most 32) are refused with a reason if
they are out of range.  A configuration that asks for a frame size of a
gigabyte would cost one allocation of that size per frame, and a
configuration that asks for a million nodes would reserve a million keys and
queues — neither is a value the engine honours.  A configuration that asks
for fewer than two index shards is refused as well: the split PIR is only
private with two independent operators, and a client that was raised to two
shards in silence would believe in a privacy it does not have.  The
discovery client also refuses two shards that provably reach the same
operator (the same backend twice, the same address, the same overlay node,
the same in-process database) before anything is contacted; collusion
between distinct operators cannot be detected and stays the property of
the deployment.  Every index
shard needs a node of the overlay of its own — the blind query travels
through the overlay, and a shard that was reached directly would see the
address of the client — so an overlay that is too small for its shards is
refused with a reason as well.

The engine also refuses a configuration that asks it to run without its
in-process overlay (`overlay: false`): the directory answers the blind
queries and the seeder serves the chunks, and a client that connects to a
directory that runs somewhere else is not implemented yet.  The switch is
refused with a reason instead of being silently ignored.

---

## Repository layout

```text
ROADMAP.md                 what comes next and in which order
core/                      Rust workspace
  crates/blackbox-core/    the protocol core (discovery, transport, storage, engine, simulator)
    include/blackbox.h     the header of the C ABI of the core
  crates/blackbox-ffi/     JNI bridge for the Android client
  crates/blackbox-node/    command line front end (demo, bench, selftest, search, index, wipe, panic-probe, info)
  crates/blackbox-wasm/    WebAssembly binding for the browser QA console
android/                   the Android application (Kotlin, Jetpack Compose)
web/                       the site: the landing page and the browser QA console
assets/brand/              the mark of the project and the intro animation
assets/brand/source/       the delivered animation, the source of the brand
tools/build_brand.py       builds every artefact of the brand
tools/check_rust_syntax.mjs  balances the delimiters of a Rust source for environments without a Rust toolchain (not a compiler)
.github/workflows/ci.yml   the build and validation pipeline
scripts/emit-annotations.py  turns cargo logs into compact check annotations
scripts/check-abi.py       checks the header of the C ABI against the crate
scripts/check-annotations.py  proves that the reader of the build log works
scripts/check-anonymity-claims.py  checks that the sources speak one network and that the texts do not overstate the privacy
```

---

## The brand of the project

The icon of the launcher, the mark of the landing site and the intro of the
application are three views of **one** geometry: an open package seen from
above, with a download arrow that drops into the opening.

The geometry is not written down in the code, it comes from the delivered
animation: `assets/brand/source/logo-intro.json` is the source of the whole
brand.  `tools/build_brand.py` reads it, works out where every piece of the
mark ends up and writes the artefacts that are deployed.  A change of the
mark therefore has to be made once and every artefact follows:

```bash
python3 tools/build_brand.py          # write the artefacts
python3 tools/build_brand.py --check  # fail when they are out of date
```

The palette is read from the animation as well, so the colours of the page,
of the launcher icon and of the client cannot drift away from the
animation either.  The check above fails when they do.

The script writes

| artefact | purpose |
| --- | --- |
| `assets/brand/blackbox-mark.svg` | the mark of the project |
| `assets/brand/blackbox-logo-intro.json` | the intro animation |
| `android/app/src/main/res/drawable/ic_launcher_{foreground,background}.xml` | the adaptive icon |
| `android/app/src/main/res/mipmap-anydpi*/ic_launcher*.xml` | the icon of the launcher |
| `android/app/src/main/res/raw/blackbox_logo_intro.json` | the intro of the application |
| `web/brand/mark.js` | the mark and the timeline for the landing site |
| `web/brand/blackbox-logo-intro.json` | the intro of the landing site |

The animation is deployed twice and both copies are written from the same
bytes, so the intro of the page and the intro of the application cannot
drift apart.  The pipeline checks that with `tools/build_brand.py --check`
and the browser tests check it a second time.

The application shows the intro **once**, on the very first start of an
installation, and hands over to the client as soon as the animation is
over.  It never blocks: the animation is given eight seconds, a failing
animation is skipped and the screen can be tapped to go on.  The landing
page plays the same animation with the same rules.

---

## Building

### The Rust core and the command line

```bash
cd core
cargo build --workspace
cargo test --workspace

# the adversarial scenarios
cargo run -p blackbox-node -- selftest

# the loopback demonstration (search, transfer, forensic audit)
cargo run -p blackbox-node -- demo

# the throughput of a transfer (messages, packets, bytes on the wire)
cargo run -p blackbox-node -- bench

# the proof that the build unwinds a panic (the release build has to do it)
cargo run --release -p blackbox-node -- panic-probe

# start two local demo shards in separate terminals
cargo run -p blackbox-node -- index --port 9000
cargo run -p blackbox-node -- index --port 9001

# In a third terminal: direct TCP search requires explicit consent.
# Remote shards see the connection's source IP; hostnames may resolve locally.
cargo run -p blackbox-node -- search --allow-direct-ip-exposure --shard 127.0.0.1:9000 --shard 127.0.0.1:9001 ubuntu
```

The two local demo shards are not independent operators. They demonstrate
the protocol, not the non-collusion assumption needed for split-PIR privacy.
The flag is required for every direct CLI search, including loopback searches.

Every command names an argument that it does not understand: a command
that ignores an argument that was typed runs something that the caller did
not ask for, and the caller has no way of knowing that the argument was
dropped.  The commands that take no argument at all (`demo`, `bench`,
`selftest`, `panic-probe`, `info`) say so as well.

The versions of the dependencies are pinned in `core/Cargo.lock`, and the
pipeline builds with `--locked`: a build that resolves a new version of a
dependency on its own is a build whose bytes nobody audited.  The file of
the lock is published with every run of the pipeline, so that the reader
of a run knows which versions produced the artefacts of that run.

### The Android application

The application needs JDK 17 and the Android SDK (platform 34, build tools
34.0.0).  A Gradle wrapper is included.

```bash
cd android
./gradlew assembleDebug
# the APK is written to app/build/outputs/apk/debug/app-debug.apk
```

The native library is **not** checked in.  It is built with
[`cargo-ndk`](https://github.com/rust-embedded/cargo-ndk) and packaged into
`app/src/main/jniLibs/<abi>/`:

```bash
cargo install cargo-ndk --locked
cd core
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o ../android/app/src/main/jniLibs build -p blackbox-ffi --release
```

Without that step the application starts, but every call into the core fails
with an `UnsatisfiedLinkError` — the UI shows the error instead of silently
pretending to work.

The client asks for one permission: the network.  The state of the network
is not asked for, because the client does not read it.  The backup of the
application is switched off, so that the blinded store is not copied
somewhere else by the system.  The transfer from one device to another is
a separate switch on Android 12 and later: the rules of the extraction
(`res/xml/data_extraction_rules.xml`) exclude every domain from it as
well, because the data of the application is copied to the new device
without the permission of the user.

The numbers of the settings screen are read as they are written.  A shard
count that is too small and a rate that is not a number are named on the
screen, and the engine is not restarted with a value that the user did not
ask for.  A count that the core refuses (more shards than it can work with)
is refused by the core, and its reason is shown.

The numbers of the privacy screen are the ones of the last read.  A read
that failed says so on that screen, otherwise the user reads stale numbers
as the state of the engine now.  The screens of the search and of the
transfers say the same about a read that did not answer: they do not claim
that the index found nothing and that the disk is empty, because nobody
knows that after a failed read.

Every reason belongs to the operation that produced it.  The client used
to keep one reason for all of them: a failed read of the transfers then
said on the screen of the search that the *search* did not answer, and a
search that was refused said on the screen of the transfers that the list
of the transfers could not be read.  The user read a reason that belonged
to another operation and had no way of knowing that.  The reasons are
kept per subject now — the search, the addition of a torrent, the list of
the transfers, a command of a transfer, the diagnostics, the start of the
engine, the erasure of the store and the self test — and every screen
reads the reasons of its own subjects.

The client opens on the screen of the search, so a reason that stops the
engine from running is named there as well: a search that cannot work
says why it cannot work, otherwise the user is left with a button that
does nothing and a reason that is hidden behind another screen.

### The site and the browser QA console

The site of the project has two pages: the **landing page** at the root of
the server (`/`) and the **QA console** under `/index.html`.  Both are
served by the same dependency free static server.

```bash
cd core
wasm-pack build crates/blackbox-wasm --target web --out-dir ../../../web/pkg --release

cd ../web
npm install
npx playwright install chromium
npm test          # starts the site and drives it with Chromium
```

The landing page needs the WebAssembly bundle only for the link to the
console; the console itself needs it to start the core.

The server hands out the files of the site and nothing else.  The
directory of the console holds the dependencies of the test suite, the
tests and the reports of the runs, and a server that hands them out
publishes the working directory of the person who started it.  A path
that leaves the directory is refused, and a path that stays inside it
but is not part of the site does not exist.

The engine of the console lives in the memory of the WebAssembly module.
An engine that is replaced by a restart of the settings is stopped and
released, otherwise a console that is restarted a few times would grow
without a bound.  A restart that the core refuses names the reason and
leaves the engine that runs alone: a console that ignored the refusal
would keep the old engine and say nothing about it.

---

## Validation

Everything below runs in the GitHub Actions pipeline
(`.github/workflows/ci.yml`); the runner is the only machine in this
environment that can compile Rust, Kotlin and WebAssembly.

| Pipeline step | What it proves |
|---|---|
| `cargo build --workspace --all-targets` | the whole workspace compiles |
| `cargo test --workspace` | the unit tests of every layer (PIR algebra, onion routing, framing, blinding, magnet parsing, JSON models) and the regression that the sources of the workspace carry no path to the public network |
| `cargo build --workspace --release` | the profile that ships compiles, with its own settings |
| `blackbox-node panic-probe` | the release build unwinds a panic: the boundary of the core can catch it instead of aborting the process of the caller |
| `cargo clippy --workspace --all-targets` | the linter is clean over the whole workspace (the step is advisory, so a finding does not fail the pipeline) |
| `cargo fmt --all -- --check` | the formatter would not change a single line of the sources (the step is advisory: the sources carry the shape of an older version of the formatter, and the report names the places where the two differ) |
| `blackbox-node selftest` | the adversarial scenarios hold |
| `blackbox-node demo` | the full loop (blind search → descriptor → chunk transfer → forensic audit) works |
| `blackbox-node bench` | the traffic of a transfer is measured and published as a notice of the run |
| `cargo ndk … build -p blackbox-ffi` | the native core compiles for `arm64-v8a`, `armeabi-v7a` and `x86_64` |
| `./gradlew assembleDebug` | the Android application compiles and packages the native libraries |
| `./gradlew test` | the unit tests of the Android client run on the JVM (the lifecycle of the engine among others) |
| `wasm-pack build` + `npx playwright test` | the core runs inside Chromium: blind search, a transfer over the private route, the blinded store and the self test are validated in a real browser |
| `npx playwright test tests/server.spec.js` | the static server of the site stays inside its directory, serves the landing page at its root, survives a malformed request and hands out the files of the site only |
| `npx playwright test tests/landing.spec.js` | the landing page shows the mark of the brand, plays the intro and survives an animation that cannot be loaded |
| `npx playwright test tests/brand.spec.js` | the icon of the launcher, the mark of the page and the two copies of the intro animation are the ones that the generator writes |
| `python3 tools/build_brand.py --check` | the artefacts of the brand are in sync with their description |
| `python3 scripts/check-annotations.py` | the reader of the log of a failed build names the diagnostics of cargo, of the Kotlin compiler and of Gradle: a failure that is only visible as a summary is a failure that nobody can act on |
| `python3 scripts/check-publish-lockfile.py` | the publisher of the lockfile writes the file of the lock: the versions of the dependencies of a run are published with the run, so that the reader of the run knows which versions produced the artefacts |
| `python3 scripts/check-abi.py` | the header of the C ABI declares every function that the crate exports: a consumer that reads the header never reads a header that lies about the library |
| `python3 scripts/check-anonymity-claims.py` | the sources of the product speak one network: no tracker client, no distributed hash table and no peer of a public swarm, and the texts of the project do not overstate the privacy |

### The C ABI of the core

`blackbox-core` exposes a small C ABI (`bb_alloc`, `bb_free`, `bb_engine_start`,
`bb_search`, `bb_add_torrent`, `bb_publish`, `bb_served`, `bb_withdraw`,
`bb_wipe`,
`bb_last_start_failure`, …) for the consumers that cannot use the Rust API.  The header of that ABI is
`core/crates/blackbox-core/include/blackbox.h`: it declares every function
with its contract, and the pipeline checks that the header and the crate
that exports the functions agree, so that a consumer never reads a header
that lies about the library.
Every answer of the ABI is a JSON document that says whether the call
worked, so a caller never has to guess whether an empty answer is an empty
result or a failure.  A start that the core refuses answers with `-1`, and
the reason of the refusal is asked for with `bb_last_start_failure`: a
configuration that the core cannot honour has to be named, otherwise the
user does not know what to change.  A caller that starts engines from
several threads uses `bb_engine_start_reasoned` instead: the reason travels
with the refusal, so the caller gets the reason of its own refusal and not
the reason of a refusal that happened in between.  Every
function that reads a buffer of the caller or writes through a pointer of the
caller is `unsafe` and documents the contract that the caller has to uphold —
a pointer that is not valid is undefined behaviour, and the type system says
so.  The Android client does not use that ABI: the JNI bridge of
`blackbox-ffi` calls the Rust API directly and only converts the answer into
a JSON string.  The bridge offers the same two ways of learning the reason
of a refusal: `nativeStart` answers with the handle alone, and
`nativeStartReasoned` carries the reason of the refusal with the refusal.

### The boundary between the core and the application

Two boundaries carry the risk of the whole project, and both are guarded.

**A panic must not reach the boundary.**  A panic that unwinds out of a
function of a foreign function interface aborts the whole process of the
application: one poisoned lock or one failed assertion would kill the client
without a reason and without a chance to save the state of the user.  Every
entry point of the C ABI and of the JNI bridge therefore runs its body inside
`blackbox_core::guard`, which turns a panic into an ordinary error answer.
The workers of the engine (the polling of the overlay and the transfer
worker) survive a panic as well: they carry on with the next round and the
reason is shown to the user.

**A failure must not be swallowed.**  Every native call of the Android
client goes through `NativeBridge`, which turns the two ways a call can fail
— the native library is missing, the call itself failed — into a message on
the screen.  The answer of the core says whether a command worked; a command
that was refused (a pause of an unknown transfer, a cancellation that could
not remove the blinded data) reaches the user instead of disappearing.

### The blinded store outlives the engine

The store of the engine lives on the disk and is not bound to the life of the
engine.  A restart of the client, a change of the privacy level or a crash
leave files behind that the engine does not know any more — and such a file
cannot be removed with the cancellation of a transfer, because the key that
addresses it is derived from the secret of the content.  The way out is the
wipe: `Engine::wipe_store` removes every file of the store and forgets the
transfers.  It is reachable from the settings of the Android client, from
the settings of the browser QA console and from the command line
(`blackbox-node wipe [directory]`).  The command erases, it does not create: a
path that was typed wrong leaves no directory behind.

### The index shard of the command line is bounded

`blackbox-node index` serves the split PIR of the demo over TCP.  Every
connection costs a thread, so the number of the connections that are served
at the same time is bounded: a client that opens thousands of them is
refused instead of exhausting the process.  The length of a request comes
from the network and is bounded as well, the body is read in pieces instead
of being reserved, and the answer of a shard names the operation it belongs
to — an answer of another operation is refused by the client instead of
being read as the answer of the query.

The shard answers nine operations: the number of the slots (`0x01`), a
blind query over the slots (`0x02`), the commitment of the slot vector
(`0x05`), the public parameters of the keyword directory (`0x06`), the
commitment of the keyword directory (`0x07`), a blind query over the
buckets of the keyword directory (`0x08`), the slot of a content id
(`0x09`), the announcement of a slot of the directory (`0x0a`) and the
withdrawal of a slot (`0x0b`).  The commitments are digests: they
reveal nothing about the slots or about the keywords, and they let the client
see that the shards hold the same index before it asks for anything.  The
lookup of a content id is not blind — the id travels in the link that the
client pasted — and it answers with the slot of the content, with nothing,
or with the marker of a withdrawal, so a client tells a content that nobody
announced from one that its publisher took back.  The announcement and the
withdrawal are handed over by the directory in one order and never by a
client: a slot that a client wrote would race with the next publisher and
the two shards would commit to two indexes.  The withdrawal appends a slot
of the same content id with the withdrawal flag and moves nothing, because
the position of a slot is the PIR index and the commitment covers the slot
vector.

The first version of the protocol had two more operations: the public
keyword directory (`0x03`) and the slot of a keyword hash (`0x04`).  They are
gone — a shard that is asked for them answers with an empty body — and the
magic of the protocol names the version, so a client of the first version and
a shard of the second one do not talk to each other.  The catalogue of a
private overlay is not handed out to anybody.

The two shards of a split PIR query are drawn at random for every query,
so that the operator cannot correlate the queries by the shard that was
chosen.  The draw is a reduction of a 64 bit number of the generator, and
a reduction is only fair when the number of the draws that are used is a
multiple of the bound: the remainder of the division would land on the
first values of the range every time and give them a slightly larger
probability.  The draws of the tail of the generator are therefore thrown
away and the generator is asked again.  The bias of a reduction of a 64 bit
number is tiny, but it costs nothing to remove it.

### The forensic audit is not repeated for the same bytes

The forensic audit reads **every** file of the store, hashes it and searches
it for the plaintext of the known contents.  The client reads the
diagnostics of the engine every second, so the audit used to read the whole
store every second — the battery of the phone paid for a check whose answer
could not have changed.

The store carries a version that is raised by every write, and the engine
keeps the report of the last audit together with the state it describes:
the version of the store, the hashes and the names it looked for.  The
audit is computed again as soon as one of them changes — a chunk that was
stored, a content whose descriptor was resolved, a transfer that was
cancelled or a wipe — and not before.  The report therefore always
describes the bytes that the engine has written.

### The adversarial self test

`blackbox-node selftest` runs the deterministic scenarios inside the
simulator (no sockets are opened, the network is fully reproducible):

| Scenario | Attack | Invariant |
|---|---|---|
| `sybil_eclipse` | 30 % of the nodes swallow every packet | the descriptor resolves over at least one disjoint, honest path |
| `disk_forensics` | a transfer ends in a crash with a torn write, and the pool of the masks is attacked with a suspected plaintext | no file of the store contains a plaintext chunk or a readable name, the torn write is detected, the pool does not confirm the suspected file |
| `liveness_leak` | a malicious node watches for direct packets | the client never contacts a relay of the private route or the destination directly |
| `padding_frames` | traffic of very different sizes | every tunnel frame has exactly the same length |
| `descriptor_substitution` | the provider serves the descriptor of another content | the descriptor has to match the content id that was asked for, a forged descriptor and a descriptor with changed chunk lengths are rejected as well |
| `route_flood` | 24 identities flood the directory with routes, each of them asking for a ticket and grinding its identifier | every place cost the work of a ticket, a forged ticket, an identifier without the work and a spent ticket are refused, the registry stays inside its bounds, and the places of the honest publishers are byte for byte the ones they held before the flood |
| `chunk_access` | a peer knows the route of a content but not its secret | the chunks are only served to a peer that proves the knowledge of the secret |
| `reply_path_flood` | a peer asks for a reply path of thousands of hops | the malformed request is dropped, the node builds no onion for it and stays responsive |
| `relay_to_a_stranger` | a layer names a host that is not a node of the network | the relay drops the packet, counts the drop, forwards nothing and keeps serving the overlay |
| `reply_path_to_a_stranger` | a reply path names a host that is not a node of the network | the request is refused and counted, the provider sends no packet to the host of the attacker and keeps serving the overlay |
| `packet_count` | three transfers of a very different size, with and without cover traffic | without cover the count of the frames follows the transfer; with cover the two transfers that fit into one session produce the same count, and every count is a multiple of the session, which the scenario measures as twice the cost of one chunk; the count is the one of the client, and the answers of the provider are frames of their own |

### The throughput regressions

The transport and the store have their own regressions, they are part of
`cargo test --workspace`:

| Regression | What it proves |
|---|---|
| `wire::tests::a_chunk_is_smaller_in_the_compact_format` | the compact format is at least three times smaller than the JSON document, and the bytes survive the round trip |
| `wire::tests::the_two_formats_describe_the_same_chunk` | a client of the second version reads the answer of a peer of the first version and the other way round |
| `wire::tests::a_batch_with_trailing_bytes_is_refused` | a peer cannot smuggle data past the decoder with trailing bytes |
| `wire::tests::a_batch_that_announces_too_many_chunks_is_refused` | a peer cannot make the receiver reserve the memory of a huge batch |
| `wire::tests::a_batch_that_announces_too_many_bytes_is_refused` | the size of a batch is bounded on the receiving side as well |
| `wire::tests::a_descriptor_with_an_unknown_flag_is_refused` | an unknown flag of the compact format is refused |
| `wire::tests::a_message_that_announces_the_largest_length_is_refused` | a peer that announces `0xffffffff` bytes is refused: on a 32 bit target the length used to be added to the offset of the message, and the addition wrapped around |
| `wire::tests::a_malformed_message_never_panics` | the bytes of a message are chosen by the peer that sends it, and none of them makes the decoder slice out of the message |
| `wire::tests::a_blind_query_survives_the_round_trip` | the blind query is the biggest request of the protocol: it travels as raw bytes instead of as a JSON array, and the bytes survive the round trip |
| `wire::tests::a_blind_answer_survives_the_round_trip` | the answer of a blind query is the block of one bucket, and it travels as raw bytes as well |
| `wire::tests::a_truncated_blind_query_is_refused` | a truncated blind query is refused instead of being sliced out of the message |
| `node::tests::the_compact_format_is_negotiated` | a peer of the first protocol version still gets the JSON answer, a peer that announces the compact format gets the cheap one |
| `node::tests::the_two_generations_of_the_protocol_talk_to_each_other` | both generations of the protocol receive the chunk itself, the old one as a JSON document and the new one in the compact format |
| `node::tests::an_answer_that_the_compact_format_does_not_know_falls_back_to_json` | an answer that the compact format does not know is written as a JSON document and the peer still receives it |
| `node::tests::a_batch_of_chunks_is_answered_in_one_message` | the chunks of a batch travel in a single answer |
| `node::tests::the_number_of_the_packets_of_a_session_does_not_describe_the_transfer` | with cover traffic a transfer of one batch and a transfer of five batches send the same number of frames, and the difference is carried by cover frames; without the setting the count follows the transfer |
| `node::tests::a_round_of_chunks_is_one_session_of_cover_traffic` | a round of one chunk and a round of two chunks are the same count from the client, the round lands on the grid of the session, and the message that the smaller round has less is one more cover frame |
| `engine::tests::the_frames_of_a_download_do_not_describe_the_transfer` | a download of the engine with cover traffic lands on the grid of the session, the same download without the setting does not |
| `engine::tests::a_session_of_one_frame_is_refused` | a level of one (every message its own session) and a level above the cap are refused with a reason |
| `engine::tests::the_recommended_level_of_cover_traffic_covers_a_whole_round` | the recommended level of a session is a batch of chunks plus the request and the answer, the engine accepts it, and the diagnostics name the level in force next to the recommendation |
| `node::tests::a_cover_frame_is_dropped_by_the_peer_and_opens_no_session` | a cover frame is counted and dropped by the peer, is not answered and leaves no reassembly buffer |
| `transport::tests::a_cover_frame_never_completes_a_message` | a cover frame is dropped before any buffer is allocated and survives the encoding round trip, and a message of the same channel still arrives |
| `node::tests::a_batch_with_a_wrong_proof_is_refused` | a batch that contains a wrong proof is refused as a whole |
| `node::tests::a_batch_that_is_too_large_is_refused` | the batch is bounded, a request cannot make a provider build an endless answer |
| `node::tests::the_registry_of_the_directory_is_bounded` | the registry of the directory stays inside its bounds and the answer of a node list is capped |
| `node::tests::a_packet_that_cannot_be_understood_is_counted` | a malformed packet is dropped without an answer, but it is counted: a packet that disappears without a trace is a failure nobody can see |
| `node::tests::a_relay_drops_a_packet_that_names_a_node_it_does_not_know` | a relay forwards to the nodes of its own routing table: a packet that names a node it does not know is dropped and counted, and nothing reaches the host of the attacker |
| `node::tests::a_relay_forwards_to_a_node_of_its_own_routing_table` | the other side of the same rule: a relay that knows the next hop forwards the packet to it |
| `node::tests::relaying_is_refused_by_default_before_the_routing_table_is_consulted` | a node that never opted into relaying drops the layer silently, counts the refusal in `relays_refused` and sends nothing, even when it knows the next hop |
| `node::tests::answering_is_refused_by_default_before_the_reply_path_is_looked_at` | a node that never opted into answering drops the request silently, counts the refusal in `answers_refused` and sends nothing, whatever the reply path of the request looks like |
| `node::tests::a_request_whose_reply_path_starts_at_a_stranger_is_refused` | the receiver of a request answers over a hop that it knows: a reply path that starts at a host of the choice of the peer is refused, counted and not answered |
| `node::tests::the_answer_of_a_peer_carries_the_identity_of_the_sender` | the reply path ends at the sender and travels inside the request: the peer that answers reads the identity and the address of the sender, and the header of the answer carries them to the relays of the reply path (limitation 21) |
| `node::tests::serving_copies_are_wiped_on_drop_and_on_partial_batch_error` | owned serving buffers are zeroed before release on normal drop, a simulated send error and partial-batch failure; this does not cover every copy in process memory |
| `node::tests::malformed_compact_batches_wipe_partially_decoded_chunks` | partially decoded chunks are wiped on truncation or trailing-byte errors, without changing successful decoding |
| `node::tests::undeliverable_responses_wipe_their_chunks` | chunks are wiped when no requester is waiting or its channel is disconnected; successful delivery remains intact |
| `node::tests::queued_responses_are_wiped_if_the_receiver_is_dropped` | chunks in an accepted but abandoned channel message are wiped when the receiver is dropped |
| `engine::tests::unexpected_chunks_in_descriptor_responses_are_wiped` | unexpected single and batched chunk answers to a descriptor request are wiped by sender and receiver |
| `engine::tests::unexpected_chunks_in_shard_responses_are_wiped` | unexpected chunk answers to a shard query are wiped by sender and receiver |
| `engine::tests::the_payload_of_a_seed_is_wiped_when_the_last_copy_is_dropped` | the cleartext of a seeded content is guarded: the copy a serve takes and the content itself are zeroed before release, on a withdrawal as well, and the source of a copy is not touched |
| `engine::tests::a_seeded_payload_is_never_printed` | the payload of a seed is never formatted into a log line or a panic message; the only ways out of the guard are the reading slice and an explicit pass |
| `discovery::tests::the_blind_queries_wipe_their_vectors_answers_and_plaintext` | the scalar vectors (which name the bucket or the slot when combined), the answers of the shards, the reconstructed block and the raw slot are zeroed before release; the returned slot stays intact |
| `discovery::tests::a_failed_blind_query_wipes_its_vectors` | a shard that fails leaves no query behind: both scalar vectors, and a first answer that already arrived, are wiped |
| `transport::tests::a_dropped_reassembly_wipes_its_fragments` | the pieces of a fragmented message hold its plaintext: a dropped reassembly buffer zeroes them before release |
| `transport::tests::a_reused_message_id_wipes_the_previous_fragments` | a message id reused with another length wipes the fragments of the first message before the new message starts |
| `transport::tests::an_evicted_message_wipes_its_fragments` | a peer that vanishes half way through a transfer leaves no plaintext behind: eviction wipes the pieces, and so does the drop of the receiver |
| `transport::tests::a_message_spread_over_too_many_fragments_wipes_what_arrived` | the refusal of an over-scattered message wipes the pieces that arrived before the buffer is released |
| `node::tests::an_inbound_request_leaves_no_cleartext_behind` | the payload of the unwrapped onion layer, the payload of the decoded frame and the reassembled message hold the request of the peer in cleartext: all three are wiped as soon as their decoding is done, and the node still answers |
| `node::tests::an_outbound_request_leaves_no_cleartext_behind` | the serialized request and every padded frame made of it are wiped as soon as the onion exists - also when the request times out without an answer |
| `transport::tests::wrap_onion_wipes_the_layers_it_supersedes` | building an onion seals the payload once per hop: every superseded layer (the first is the plaintext itself) is wiped as soon as the next layer exists |
| `crypto::tests::dropped_keys_leave_no_key_material_behind` | a dropped key pair zeroes its secret, a dropped cipher its key, and a generated pair wipes its seed as soon as the pair has copied it |
| `transport::tests::onion_layers_leave_no_key_material_behind` | every hop of an onion wipes the shared secret and the layer key as soon as the cipher exists, and the cipher and the ephemeral pair when the layer is built; unwrapping wipes its own key material the same way |
| `node::tests::a_request_round_trip_leaves_no_key_material_behind` | a request and its answer derive key material on both sides: every shared secret, session key, layer key and cipher copy is wiped exactly once, and the sessions table gives its entry back when the answer arrives |
| `node::tests::a_blind_query_leaves_no_scalars_or_answers_behind` | the scalars of a blind query and the answer of the shard are wiped on both sides of the overlay: the envelope clone and the handed-over payload of the sender, the parsed copy and the built answer of the shard; the answer of the caller stays intact |
| `node::tests::a_refused_blind_query_wipes_its_scalars` | a blind query that announces more scalars than the protocol allows is refused, and the refusal wipes the scalars like every other path |
| `node::tests::undeliverable_responses_wipe_blind_answers_and_descriptor_secrets` | a blind answer and the secret of a descriptor are wiped when no requester is waiting; the descriptor blob is ciphertext and stays untouched |
| `node::tests::an_answered_request_forgets_who_asked` | the reply path of a request ends at the sender: the envelope clone of the requester, the parsed path of the answering node and the route hops built from it are wiped, and the answer still arrives |
| `node::tests::a_refused_request_forgets_who_asked` | a node that refuses to answer wipes the reply path of every attempt as well |
| `node::tests::an_unresolvable_reply_path_is_wiped_before_the_refusal` | a reply path whose first hop is not in the routing table is wiped before the refusal is returned |
| `torrent::tests::sealing_and_opening_a_descriptor_leaves_no_key_material_behind` | the descriptor is the cleartext of a provider answer: sealing and opening wipe the local copy of the derived key, and the descriptor survives both ways |
| `node::tests::a_publisher_announces_a_descriptor_and_a_client_fetches_it` | a publisher outside of the engine announces a content, the directory holds it sealed and hands it out, and the client opens the plan with the secret of the magnet |
| `node::tests::a_publisher_withdraws_its_content_and_another_one_cannot` | a publisher withdraws its own content — the registry, the alias and the index answer are gone — while a second publisher that tries the same is refused, and a repeated withdrawal is answered like the first |
| `node::tests::a_taken_public_alias_is_refused_and_the_first_content_keeps_its_id` | the first claim of a public alias wins; the second publisher is refused and the content id and blob of the first one do not change |
| `node::tests::a_content_of_another_publisher_cannot_be_taken_over` | a second publisher that builds its own envelope is refused by the directory for a content id that is already taken, so the plan of a content cannot be replaced |
| `torrent::tests::the_length_of_a_sealed_descriptor_does_not_describe_the_content` | a sealed descriptor is padded to a fixed step, so two plans of a different size give one answer length and a bigger plan leaks at most one step of its size |
| `torrent::tests::every_sealed_descriptor_keeps_the_same_length_across_sealings` | two sealings of one plan are the same length and never the same blob; the padding behind the document is random, so the end of the document is not visible |
| `torrent::tests::a_descriptor_of_the_first_format_still_opens` | a descriptor that an older seeder sealed without padding still opens |
| `torrent::tests::a_padded_blob_with_a_length_beyond_its_plaintext_is_refused` | a sealed blob whose length field points beyond its plaintext is refused with a reason instead of failing on a slice |
| `torrent::tests::the_public_alias_is_part_of_the_content_id` | a content that is reachable under a public identifier carries the alias in its descriptor and in its content id; a descriptor that claims an alias without covering it is refused, and an empty alias is not an identifier |
| `torrent::tests::a_descriptor_that_does_not_open_wipes_its_key` | a wrong secret produces a key that is wiped as well, so the refusal leaves no key material behind |
| `crypto::tests::deriving_a_key_wipes_the_material_it_is_built_from` | every hash of a derivation wipes its three prepared blocks, every round wipes its derived block, the pseudo random key is wiped once, and the intermediates are counted apart from the keys; the derived key is unchanged |
| `crypto::tests::a_keystream_block_wipes_the_key_material_of_its_hash` | one keyed hash wipes its padded key block, its inner and its outer block, and returns the same digest as before |
| `storage::tests::the_names_of_a_store_are_derived_from_the_key_and_stay_stable` | the names of a store stay stable across runs and apart between contents; the buffer they are hashed from is guarded |
| `transport::tests::a_layer_names_the_next_hop_of_the_choice_of_the_sender` | the layer that an attacker builds is built by the same code that builds a layer of the overlay |
| `net::tests::the_transport_counts_the_packets_that_it_could_not_hand_over` | a packet that the transport cannot hand over never reaches the node, so the transport counts it itself: the sender does not believe that a lost packet left the machine |
| `storage::tests::chunk_keystream_keeps_its_format_without_growing_past_the_target` | partial keystream blocks preserve the stored format without growing the output past its requested length |
| `storage::tests::an_oversized_chunk_has_its_reconstructed_tail_wiped` | a reconstructed tail is overwritten before truncation, and an oversized stored block still returns the planned chunk |
| `storage::tests::unsupported_metadata_versions_are_not_read_or_overwritten` | unknown metadata layout versions are refused without altering the descriptor, journal or chunk |
| `storage::tests::damaged_existing_metadata_is_not_silently_overwritten` | truncated, unauthenticated or malformed existing metadata is preserved and reported as an error |
| `storage::tests::borrowed_descriptor_serialization_preserves_the_metadata_layout` | serializing a borrowed descriptor produces the same bytes as the previous owned metadata layout |
| `storage::tests::authenticated_malformed_journal_entry_is_refused_without_changes` | an authenticated but malformed journal entry is rejected without changing stored files |
| `storage::tests::legacy_migration_refuses_a_divergent_journal_without_modifying_files` | divergent journals are rejected without altering either file |
| `storage::tests::legacy_migration_resumes_each_matching_journal_prefix_without_duplicates` | empty, partial and complete valid prefixes resume without duplicating records |
| `storage::tests::empty_legacy_metadata_can_resume_with_an_empty_journal` | empty legacy metadata and an empty journal can migrate |
| `storage::tests::migration_refuses_extra_torn_or_unauthenticated_journal_records` | extra, torn and unauthenticated records leave both files intact |
| `storage::tests::authenticated_journal_header_must_match_the_entry_index` | inconsistent authenticated record headers are refused during reads and migration |
| `storage::tests::failed_legacy_journal_appends_keep_the_old_descriptor_and_block_retry` | injected torn appends preserve the old descriptor and reject an unsafe retry |
| `storage::tests::descriptor_write_failures_after_staging_are_not_claimed_crash_safe` | injected descriptor failures demonstrate both preserved and torn old metadata after staging |
| `storage::tests::filesystem_descriptor_replacement_keeps_the_old_file_on_staging_failure` | staging and rename errors preserve the old filesystem file and clean up the temporary file in the tested cases |
| `storage::tests::failed_filesystem_staging_preserves_the_legacy_descriptor_and_journal` | a filesystem staging failure leaves the old descriptor and journal intact; a later retry reuses the matching journal |
| `storage::tests::filesystem_directory_sync_failure_reports_the_visible_replacement` | an injected post-rename sync error reports uncertainty after the new descriptor is visible |
| `storage::tests::post_rename_sync_failure_can_leave_a_migrated_descriptor_visible` | a migration can return a sync error after the v1 descriptor and journal are already readable |
| `storage::tests::filesystem_journal_barrier_propagates_errors_and_preserves_bytes` | the filesystem barrier reports a missing journal and leaves an existing journal unchanged |
| `storage::tests::legacy_migration_waits_for_the_journal_barrier_and_preserves_on_failure` | migration orders appends before the barrier and replacement, and a barrier error preserves the old descriptor and journal |
| `storage::tests::migration_verifies_every_staged_record_before_replacing_metadata` | missing, reordered, truncated or altered journal records abort migration without replacing the descriptor |
| `storage::tests::migration_verification_preserves_duplicate_record_and_read_semantics` | all duplicate records survive migration and normal reads still select the last entry for each index |
| `storage::tests::the_metadata_of_a_content_is_not_rewritten_for_every_chunk` | the file of the descriptor does not grow with the number of chunks |
| `storage::tests::an_entry_cannot_be_moved_to_another_chunk` | an entry of the journal is bound to the chunk it describes |
| `storage::tests::a_store_of_the_first_version_is_still_readable` | compatible version 0 metadata remains readable and its chunks survive an uninterrupted migration with no existing journal |
| `storage::tests::a_damaged_journal_is_refused` | the journal of a card that fails holds any length at all, and the reader refuses it with an ordinary error |
| `storage::tests::a_damaged_journal_never_panics` | not one of the bytes of a damaged journal makes the reader slice out of the file |
| `engine::tests::the_wire_overhead_of_a_transfer_stays_small` | a whole transfer stays below eight bytes of the wire for every byte of the content (the JSON document of the first protocol version needed five to seven) |
| `engine::tests::the_engine_announces_its_content_to_the_directory` | the seeder of the demonstration announces the plan of its content through the publishing path, and the client reads it back with the secret that the content id derives |
| `engine::tests::a_plan_that_the_directory_does_not_announce_is_refused` | the announcement of the served plan is accepted; a plan of another content and a content that nobody announced are refused with a reason |
| `torrent::tests::the_secret_of_an_announcement_comes_from_the_content_id` | two magnet links of one content agree on the secret of the announcement without carrying it, and a parsed link carries the same derivation |
| `engine::tests::a_client_without_entropy_gets_no_seed` | a client that cannot draw a random seed is told so instead of running with a seed that everybody knows |
| `engine::tests::every_run_of_the_engine_draws_a_seed_of_its_own` | two runs of the engine never share their seed, and neither of them uses the fixed seed of the deterministic configuration |
| `engine::tests::a_transfer_that_cannot_reach_its_provider_fails_with_a_reason` | a provider that does not answer fails the transfer with a reason the user can see, instead of leaving it waiting forever |
| `engine::tests::a_provider_that_answers_without_a_chunk_fails_the_transfer` | a provider that answers with nothing is as gone as one that does not answer at all: the transfer fails with a reason instead of spinning forever |
| `engine::tests::an_answer_that_the_client_did_not_ask_for_is_not_progress` | a peer that answers with a message the client did not ask for does not make the transfer spin forever: the attempt is counted like every other attempt that brought no chunk |
| `engine::tests::a_store_that_cannot_be_read_is_reported_as_an_error` | a store that cannot be read is not an empty store: the reason reaches the user instead of "zero bytes on the disk" |
| `engine::tests::an_audit_that_failed_is_tried_again` | a forensic audit that failed is tried again: a failure that is over is not reported for the whole lifetime of the client |
| `engine::tests::an_export_that_cannot_be_moved_leaves_no_cleartext_behind` | the export is the one place where cleartext reaches the disk: a file that cannot be moved into place leaves no cleartext behind |
| `engine::tests::a_configuration_with_one_index_shard_is_refused` | a single operator sees the whole query: a configuration that asks for one shard is refused instead of being raised to two in silence |
| `engine::tests::the_cache_of_the_search_results_is_bounded` | the cache holds the provider of every content that was found: a client that searches a million keywords does not fill the memory of the process with the answers |
| `crypto::tests::legacy_keyed_hash_is_not_standard_hmac_sha3_512` | the legacy keyed hash matches its 128-byte-pad vector and differs from standard HMAC-SHA3-512 (limitation 22) |
| `tests/legacy_crypto.rs` | fixed legacy key, proof and journal-keystream vectors make accidental compatibility changes visible; migration remains unimplemented |
| `tests/standard_crypto.rs` | isolated standard HMAC and bounded HKDF helpers match reference vectors; they are not used by the current protocol or store |
| `crypto::tests::a_derived_generator_depends_on_its_parent_and_on_its_label` | a derived generator draws from its parent and from its label: two nodes of the simulation never share their stream, and the same parent with the same label always gives the same stream back |
| `crypto::tests::the_tail_of_the_generator_is_rejected` | a bounded draw throws the draws of the tail of the generator away instead of reducing them: a reduction would give the first values of the range a larger probability, and the shards of a split PIR query would not be drawn uniformly |
| `torrent::tests::a_magnet_that_names_two_contents_is_refused` | a magnet link names one content: a link that names two of them is refused instead of pairing the secret of one content with the content id of the other |
| `torrent::tests::a_magnet_with_a_broken_provider_field_is_refused` | the fields of a magnet that the client understands are read strictly: a provider that is dropped in silence leaves a magnet without a provider, and the transfer fails later with a reason that does not name the field that was broken |
| `discovery::tests::a_body_is_read_in_pieces_and_is_not_reserved` | the length of a body comes from the network: a peer that announces sixteen megabytes and sends nine bytes does not make the reader hold sixteen megabytes of memory |
| `discovery::tests::a_shard_that_answers_another_operation_is_refused` | the answer of a shard names the operation it belongs to: an answer of another operation is refused instead of being read as the answer of the query |
| `discovery::tests::a_shard_that_holds_another_index_is_refused` | the shards have to hold the same index: a shard that is behind would answer for another keyword, and the client compares the commitments of the directories of the shards when it starts |
| `discovery::tests::a_shard_that_holds_another_number_of_slots_is_refused` | the shards have to hold the same number of slots: the blind query carries one scalar per slot, and a shard that holds another number of slots would answer with a vector of another length |
| `discovery::tests::a_shard_that_holds_another_copy_of_the_slots_is_refused` | the shards have to hold the same slots and not only the same directory: the commitment of the slot vector names a shard that drifted before the client asks for anything |
| `discovery::tests::the_blind_keyword_query_finds_the_keyword` | the client does not know the directory: it asks for the bucket of its keyword with a blind query, and the block of that bucket holds the position of the keyword |
| `discovery::tests::the_same_shard_backend_twice_is_refused` | the same backend configured twice is one operator that would see both halves of the query: the configuration is refused before anything is contacted |
| `discovery::tests::two_handles_of_the_same_shard_database_are_refused` | two wrappers of one database are still one operator: the split over two operators is refused |
| `discovery::tests::a_content_id_is_resolved_without_a_prior_search` | a content id alone resolves the slot of a content, and an id that the index does not know is answered with "nothing" instead of an error |
| `discovery::tests::a_content_lookup_answers_with_the_slot_of_the_content` | the lookup answers with the slot of the content, counts one entry per content and keeps the first announcement of a content that is announced twice |
| `discovery::tests::a_withdrawal_takes_the_content_out_without_shrinking_the_index` | a withdrawal appends one slot with the withdrawal flag, leaves every position where it was, answers the lookup with the withdrawal, takes the keywords out of the directory and answers a repeated withdrawal with nothing to do |
| `discovery::tests::a_content_that_is_announced_again_after_a_withdrawal_is_live_again` | a withdrawal is the withdrawal of one publication: the same content announced again resolves again, with its new route |
| `discovery::tests::the_shards_of_the_index_withdraw_a_content_together` | two shards of one index take the withdrawal in the same order and commit to the same slot vector |
| `discovery::tests::a_deployment_without_the_lookup_says_so` | a shard of the first protocol version turns a missing feature into a reason, not into a protocol error |
| `discovery::tests::a_lookup_that_answers_with_another_content_is_refused` | a shard that answers a lookup with another content is refused |
| `engine::tests::a_link_that_was_never_searched_for_is_resolved_by_its_content_id` | a link without a provider is resolved by its content id, the resolved slot is remembered, and an unknown id names the missing provider |
| `engine::tests::a_withdrawn_publication_is_not_served_and_not_found` | a published content is served and found, a withdrawal stops the chunks, takes the title out of the search and answers the link with the withdrawal, and a repeated withdrawal is answered like the first |
| `discovery::tests::the_identity_of_an_endpoint_is_its_parsed_form` | the spellings of one endpoint fold into one identity: the mapped IPv6 form, the expanded IPv6 form and the parsed IPv4 form; a name, a missing port and a broken port yield no identity |
| `discovery::tests::a_name_and_its_literal_endpoint_are_the_same_operator` | `localhost:9` and `127.0.0.1:9` provably reach the same operator, a name that stands for nothing provable does not, and a non-collision fails at the denied connection instead |
| `discovery::tests::a_name_and_the_address_it_stands_for_are_refused` | `localhost:9` next to `[::1]:9` is refused as the same operator before anything is contacted |
| `discovery::tests::the_spellings_of_one_address_are_refused` | mapped, expanded and IPv4 spellings of one address are refused as the same operator |
| `discovery::tests::two_direct_shards_with_the_same_address_are_refused_before_any_connection` | two direct shards with the same address reach the same endpoint: refused before anything is contacted, even though both shards deny direct connections |
| `discovery::tests::two_distinct_direct_shards_are_not_mistaken_for_one_operator` | distinct addresses pass the duplicate check: the construction then fails at the consent guard of the shard, not at a wrong duplicate verdict |
| `discovery::tests::the_two_answers_of_the_buckets_add_up_to_the_block_that_was_asked_for` | the construction of the split PIR over the buckets: the client sends the same random vector to the two shards and flips the scalar of the bucket it wants in one of them, and the combination of the two answers is the block of that bucket |
| `discovery::tests::the_answer_of_one_shard_is_not_the_block_of_the_bucket` | every shard sees a mixture of all the buckets: the block of the bucket that was asked for is there only once the two answers are combined |
| `discovery::tests::a_directory_with_too_many_buckets_is_refused` | the number of buckets is the length of the blind keyword query: a shard that announces a huge number of buckets is refused before anything is allocated |
| `discovery::tests::a_shard_that_announces_another_layout_of_the_directory_is_refused` | the shards have to cut the directory in the same way, or the combination of their answers is a mixture and the keyword of the client is not found in it |
| `blackbox-node::tests::the_shard_does_not_hand_out_the_catalogue_of_the_overlay` | the operations of the first version of the protocol are gone: a client that asks a shard for the keyword directory or for the slot of a keyword hash gets nothing at all |
| `anonymity::tests::the_blind_query_travels_through_the_overlay` | the operator of a shard is reached by a relay and never by the client: the blind query does not hand the address of the client to the operator |
| `anonymity::tests::the_split_pir_stays_split_over_the_overlay` | the transport of the query does not change the construction: the two shards answer blind, the client combines the two answers and the keyword is found |
| `anonymity::tests::the_answer_of_one_shard_is_not_the_block_of_the_bucket` | the block of the bucket is there only once the two answers are combined: an operator that keeps the answer of its own query still learns nothing about the keyword |
| `anonymity::tests::a_shard_that_holds_another_index_is_refused_over_the_overlay` | the client compares the commitments and the layout of the two shards over the overlay before it asks for anything: a shard that drifted is named |
| `anonymity::tests::the_client_refuses_to_ask_a_shard_without_a_relay` | a route without a relay in front of the shard is refused: a query that went straight to the operator would hand it the address of the client |
| `anonymity::tests::the_engine_does_not_ask_a_shard_over_tcp` | the engine asks its shards over the overlay and not over TCP: a shard that is reached directly would see the address of the client |
| `anonymity::tests::the_discovery_plane_does_not_hand_out_the_catalogue` | the sources carry no path that would hand the catalogue of the overlay to anybody, and no lookup by the hash of a keyword |
| `anonymity::tests::a_configuration_cannot_ask_for_a_single_operator` | the configuration has no mode for a single operator: a caller that asks for one is told that the mode does not exist |
| `blackbox-node::tests::a_shard_without_an_address_is_refused` | a mistake of the command line is named instead of being turned into an empty address that fails later with a cryptic reason |
| `blackbox-node::tests::the_wipe_of_a_store_that_is_not_there_creates_nothing` | the command that erases the store does not create it: a path that was typed wrong leaves no directory behind, and a second path is named instead of being ignored |
| `blackbox-node::tests::the_port_of_the_index_shard_is_read` | the port of the index shard is the port that was asked for: a port that is not a number is named instead of being turned into the default port, and an argument that is not understood is named as well |
| `blackbox-node::tests::the_arguments_of_the_search_are_read` | the search takes the addresses of the shards and one keyword: an argument that is not understood is named instead of being taken for the keyword |
| `blackbox-node::tests::the_directory_of_the_last_run_is_removed` | the store of the last run is removed before a demonstration or a measurement: a store that is left behind would mix the numbers of this run with the ones of the last one |
| `blackbox-node::tests::the_commands_that_take_no_argument_say_so` | the commands that take no argument name the argument that was typed: a command that ignores it runs something that the caller did not ask for |
| `blackbox-node::tests::the_catalogue_of_the_shard_answers_for_the_keywords_of_the_demo` | the shard of the demonstration indexes the title, the words of the title and the name of the file, like the catalogue of the engine: a shard that indexes the title alone does not answer for the keyword that the user typed |
| `console.spec.js: a refused self test shows its reason` | the self test is the answer to the question whether the client defends itself: a refusal shows its reason instead of "did not run yet" |
| `console.spec.js: a refused read of the diagnostics shows its reason` | the numbers of the privacy screen are the ones of the last read: a read that failed says so, otherwise the user reads stale numbers as the state of the engine now |
| `console.spec.js: a refused read of the transfers shows its reason` | the list of the transfers is the one of the last read: a read that failed says so, otherwise the user reads a stale list as the list of the transfers now |
| `ParsersTest` | the Android client reads the answers of the core the way the file already reads them: a reason that is not JSON, a refusal and a reason of a refused start are all failures that the user can read, and a start that carries its handle is read as such |
| `console.spec.js: a refused search shows its reason` | the results that are on the screen are the ones of the last search: a search that failed says so, otherwise the user reads an empty list as the answer of the index |
| `console.spec.js: a refused download names its reason next to the button` | the reason of a refused download belongs to the download and to nothing else: the search that answered is not the reason of the refusal, and the refusal does not empty the results |
| `console.spec.js: a refused restart shows its reason` | a start that the core refuses names the reason: the console that ignored the refusal would keep the old engine and say nothing about it |
| `console.spec.js: the engine that is replaced is released` | the engine of the console lives in the memory of the module of the browser: an engine that is replaced but not released stays there for the whole life of the tab |
| `console.spec.js: a restart removes the results of the engine that was replaced` | the magnet links of the last search name the provider of the engine that answered it: a restart leaves the console with another engine, and the results of the old one have to leave the screen |
| `SettingsInputTest` | the numbers of the settings screen of the client are read as they are written: a shard count that is too small, a rate that is not a number and a session of one cover frame are named instead of being corrected in silence |
| `ScreenFailuresTest` | the reasons of the failures belong to the operation that produced them: a failed read of the transfers does not say on the screen of the search that the search did not answer |
| `ffi::tests::a_start_that_is_refused_names_its_reason` | a start that the core refuses answers with `-1` and nothing else, but the reason of the refusal is asked for with `bb_last_start_failure`: the user has to know what to change |
| `ffi::tests::a_refusal_carries_its_own_reason` | the reason of a refusal travels with the refusal: a caller that starts engines from several threads gets the reason of its own refusal and not the reason of a refusal that happened in between |

### The measurement of a transfer

`blackbox-node bench` measures the traffic of a whole transfer inside the
simulator of the engine — no socket is opened, so the numbers describe the
protocol and not the machine:

```text
== blackbox benchmark ==
  content           : 98304 bytes in 3 chunks
  chunks stored     : 3
  messages sent     : 10
  packets sent      : 11
  packets relayed   : 10
  packets on the wire: 21
  onion layers      : 21
  bytes on the wire : 225436
  wire overhead     : 2.293 of the payload
  wall clock        : 0.499 s
```

The overhead is above two because the answer of a batch travels twice: once
over the private route and once over the reply path.  Everything above that
is the framing, the onion headers and the requests.  The JSON document of the
first protocol version needed five to seven bytes of the wire for every byte
of the content — a transfer that used it would have cost more than twice
as much.

The measurement is part of the pipeline, and the numbers are published as a
notice of the run, so the traffic of a transfer can be read without the log
of the runner.  The numbers of the run above are the numbers of the last
green pipeline.

Two of the numbers of the list are **not** a property of the protocol alone.
The wall clock depends on the machine: the simulator has a virtual clock, so
the wall clock of the runner says more about the runner than about the
protocol.  The traffic itself moves with the seed of the run, because the
private route is drawn from it: the number of onion layers was 19 or 21 in
the green pipelines of the last week, and the bytes on the wire with it.
The last seven runs measured between 222480 and 225620 bytes, an overhead
between 2.263 and 2.295 of the payload.  The overhead stays far below the
bound of eight that the regression below checks, whatever the route is.

The same counters are available to the program itself
(`Engine::overlay_stats()`), and they are the numbers the regression
`engine::tests::the_wire_overhead_of_a_transfer_stays_small` bounds.

The delay of the mid latency shaping is not part of the measurement — the
measurement runs with the privacy level `fast`, so the frames are not
padded and the sender does not wait.

---

## Honest limitations

These are not footnotes, they are the most important part of this document.

1. **The public network of BitTorrent is never contacted.**  The client
   speaks the private overlay and nothing else: there is no tracker
   client, no distributed hash table, no connection to a peer of a public
   swarm and no piece store of a public swarm in the source.  A tracker of
   a public swarm would see the address of the client and the identifier
   of the content, and the peers of that swarm would see the address of
   the client; the content of a public swarm is public to everybody who
   knows its identifier.  The magnet links of the public network are
   accepted and resolved **inside** the overlay, so no operator of the
   public network learns what was looked for.
2. **The overlay is a prototype.**  It speaks its own protocol: the
   descriptor of a content, the chunks of that content, the blind queries
   of the discovery plane and the private routes.  It is not finished: a
   content is served by its publisher and by the clients that finished a
   transfer of it, but there is no piece selection over that list, no
   incentive to keep seeding and no proof of a swarm, the interoperability
   with other implementations of the overlay has not been proved, and the
   deployment needs a
   directory operator and a set of relays that are not part of this
   repository.  The [roadmap](#roadmap) names every one of these gaps and
   the order they are worked on in.
3. **Absolute anonymity, low overhead and low latency cannot all be
   guaranteed at the same time.**  BlackBox trades bandwidth (fixed size
   frames, multi hop routes) and latency (jitter, relay chains) for a smaller
   amount of metadata leakage.  A configuration that is fast is also more
   observable.  The privacy level in the settings (`fast`, `balanced`,
   `paranoid`) makes that trade-off explicit, it does not remove it.  The
   weakest level is called `fast` and not `standard`: the word belonged to
   the public mode of BitTorrent that this client does not have.
4. **This is not production ready anonymity.**  The protocol has never been
   reviewed by an independent cryptographer, the implementation has only been
   tested against its own adversary model, and side channels (timing, memory
   access patterns, the behaviour of the operating system) are not covered.
5. **The discovery plane is a split PIR, not a single server PIR.**  Two
   independent operators are required.  If they collude, the keyword is
   exposed.  There is no single operator mode at all: a single operator
   would learn the hash of the keyword, and the hash of a file name is
   found again by trying the words of a dictionary.  A configuration that
   asks for fewer than two shards is refused with a reason: a single
   operator sees the whole query, and a client that was raised to two
   shards in silence would believe in a privacy it does not have.  A
   configuration whose shards provably reach the same operator is refused
   as well, before anything is contacted: the same backend twice, or two
   backends that name the same operator (the address of a direct shard, the
   node of an overlay shard, the database of an in-process shard).  Two
   distinct operators that secretly collude cannot be detected this way —
   that remains a property of the deployment, not of the check.
6. **The network operator still sees the addresses of the first hop.**  A
   safety route hides the sender from the *relays of the request*, not from
   the operator that observes the first packet — and not from the peer that
   answers the request either (limitation 21).  Without a network level
   anonymiser, the local operator learns that *somebody* talked to
   *somebody*. The Rust `UdpNet::bind` API now refuses to create a direct
   UDP transport; `bind_allowing_direct_ip_exposure` explicitly opts in,
   including for loopback. Once enabled, the next hop sees the packet's
   source IP and binding a hostname may use local DNS. Independently,
   `net::resolve` accepts only IP literals; callers must explicitly use
   `resolve_allowing_local_dns` to resolve hostnames. These are breaking
   behavior changes for existing Rust callers, not a network-wide kill
   switch: raw sockets, other transports and the opted-in UDP transport
   remain outside the guard.
7. **The receiver of a route is hidden from the sender and not from the
   directory.**  The private route is sealed to the publisher and the
   directory, and the directory has to open it to hand it out to a sender, so
   the exit of the route *is* the receiver and the directory, and the index
   next to it, know whom they serve.  A sender is no longer told *where* the
   receiver lives: the route it receives names the node id and the public key
   of the receiver and not its address, the last relay of the route resolves
   that address out of the routing table that the directory writes, and the
   packets of a sender therefore never address the machine that holds the
   content.  What stays: the directory still knows the machine that serves a
   content, a route whose first hop already is the receiver is addressed by
   the sender itself, and the peer that answers a request is a separate
   question (limitation 21 and the reply box of the roadmap).
8. **The overlay in the demo and in the self test is simulated.**  The
   default engine configuration starts an in-process overlay (directory,
   seeder, relays) so that the application is usable without external
   infrastructure.  Real deployments need a directory operator and a set of
   relays; the client part of the protocol does not change.
9. **The answering index shard can see the sender's identity and address.**  The blind query hides
   the **keyword**: a shard sees a vector that is distributed
   independently of what was asked for.  It sees everything else.  The
   query travels inside the overlay, over a compiled private route, so the
   operator of the shard sees the address of the relay that carried it,
   the size of the query and the time of the query.  An operator that
   keeps the address of a relay can link the queries that travel over that
   relay together — and it can link them to the client that asked for
   them as well, because the reply path of the request ends at the client
   (limitation 21).  A shard that is operated outside of the overlay and
   reached over TCP still sees the address of the client: that is the path
   of the command line tool `blackbox-node search`.
10. **The content distribution of the overlay is a list of sources, not a
   swarm.**  A client that finishes a transfer offers itself to the
   directory as a further source, and a client that cannot reach the
   publisher works through that list (roadmap item 3.1).  What that buys
   is reachability of the bytes, not a swarm: the pieces of a content are
   not chosen blindly, a source that answers a round knows the size of the
   round and the number of the rounds it served, the directory learns which
   content ids a client asked for and when, and there is no incentive for a
   client to keep a content of somebody else seeded.  The list is bounded
   and every offer names one route - the route of the node that holds the
   content - so the peers of a content are peers of the overlay and never
   the peers of a public swarm.
11. **The blinded store does not protect running memory.**  The temporary
   chunk, response, blinding and serialized metadata buffers are wiped after
   use, and the payload of a seeded content is now guarded as well: the copy a
   publication makes is wiped when the publication is done, the copy a serving
   request takes is wiped with it, and the content itself is wiped when it is
   withdrawn or when the engine is dropped (roadmap §1.5).  Live data still
   remains, and nothing here protects it: while a node seeds a content, the
   cleartext of that content is in its memory, and a process dump of a seeding
   node holds it.  Copies made by serialization or by the allocator are still
   possible, and a dump taken before a wipe holds what the wipe removes.
12. **The directory can be spammed, at a price.**  A route is no longer
   free: a publisher draws a ticket from the directory and grinds its route
   identifier until a digest over the ticket, the publisher and the
   identifier starts with twelve zero bits, and a ticket is spent once
   (roadmap §1.2).  A few thousand hashes per route is nothing to an honest
   publisher and it is the same few thousand hashes for each identity of an
   attacker, so the flood of one script over thousands of addresses is no
   longer free.  It is not closed either: the price is per route id, so an
   attacker that answers one ticket and keeps depositing the dud routes of
   many identities pays the work once and still fills the table, the registry
   is still bounded by the number of routes, of routes per publisher and of
   bytes, and a directory that is full still refuses the honest publisher that
   arrives after it.  A directory that authenticates its
   publishers by identity (a rendezvous point with an identity
   infrastructure) would not have this problem; that is not implemented, and
   the work is what stands in its place.
13. **A discoverable content is public to everybody who can reach the
   provider.**  A provider may hand out the secret of a content together
   with the descriptor, so that a client which found the content with a
   blind search is able to download it — that is the default of the demo
   catalogue.  The directory and the index know the route id of every
   content and can therefore reach the provider, so they can download a
   discoverable content as well.  A content whose provider keeps its
   secret (`discoverable: false`) is not exposed that way: only a holder
   of the magnet link may ask for its chunks.
14. **The receiver of a request sends the first packet of the answer to a
    node of the network and to nothing else.**  The reply path is part of
    the request, so the peer decides where the answer starts.  The first
    hop of the reply path is therefore looked up in the routing table of
    the receiver, and the address of the table is the one that is used: a
    hop that is not a node of the network is refused with a reason and
    counted.  The number of hops is bounded (at most 16) and a path that
    is longer is dropped, so the work stays finite.  The cost is
    availability and not privacy: a receiver whose table is stale refuses
    the requests whose first hop it has not heard of yet, and the client
    retries over another route.
15. **A relay forwards to the nodes of its own routing table.**  The next
    hop of a layer travels inside the header of the onion, and everybody
    may build a layer for a node whose public key is known, so a relay
    that forwarded to the address of the header could be used to reach a
    host that is not part of the network.  The relay uses the address of
    its own routing table instead, and it drops the packets that name a
    node it does not know.  The cost is availability and not privacy: a
    relay whose table is stale drops the packets of the nodes it has not
    heard of yet, and the client retries over another route.
16. **The blinded store has a format version now.**  The mask of a chunk is
    derived from the secret of the content, so a store that was written by
    an older version of the client cannot be read any more: the content has
    to be downloaded again.  The hash of the descriptor keeps the mix-up
    from being silent.
17. **The mid latency shaping is the ceiling of the throughput.**  The delay
    is applied per message, and a transfer now needs two messages per batch
    of chunks — but the rate (6 messages per second by default) still
    decides how long a transfer takes: a file of 4 GiB with chunks of
    256 KiB is 16384 chunks, and a batch carries at most 1 MiB, so the
    transfer needs about 8192 messages and therefore more than twenty
    minutes of shaping delay.  Raising `jitter_rate` trades the timing
    privacy of the transfer for its speed.
18. **The forensic audit is a self-check, not a watchdog.**  The report is
    computed again when the engine writes to the store or when the known
    contents change, and not before: a file that a third party changed on
    the disk behind the back of the engine is not seen by the report until
    the next write.  An audit that *failed* is the exception: it is not
    cached, so a store that becomes readable again is audited again.  The
    audit proves that the engine does not write readable bytes, it does not
    watch the disk against a tampering attacker.
19. **The seed of a run comes from the entropy of the system, and there is
    no fallback.**  The seed drives the blind queries of the discovery
    plane and the choice of the reply paths, so a seed that is known lets
    an operator link the queries of two runs to each other.  A client that
    cannot draw a random seed refuses to start instead of running with a
    fixed one: the deterministic configuration (`EngineConfig::default`)
    keeps its fixed seed and is meant for the tests and for reproducible
    demonstrations only.
20. **The two shards have to hold the same slots.**  The client combines
    the answers of the two shards, and the combination only describes the
    wanted slot if both of them hold the same copy of the index.  The
    client therefore compares the keyword directories of the shards when
    it starts and refuses to run when they differ, it compares the number
    of slots of the shards, because the blind query carries one scalar per
    slot, and it compares the commitment of the slot vector, a digest of
    the slots in the order of the vector.  The commitment reveals nothing
    about the slots and it names a shard that drifted before the client
    asks for anything.  What it does not prove is that the shards are
    honest: two shards that collude can agree on a commitment and lie in
    their answers, and the client finds that out when the descriptor of
    the provider does not match the content id — the transfer is refused
    with that reason.  The catalogue of the demo replicates the index
    exactly; a real deployment has to hand the index to the shards without
    letting them drift apart, and that is not implemented.
21. **The peer that answers a request no longer learns who is talking to
    it.**  It used to: the reply path of a request ended at the
    sender: the provider of a content and the operator of an index shard
    read the node id and the address of the sender, and the header of the
    answer carried them to the relays of the reply path.  A peer that kept
    the node id of a sender could link every request of that sender
    together.  The safety route never helped here: it hides the sender from
    the relays of the *request*, not from the peer that answers it.

    A request carries a **reply box** instead of a reply path, and the
    client of this project always asks that way
    (`NodeConfig::concealed_reply` is the way the engine sends a request;
    the revealing path is an opt-in of an operator that sets
    `allow_sender_disclosure`).  The box is built for that request alone: a
    handful of relays, a random identifier and a key that exists for the box
    and for nothing else.  The peer that answers reads the box and answers
    to it — it seals the answer to the key of the box and sends it to a
    relay — so it learns a rendezvous and not the node id or the address of
    the sender.  The client asks the relays of the box until one of them
    hands the letter over; the letter is sealed to the key of the box, so a
    relay can neither read it nor change it, and the box is thrown away with
    the request, so the boxes of two requests cannot be linked together
    either.  A box that cannot deliver costs the transfer and not the
    promise: the client does not fall back to the reply path, it fails with
    a reason the user can see.

    What it costs and what it does not cover: a request with a box is two
    round trips of the overlay instead of one (the request, then the
    collection), the relays of the box learn that a client collects an
    answer at that moment and from which address, and the peer that answers
    still learns that a request arrived and what it asked for.  A batch of
    chunks that is asked over a box is narrower than one that is asked over
    a path, because the answer has to fit into a letter
    (`MAX_CONCEALED_BATCH_BYTES`), so a transfer over a box takes a few more
    rounds.  A peer of the first protocol version does not know a box: such
    a request is refused rather than answered, and the revealing path is the
    fallback that an operator has to enable explicitly for it.  The
    regression `node::tests::the_answer_of_a_peer_carries_the_identity_of_the_sender`
    still shows the revealing path, and
    `node::tests::the_answer_of_a_request_with_a_box_names_a_rendezvous_and_not_the_sender`
    shows what the peer learns with a box: the address of a relay and an
    opaque letter.  `engine::tests::the_engine_asks_with_a_reply_box_and_never_with_a_reply_path`
    is what keeps the engine on the boxed way.

    For direct users of the Rust node API, `NodeConfig::default()` refuses
    outgoing `Node::request` calls unless `allow_sender_disclosure` or
    `concealed_reply` is explicitly set. Directory operations that use
    requests are refused as well. The in-process simulated engine asks over
    the box as well: its directory answers a collection like any other
    relay, and the demo therefore walks the same way home that a real
    client takes. This is not a network kill switch:
    direct transport users, socket binding
    and other network paths are outside this guard. `TcpShard` has its own
    separate opt-in and is not controlled by `NodeConfig`. Enabling a
    revealing request does not make the reply path anonymous. Existing Rust
    `NodeConfig` struct literals must include the new fields and make an
    explicit choice.

    Relaying has its own guard: `NodeConfig::default()` refuses to forward
    the traffic of other nodes unless `allow_relaying` is explicitly set to
    `true`. A relay sends packets it did not originate — its previous and
    next hops observe that it participates, and an observer of both sides
    can correlate the forwarded traffic. A refused layer is dropped
    silently and counted in `NodeStats::relays_refused`, before the routing
    table is consulted. The simulated engine and the simulated QA opt in
    because their overlay only works when the nodes relay. This guard does
    not make relaying anonymous, and it does not cover answering requests
    or other transports.

    Answering has its own guard too: `NodeConfig::default()` refuses to
    answer incoming requests unless `allow_answering` is explicitly set to
    `true`. An answer reveals that the node is alive and participates, the
    work of the answer is spent on the request of the peer, and the answer
    travels over a reply path the peer chose — or waits in a box, which the
    node's relays have to store. A refused request is dropped silently and
    counted in `NodeStats::answers_refused`, before its reply path is even
    looked at. The simulated engine and the simulated QA opt in because
    their overlay only works when the nodes answer. This guard does not
    make answering anonymous, and it does not cover relaying, outgoing
    requests or other transports.
22. **The legacy keyed hash is not standard HMAC-SHA3-512.**  Despite its
    name, the implementation uses 128-byte pads instead of SHA3-512's
    72-byte block size. Its HKDF-like expansion is therefore not
    interoperable HKDF-HMAC-SHA3-512, and its counter wraps beyond 255
    blocks. The security of this custom construction has not been
    independently reviewed. Changing it in place would break existing
    protocol keys and stored data; a versioned replacement and migration
    are needed (roadmap §1.11).
23. **A withdrawn publication is withdrawn from this directory, not from
    the world.**  `Engine::withdraw` and `Node::withdraw_descriptor` take a
    publication back: the directory drops the sealed plan and releases the
    alias, every shard of the index records the withdrawal as a slot of its
    own, and the node stops serving the chunks.  What that does **not** do is
    stated here, because the three gaps are what a publisher would otherwise
    assume away:
    * A client that already downloaded the bytes keeps them.  They are on
      its disk, no request reaches them, and the overlay has no notion of a
      copy that has to be destroyed.
    * A magnet link is not revoked.  It carries the content id, the secret
      and possibly a provider route, and a link that is pasted somewhere
      stays a link.  What changes is the answer: a client that resolves such
      a link is told that the content was withdrawn instead of being sent to
      a provider that no longer serves it.
    * A shard that does not hear the withdrawal keeps its index.  The
      directory hands the withdrawal to the shards in the same order as the
      announcements, and it refuses the withdrawal when a shard refuses it —
      but a shard that is offline at that moment, or that is rebuilt from an
      older copy, answers with the old slot until it hears the withdrawal
      again.  There is no gossip: the shard of an index only learns what its
      directory hands over.
    A withdrawal is the withdrawal of *one publication*, not a ban of the
    content id: the same publisher can announce the content again, and the
    index resolves it again at a new position.  A client that fights a
    withdrawal — the bytes are on its disk after all — is not prevented.
    A search hit does not download a content that was published without the
    discoverable switch either: the hit carries no magnet secret, and the
    secret is what the holder of a link has.  Publishing is reachable from
    the app and from the QA console, and the whole file is read into the
    memory of the process before it is published — a file that does not fit
    into the memory of the device cannot be published.
24. **A published content outlives its publisher only as far as somebody
    downloaded it.**  The publisher serves its content out of the memory of
    its node, over its private route, and a client that finished a transfer
    of it serves it out of the blinded store of its own disk under the same
    plan (roadmap item 3.1).  A client that asks the directory where the
    content can be had is answered with the route of the publisher and the
    routes of the seeds, and it works through that list when a source stops
    answering.  What is still missing is the rest of a swarm: the choice of
    the pieces is not blind, the list holds at most 32 seeds per content,
    the seeds are whoever happened to download the content and kept it, and
    nothing keeps them online.  A content that nobody downloaded is
    reachable from one machine, and it is gone when that machine is.
    A swarm of the public network is not what this would be: the address of
    every peer of that swarm would be visible to the others.
25. **The publisher is a peer of its own content immediately.**  The client
    of the publisher takes the served content into its list of transfers
    without a request, because it holds the bytes and because a node cannot
    use its own private route.  Every check of a client still runs on the
    plan — it has to fit together, it has to be the content that the link
    names and it has to be the announced plan — but the transfer of those
    bytes did not happen, and a publisher that expects to see the anonymity
    property of a *download* on its own publication is looking at the wrong
    direction of the path.  A second client does download it: `Engine::join`
    takes the handle of an overlay (`Engine::overlay_handle`) and builds an
    engine that is a node of that overlay with its own store, its own keys
    and its own seed, and the bytes it ends up with arrived over the private
    route of the publisher — proved by
    `engine::tests::a_second_client_downloads_a_published_content_over_the_overlay`.
    That path is a library and test path: the app and the QA console each run
    one engine, and joining an overlay of another process is not exposed
    over the C ABI, JNI or WebAssembly, because the handle names the
    in-process simulated network and nothing else.  It is therefore a proof
    that the path works, not a feature of the app: two devices still do not
    find each other, and the network of the overlay is still simulated.

---

## Roadmap

The full roadmap is [`ROADMAP.md`](ROADMAP.md).  It says what comes next
and **in which order**, and the order is the order of the promise of the
project:

1. **A gap in the promise comes first.**  Everything that weakens the
   anonymity of the overlay is ahead of everything that makes the client
   more capable.
2. **A gap in the truth comes before a gap in the protocol.**  A text that
   overstates what the client does is worse than a missing feature: the
   user believes in a privacy that the client does not have.  The public
   network of BitTorrent is therefore not part of the client at all, and
   the texts of the project say so.

| | What is next | Why it is next |
|---|---|---|
| **1. The promise of the overlay stays true** | the directory hands out a route whose exit it cannot read | a sender no longer learns the receiver, but the directory still reads the machine that serves a content |
| | the directory authenticates its publishers by something other than work | a route now costs a ticket and a few thousand hashes, which prices a flood but does not identify a publisher; the work is stated in roadmap §1.2 |
| | the relays of a reply box are pinned | the peer that answers reads a rendezvous, but the collection of the answer still names the client to the relays of the box, and the box relays are redrawn per request (roadmap §1.10, §1.9) |
| | the cleartext of a seed does not stay in the memory | every copy the client makes is wiped now, but a seeding node still holds the whole content in the clear while it seeds |
| | a single server PIR with client hints | the split PIR needs two operators that must not collude |
| | an independent review of the protocol | nobody outside the project has read it |
| **2. The overlay gets complete** | a swarm of the overlay | the sources of a content are a list of routes, the choice of the pieces is not blind |
| | an overlay that runs somewhere else | the overlay of the demonstration is simulated |
| | a magnet link of the public network that is resolved without the index | the link is mapped onto an identifier of the overlay today |
| | a deployment of the directory, of the shards and of the relays | the client part of the protocol exists, the operators do not |

The items of the second group make the overlay more capable, and **none of
them may open a path to the public network**.  A client that wants to join
a public swarm has to become a different client, with a different promise
and a different name.

The pipeline checks that the texts of the project do not contradict each
other and that the code does not contradict them either:
`python3 scripts/check-anonymity-claims.py` fails when a path that talks
to the public network reappears in the sources of the product, when a
surface stops saying that the public network is never contacted, or when a
text claims something that the client does not do.

---

## Privacy properties (and what they are worth)

| Property | How | Limit |
|---|---|---|
| The index does not learn the keyword | split PIR over `GF(2^8)` | needs two non colluding operators, and the operator still sees the address of a relay and the traffic pattern |
| The relays of the request do not learn the sender | the safety route hides it from them | the peer that answers reads the identity and the address of the sender from the reply path, and the first hop operator still sees the sender |
| The index operator does not relay a transfer | the directory is left out of the relay pool | it still holds the index with the content ids and the sizes |
| No relay learns the content | per hop X25519 + ChaCha20-Poly1305 | a relay sees the address of its neighbours, the size and the timing of its own traffic |
| Only the holder of the magnet secret can download the content | every chunk request carries a proof of the knowledge of the secret | a *discoverable* content hands out its secret, so it is public to everybody who reaches the provider |
| A provider cannot change the plan of a content | the content id is the hash of the whole chunk plan (index, length and hash of every chunk) | the provider still decides *whether* it serves the content at all |
| No readable names or plaintext on disk | XOR blinding + shared mask pool + per chunk keystream | a memory dump is not protected |
| The files of a content cannot be found with its content id | the store key is derived from the magnet secret | the holder of the secret can read the store, of course |
| No traffic analysis by packet size | fixed size frames + a compact wire format | the number of packets still leaks the number of chunks |
| A peer cannot make a node work for an unbounded time | the reply path and the onion are bounded (16 hops) | a receiver whose routing table is stale refuses the requests whose first hop it does not know |
| A peer cannot inject markup into the console | every value of the core is put into the page as text | the reason of a failure is still shown to the user, so a peer can write an arbitrary text into it |

The table above is about the **overlay**.  The public network of
BitTorrent has none of these properties, and that is the reason why the
client does not speak it.

---

## Licence

MIT OR Apache-2.0.

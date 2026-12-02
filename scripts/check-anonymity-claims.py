#!/usr/bin/env python3
"""Check that the product speaks one network, and that the texts say so.

BlackBox - anonymous torrents is built for anonymity, and the promise of
the project belongs to the private overlay: the metadata lookup and the
transfer must not reveal who is talking to whom.

The public protocol of BitTorrent cannot keep that promise.  A tracker of
a public swarm learns the address of the client and the identifier of the
content, every peer of that swarm learns the address of the client, and a
node of the public distributed hash table learns both.  Those are not
settings of a mode, they are the way that protocol works.  So the public
path is **not** in the client, and this script proves that it is not:

* the sources of the product are read, and a path to the public network
  fails the build: a tracker client, a distributed hash table, a raw
  socket to a stranger, a second mode of the engine,
* the texts that the user reads are read, and a surface that offers a
  public mode, or that forgets to say that the public network is never
  contacted, fails the build.

A text that overstates what the client does is worse than a missing
feature: the user believes in a privacy that the client does not have.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The name of the product.  It is the label of the application and the
# title of the pages, and it is not changed by any of this.
PRODUCT = "BlackBox - anonymous torrents"

# The sources of the product.  A path to the public network in one of
# them is a path that the client can take.
SOURCE_ROOTS = [
    "core/crates/blackbox-core/src",
    "core/crates/blackbox-ffi/src",
    "core/crates/blackbox-node/src",
    "core/crates/blackbox-wasm/src",
    "android/app/src/main/java",
    "web",
]

# The files that are read as sources.  The tests are not part of the
# product, and the fixtures of the brand are images.
SOURCE_SUFFIXES = {".rs", ".kt", ".js", ".html"}

# The paths to the public network.  Every entry is a regular expression
# and the reason why it is forbidden.
#
# The rules read the *code* of the product, not its prose: the comments
# and the texts of the interface may name what the client does not do,
# and the code may not carry it.  The raw sockets are not forbidden as
# such: the shard of the index of the overlay is served over TCP, and
# that is a part of the overlay and not of the public network.
FORBIDDEN_IN_SOURCES = [
    (
        r"\bmod\s+bt\b|\bcrate::bt\b|\bpub\s+mod\s+bt\b|\bblackbox_core::bt\b",
        "the module of the public protocol of BitTorrent",
    ),
    (
        r"\bengine_standard\b|\bstandard_(start|stop|add|add_file|list|pause|"
        r"resume|remove|warning)\b",
        "the second mode of the engine, the one that spoke the public network",
    ),
    (
        r"\bbb_standard\w*|\bnativeStandard\w*|\bparseStandard\w*",
        "an entry point of the public network in the C ABI, in the JNI bridge "
        "or in the parsers of the client",
    ),
    (
        r"\bStandardScreen\b|\bStandardTorrentStatus\b|\bStandardSessionInfo\b",
        "a screen or a model of the public network",
    ),
    (
        r"\bTracker\w*|\bDht\w*|\bBEP\s*(3|5|9|10|15|47)\b",
        "the tracker or the distributed hash table of the public network",
    ),
]

# The magnet links of the public network are accepted by the private mode:
# they are mapped onto an identifier of the overlay.  Only the module
# that does the mapping may know the shape of such a link.
FORBIDDEN_ELSEWHERE = [
    (
        r"\bbtih\b",
        "the shape of a magnet link of the public network",
        {"core/crates/blackbox-core/src/torrent.rs"},
    ),
]

# The needles of the discovery plane.  The split PIR is only private while
# the catalogue of the overlay stays with its operator and while no
# operator ever learns the hash of the keyword that a client searches
# for.  A path that hands the catalogue out, or a lookup by the hash of a
# keyword, undoes both.
FORBIDDEN_IN_DISCOVERY = [
    (
        r"\bslot_by_keyword_hash\b",
        "a lookup by the hash of a keyword hands the hash of the keyword "
        "to one operator",
    ),
    (
        r"\bkeyword_directory\b",
        "the keyword directory of the overlay is not handed out to anybody",
    ),
    (
        r"\bHashedSingle\b",
        "a single operator mode would hand the hash of the keyword to one "
        "operator",
    ),
]

# The blind query of the client travels **inside** the overlay, the way
# the chunks travel.  A client that asks a shard over TCP hands its
# address to the operator of the shard, and an operator that keeps the
# address can link every query of the same client together.
#
# The engine is the client of the application, so it is the file that has
# to carry the overlay path and that must not carry the direct one.
REQUIRED_IN_SOURCES = {
    "core/crates/blackbox-core/src/engine.rs": ["OverlayShard", "ShardHandler"],
    "core/crates/blackbox-core/src/discovery.rs": ["OverlayShard", "ShardHandler"],
}

FORBIDDEN_IN_SOURCES_BY_FILE = {
    "core/crates/blackbox-core/src/engine.rs": [
        (
            r"\bTcpShard\b",
            "the engine asks its shards over the overlay: a shard that is "
            "reached over TCP sees the address of the client",
        ),
    ],
}

# The boundaries of the overlay.  The texts of the project promise that a
# relay forwards to the nodes of its own routing table, and that the
# receiver of a request answers over a hop that it knows.  A text that
# promises a boundary that the code does not keep is a lie, so the code is
# read as well, and the regressions that prove the boundaries have to
# exist.
REQUIRED_BOUNDARIES = {
    "core/crates/blackbox-core/src/node.rs": [
        # The relay looks the next hop of a layer up in its own table.
        "table_addr",
        # The receiver looks the first hop of the reply path up in its own
        # table.
        "resolve_reply_path",
        "reply_paths_refused",
    ],
    "core/crates/blackbox-core/src/sim.rs": [
        "scenario_relay_to_a_stranger",
        "scenario_reply_path_to_a_stranger",
    ],
}

# The address of the header of a layer is written by the sender.  It may
# never be the address that a packet is sent to.
FORBIDDEN_TARGETS = {
    "core/crates/blackbox-core/src/node.rs": [
        (
            r"net\.send\(\s*&(next_addr|header_addr)\b",
            "a packet is sent to the address of the header of a layer, but the "
            "header is written by the sender: a node of the overlay could be "
            "used to reach a host that is not part of the network",
        ),
    ],
}

# The texts that the user reads.  A forbidden phrase in one of them is a
# promise that the client does not keep.
TEXT_FILES = [
    "README.md",
    "ROADMAP.md",
    "web/landing.html",
    "web/index.html",
    "web/main.js",
    "android/app/src/main/res/values/strings.xml",
    "android/app/src/main/java/org/blackbox/app/ui/screens/SettingsScreen.kt",
    "android/app/src/main/java/org/blackbox/app/ui/screens/PrivacyScreen.kt",
    "core/crates/blackbox-core/src/lib.rs",
]

# The vocabulary of a product with two modes is gone.  A text that still
# uses it offers a mode that does not exist.
FORBIDDEN_IN_TEXTS = [
    "standard mode",
    "two modes",
    "private mode",
    "Standard mode",
    "Private mode",
]

# The statement that every surface has to carry: the public network of
# BitTorrent is never contacted.  A surface that does not say it lets the
# user believe in a privacy that the client does not have.
REQUIRED_IN_TEXTS = {
    # The product is a torrent client, and it says so: a reader who looks
    # for a torrent client has to find out what this one is, and a reader
    # who looks for a privacy client has to find out that it is one over a
    # private network and not over the public swarm.  Both halves of the
    # sentence are required, so neither can be dropped silently: the kind
    # of the program and the network it speaks.
    "README.md": [
        "public network of BitTorrent",
        "never contacted",
        "torrent client",
    ],
    "ROADMAP.md": ["public network of BitTorrent", "never contacted"],
    "web/landing.html": ["public network of BitTorrent", "never contacted"],
    "web/index.html": ["public network of BitTorrent", "never contacted"],
    "web/main.js": ["public network of BitTorrent", "never contacted"],
    "android/app/src/main/java/org/blackbox/app/ui/screens/SettingsScreen.kt": [
        "never contacted",
    ],
    "android/app/src/main/java/org/blackbox/app/ui/screens/PrivacyScreen.kt": [
        "never contacted",
    ],
    "core/crates/blackbox-core/src/lib.rs": ["public protocol of BitTorrent"],
}

# Discovery takes the overlay route, but the reply path still exposes the
# sender to the answering shard. A relay as immediate source is not anonymity.
REQUIRED_OVERLAY_DISCOVERY = {
    "README.md": ["the blind query travels"],
    "ROADMAP.md": ["the blind query travels"],
    "web/landing.html": ["travels inside the overlay"],
    "web/index.html": ["through the overlay"],
    "web/main.js": ["through the overlay"],
    "android/app/src/main/java/org/blackbox/app/ui/screens/PrivacyScreen.kt": [
        "through the",
    ],
    "android/app/src/main/java/org/blackbox/app/ui/screens/SearchScreen.kt": [
        "through the",
    ],
}

# The facts that the README has to name.  A document that forgets the
# observer that it does not hide stops being honest, and the honesty of
# the document is the promise that the user reads.
REQUIRED_FACTS = {
    "README.md": [
        # A relay is the immediate source, but the reply path discloses
        # the sender to the answering shard.
        "the address of a relay",
        # A shard that is reached over TCP still sees the address of the
        # client: the document has to name the observer that it does not
        # hide.
        "sees the address of the client",
        # The operator of the local network sees the first hop.
        "first hop",
        # The peer that answers a request reads the identity and the
        # address of the sender from the reply path: the document has to
        # name that observer as well.
        "the peer that answers",
        # Nobody outside the project has read the protocol.
        "not been audited",
    ],
}

# The interface of the client names the same observers.  A screen that
# talks about the privacy and forgets the operator of the local network
# or the peer that answers would promise a privacy that the client does
# not have.
REQUIRED_OBSERVERS = {
    "web/landing.html": [
        "the operator of the local network",
        "the peer that answers",
    ],
    "web/index.html": [
        "the operator of the local network",
        "the peer that answers",
    ],
    "android/app/src/main/java/org/blackbox/app/ui/screens/PrivacyScreen.kt": [
        "the operator of the local network",
        "the peer that answers",
    ],
}

# The existing keyed hash is a nonstandard construction. Until a versioned
# replacement exists, the limitations need to be visible on every privacy
# surface as well as in the README.
REQUIRED_CRYPTO_DISCLOSURE = [
    "README.md",
    "web/landing.html",
    "web/index.html",
    "android/app/src/main/java/org/blackbox/app/ui/screens/PrivacyScreen.kt",
]

# The surfaces that carry the name of the product.
PRODUCT_SURFACES = [
    "README.md",
    "ROADMAP.md",
    "web/landing.html",
    "web/index.html",
    "web/main.js",
    "android/app/src/main/res/values/strings.xml",
    "core/crates/blackbox-core/src/lib.rs",
]


def read(relative):
    """The text of a file of the project."""
    return (ROOT / relative).read_text(encoding="utf-8")


def plain(text, html=False):
    """The text without its markup.

    The texts carry markdown emphasis.  A phrase is read the way the
    reader reads it, so the emphasis is removed before the phrases are
    looked for.  The tags of the HTML are removed as well: a phrase that
    is written across a tag is still a phrase, and the sources of the
    application write their texts as a chain of string literals, which
    is joined before the phrases are looked for.
    """
    if html:
        text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\"\s*\+\s*\"", " ", text)
    text = text.replace("**", "").replace("__", "")
    text = text.replace("*", "").replace("`", "")
    return re.sub(r"\s+", " ", text)


def check_search_privacy(kotlin, rust):
    """Check the actual search subtitle and CLI strings, not nearby comments.

    These are narrow regression checks, not a proof that all privacy claims
    across the project are correct or that the network is anonymous.
    """
    failures = []
    subtitle = re.search(
        r'title\s*=\s*"Blind search"\s*,\s*subtitle\s*=(.*?)\n\s*\)\s*\{',
        kotlin, re.DOTALL,
    )
    if subtitle:
        visible = " ".join(re.findall(r'"([^"\n]*)"', subtitle.group(1))).lower()
        for phrase in ("reply path reveals", "identity and address", "default overlay is simulated"):
            if phrase not in visible:
                failures.append(f"Android search subtitle must say '{phrase}'")
    else:
        failures.append("Android blind search subtitle not found")
    for name, phrases in {
        "DIRECT_SEARCH_WARNING": ("direct tcp", "source ip address", "not an anonymous overlay search"),
        "DEMO_SEARCH_BANNER": ("reply path reveals", "identity and address"),
    }.items():
        match = re.search(r'const\s+' + name + r'\s*:\s*&str\s*=\s*"([^"\n]*)"', rust)
        if not match:
            failures.append(f"CLI privacy message {name} not found")
            continue
        visible = match.group(1).lower()
        for phrase in phrases:
            if phrase not in visible:
                failures.append(f"CLI {name} must say '{phrase}'")
    return failures


def source_files():
    """Every source file of the product."""
    for root in SOURCE_ROOTS:
        base = ROOT / root
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix in SOURCE_SUFFIXES:
                # The tests of the browser live next to the sources of the
                # console: they describe what the client does and they are
                # not a path that it can take.
                if "tests" in path.parts:
                    continue
                yield path


def main():
    failures = []

    # The sources of the product speak one network.
    forbidden = [
        (re.compile(pattern), reason)
        for pattern, reason in FORBIDDEN_IN_SOURCES
    ]
    discovery = [
        (re.compile(pattern), reason)
        for pattern, reason in FORBIDDEN_IN_DISCOVERY
    ]
    elsewhere = [
        (re.compile(pattern), reason, allowed)
        for pattern, reason, allowed in FORBIDDEN_ELSEWHERE
    ]
    by_file = {
        relative: [
            (re.compile(pattern), reason) for pattern, reason in entries
        ]
        for relative, entries in FORBIDDEN_IN_SOURCES_BY_FILE.items()
    }
    targets = {
        relative: [
            (re.compile(pattern), reason) for pattern, reason in entries
        ]
        for relative, entries in FORBIDDEN_TARGETS.items()
    }
    scanned = 0
    for path in source_files():
        scanned += 1
        text = path.read_text(encoding="utf-8")
        # The comments of a file may name what the client does not do; the
        # code may not.
        code = re.sub(r"//[^\n]*", " ", text)
        code = re.sub(r"/\*.*?\*/", " ", code, flags=re.DOTALL)
        code = re.sub(r"<!--.*?-->", " ", code, flags=re.DOTALL)
        relative = str(path.relative_to(ROOT))
        for pattern, reason in forbidden:
            match = pattern.search(code)
            if match:
                failures.append(
                    f"{relative} carries {reason} ({match.group(0)}): the product "
                    "speaks one network, the private overlay"
                )
        for pattern, reason in discovery:
            match = pattern.search(code)
            if match:
                failures.append(
                    f"{relative} carries {reason} ({match.group(0)}): the catalogue "
                    "of the overlay stays with its operator and the keyword stays "
                    "with the client"
                )
        for pattern, reason, allowed in elsewhere:
            if relative in allowed:
                continue
            match = pattern.search(code)
            if match:
                failures.append(
                    f"{relative} carries {reason} ({match.group(0)}): only the "
                    "module that maps a magnet link onto an identifier of the "
                    "overlay may know its shape"
                )
        # The blind query travels through the overlay: the file that
        # carries the client has to use the overlay path and must not use
        # the direct one.
        for needle in REQUIRED_IN_SOURCES.get(relative, []):
            if needle not in text:
                failures.append(
                    f"{relative} does not carry '{needle}': the blind query of the "
                    "client travels through the overlay, so the shard is reached over "
                    "a private route and not directly"
                )
        for pattern, reason in by_file.get(relative, []):
            match = pattern.search(code)
            if match:
                failures.append(
                    f"{relative} carries {reason} ({match.group(0)}): the blind query "
                    "of the client travels through the overlay"
                )
        # The boundaries of the overlay are kept by the code and not only
        # by the texts.
        for needle in REQUIRED_BOUNDARIES.get(relative, []):
            if needle not in text:
                failures.append(
                    f"{relative} does not carry '{needle}': a relay forwards to the "
                    "nodes of its own routing table, the receiver of a request "
                    "answers over a hop that it knows, and the regressions that "
                    "prove both have to exist"
                )
        for pattern, reason in targets.get(relative, []):
            match = pattern.search(code)
            if match:
                failures.append(f"{relative} carries {reason} ({match.group(0)})")

    # The texts do not offer a mode that does not exist.
    for relative in TEXT_FILES:
        text = read(relative)
        for phrase in FORBIDDEN_IN_TEXTS:
            if phrase in text:
                failures.append(
                    f"{relative} still says '{phrase}': the client has one network, "
                    "and the vocabulary of two modes is gone"
                )

    # The surfaces of the discovery plane say that the blind query travels
    # through the overlay.
    for relative, phrases in REQUIRED_OVERLAY_DISCOVERY.items():
        text = plain(read(relative), relative.endswith(".html"))
        for phrase in phrases:
            if phrase.lower() not in text.lower():
                failures.append(
                    f"{relative} does not say '{phrase}': the blind query travels "
                    "through the overlay, without implying sender anonymity"
                )

    # Every surface that the user reads carries the statement of the
    # promise.
    for relative, phrases in REQUIRED_IN_TEXTS.items():
        text = plain(read(relative), relative.endswith(".html"))
        for phrase in phrases:
            if phrase.lower() not in text.lower():
                failures.append(
                    f"{relative} does not say '{phrase}': the user has to be told "
                    "that the public network of BitTorrent is never contacted"
                )

    # The README names the observers that it does not hide.
    for relative, phrases in REQUIRED_FACTS.items():
        text = plain(read(relative), relative.endswith(".html"))
        for phrase in phrases:
            if phrase.lower() not in text.lower():
                failures.append(
                    f"{relative} does not name '{phrase}': the document has to name "
                    "the observer that the client does not hide"
                )

    # The interface of the client names the observers as well.
    for relative, phrases in REQUIRED_OBSERVERS.items():
        text = plain(read(relative), relative.endswith(".html"))
        for phrase in phrases:
            if phrase.lower() not in text.lower():
                failures.append(
                    f"{relative} does not name '{phrase}': the screen that talks about "
                    "the privacy has to name the observer that the client does not hide"
                )

    failures.extend(check_search_privacy(
        read("android/app/src/main/java/org/blackbox/app/ui/screens/SearchScreen.kt"),
        read("core/crates/blackbox-node/src/main.rs"),
    ))

    # Do not let the nonstandard keyed hash disappear from privacy surfaces.
    for relative in REQUIRED_CRYPTO_DISCLOSURE:
        text = plain(read(relative), relative.endswith(".html")).lower()
        for phrase in ["not standard hmac-sha3-512", "not been independently reviewed"]:
            if phrase not in text:
                failures.append(
                    f"{relative} does not say '{phrase}': the legacy keyed hash "
                    "and its review status must be disclosed"
                )

    # Every surface that carries the product carries the name of the
    # product.
    for relative in PRODUCT_SURFACES:
        if PRODUCT not in plain(read(relative)):
            failures.append(f"{relative} does not carry the name of the product")

    if failures:
        for failure in failures:
            print(failure)
        return 1

    print(
        f"the product speaks one network: {scanned} sources carry no path to the "
        f"public network and do not hand out the catalogue of the overlay, "
        f"{len(TEXT_FILES)} texts do not offer a mode that does not "
        f"exist, {len(REQUIRED_FACTS)} documents name the observers that the client "
        f"does not hide, and {len(PRODUCT_SURFACES)} surfaces carry the name of the "
        "product"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

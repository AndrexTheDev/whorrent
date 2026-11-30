package org.blackbox.core

/**
 * Thin binding to the Rust core.
 *
 * The native library is built by the CI with `cargo-ndk` and packaged as
 * `libblackbox_ffi.so` for every supported ABI.  Every call returns a JSON
 * document so that the Kotlin side stays free of binary parsing rules.
 */
object BlackBoxNative {

    init {
        System.loadLibrary("blackbox_ffi")
    }

    /** Start the engine and return its handle, or `-1` on failure. */
    external fun nativeStart(configJson: String): Long

    /**
     * Start the engine and carry the reason of a refusal with the refusal.
     *
     * Returns `{ "ok": true, "handle": N }` when the engine started and
     * `{ "ok": false, "code": ..., "message": ... }` when it did not.  The
     * reason belongs to this start: a client that starts the engine from
     * several threads gets the reason of its own refusal and not the
     * reason of a refusal that happened in between.
     */
    external fun nativeStartReasoned(configJson: String): String

    /**
     * The reason of the last start that failed.
     *
     * Returns `{ "ok": true, "failure": <the reason or null> }`.  A start
     * that fails answers with `-1` only, and the client has to know why
     * the engine did not start.
     */
    external fun nativeStartFailure(): String

    /** Stop the engine. */
    external fun nativeStop(handle: Long)

    /** Search the index, returns `{ "ok": true, "hits": [ ... ] }`. */
    external fun nativeSearch(handle: Long, query: String): String

    /** Add a torrent, returns `{ "ok": true, "torrent": { ... } }`. */
    external fun nativeAddTorrent(handle: Long, magnet: String): String

    /** List the transfers, returns `{ "ok": true, "torrents": [ ... ] }`. */
    external fun nativeListTorrents(handle: Long): String

    /** Diagnostics of the engine, returns `{ "ok": true, "diagnostics": { ... } }`. */
    external fun nativeDiagnostics(handle: Long): String

    /** Run the adversarial self test. */
    external fun nativeSelftest(): String

    /** Pause a transfer. */
    external fun nativePause(handle: Long, id: String): String

    /** Resume a transfer. */
    external fun nativeResume(handle: Long, id: String): String

    /** Cancel a transfer and wipe the blinded data. */
    external fun nativeCancel(handle: Long, id: String): String

    /**
     * Remove every blinded file of the engine.
     *
     * Returns `{ "ok": true, "forgotten": <number of transfers> }`.
     */
    external fun nativeWipe(handle: Long): String

    /**
     * Start the standard mode of the engine.
     *
     * The standard mode speaks the **public** protocol of BitTorrent: the
     * trackers and the peers of a swarm see the address of the client and
     * the content of the swarm is public to everybody who knows its
     * identifier.  The client shows the warning of the core next to the
     * mode; the warning is asked for with [nativeStandardWarning].
     */
    external fun nativeStandardStart(handle: Long, configJson: String): String

    /** Stop the standard mode of the engine. */
    external fun nativeStandardStop(handle: Long): String

    /** Add a torrent of the standard mode by magnet link. */
    external fun nativeStandardAdd(handle: Long, magnet: String): String

    /** Add a torrent of the standard mode by its document. */
    external fun nativeStandardAddFile(handle: Long, document: ByteArray): String

    /** List the torrents of the standard mode. */
    external fun nativeStandardList(handle: Long): String

    /** Pause a torrent of the standard mode. */
    external fun nativeStandardPause(handle: Long, infoHash: String): String

    /** Resume a torrent of the standard mode. */
    external fun nativeStandardResume(handle: Long, infoHash: String): String

    /** Remove a torrent of the standard mode. */
    external fun nativeStandardRemove(handle: Long, infoHash: String): String

    /**
     * The warning of the standard mode.
     *
     * The words come from the core, so that every version of the client
     * says the same thing about what the standard mode gives away.
     */
    external fun nativeStandardWarning(): String

    /** Version of the native core. */
    external fun nativeVersion(): String
}

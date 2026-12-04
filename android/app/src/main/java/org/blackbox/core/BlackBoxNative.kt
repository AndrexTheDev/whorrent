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

    /**
     * Publish a content of this node and serve it.
     *
     * The payload travels as hexadecimal text, the keywords as a JSON array
     * of strings.  Returns `{ "ok": true, "publication": { ... } }` with the
     * magnet link, the content id, the identifier of the plan, the size, the
     * number of the chunks and the keywords that were indexed.
     */
    external fun nativePublish(
        handle: Long,
        name: String,
        dataHex: String,
        keywordsJson: String,
        discoverable: Boolean
    ): String

    /** The contents that this node serves, `{ "ok": true, "served": [ ... ] }`. */
    external fun nativeServed(handle: Long): String

    /**
     * Withdraw a content that this node published.
     *
     * `contentId` is the hexadecimal spelling that `nativePublish` answered
     * with.  A withdrawal of this directory is not a revocation of a magnet
     * link and does not reach a client that already has the bytes.
     */
    external fun nativeWithdraw(handle: Long, contentId: String): String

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

    /** Version of the native core. */
    external fun nativeVersion(): String
}

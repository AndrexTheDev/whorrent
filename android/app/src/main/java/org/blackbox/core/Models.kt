package org.blackbox.core

import org.json.JSONArray
import org.json.JSONObject

/** A hit of the blind search. */
data class SearchHit(
    val magnet: String,
    val magnetUri: String,
    val descriptorId: String,
    val size: Long,
    val source: String
)

/** The state of a transfer. */
enum class TransferState {
    RESOLVING,
    DOWNLOADING,
    SEEDING,
    PAUSED,
    FAILED;

    companion object {
        fun parse(value: String?): TransferState = when (value?.lowercase()) {
            "resolving" -> RESOLVING
            "downloading" -> DOWNLOADING
            "seeding" -> SEEDING
            "paused" -> PAUSED
            "failed" -> FAILED
            else -> RESOLVING
        }
    }
}

/** A transfer known to the engine. */
data class TorrentStatus(
    val id: String,
    val magnet: String,
    val name: String,
    val size: Long,
    val chunkCount: Long,
    val completed: Long,
    val state: TransferState,
    val error: String?
) {
    /** Progress in percent. */
    val progress: Float
        get() = if (chunkCount <= 0L) 0f else (completed.toFloat() / chunkCount.toFloat()).coerceIn(0f, 1f)
}

/**
 * A torrent of the standard mode of BitTorrent.
 *
 * The standard mode is a **public** network: the tracker and the peers
 * of the swarm see the address of the client.  The model carries the
 * progress of the transfer and the reason of the last failure.
 */
data class StandardTorrentStatus(
    /** The identifier of the content, written as hexadecimal. */
    val infoHash: String,
    /** The name of the content. */
    val name: String,
    /** The state of the transfer ("resolving", "downloading", ...). */
    val state: String,
    /** The number of the bytes of the content. */
    val totalLength: Long,
    /** The number of the bytes that the client has. */
    val downloaded: Long,
    /** The number of the pieces of the content. */
    val pieceCount: Long,
    /** The number of the pieces that the client has. */
    val completed: Long,
    /** The number of the peers that the client talks to. */
    val peers: Int,
    /** The reason of the last failure. */
    val error: String?,
    /**
     * The warning of the trackers, if they gave one.
     *
     * A tracker that is not happy with the client says why, and the
     * user has to know it: the client finds nobody and does not know
     * why.
     */
    val warning: String?,
    /** The number of the peers that have the whole content. */
    val seeders: Long,
    /** The number of the peers that have a part of the content. */
    val leechers: Long
) {
    /**
     * Progress in percent.
     *
     * The progress is the share of the bytes that the client has: the
     * number of the pieces jumps at the end of the content, because the
     * last piece is smaller than the others.
     */
    val progress: Float
        get() = if (totalLength <= 0L) {
            0f
        } else {
            (downloaded.toFloat() / totalLength.toFloat()).coerceIn(0f, 1f)
        }
}

/** The state of the session of the standard mode. */
data class StandardSessionInfo(
    /** Whether the session is running. */
    val running: Boolean,
    /** The identifier of the client, written as hexadecimal. */
    val peerId: String,
    /** The port on which the client listens. */
    val port: Int,
    /**
     * The warning that the interface has to show next to the mode.
     *
     * The words come from the core: the standard protocol of BitTorrent
     * is not anonymous, and the client has to say so.
     */
    val warning: String
)

/** Result of the forensic audit of the blinded store. */
data class AuditReport(
    val clean: Boolean,
    val filesScanned: Int,
    val plaintextLeaks: Int,
    val nameLeaks: Int,
    val minEntropy: Double,
    val summary: String
)

/** Diagnostics of the running engine. */
data class Diagnostics(
    val privacy: String,
    val hops: Int,
    val frameSize: Int,
    val midLatency: Boolean,
    val discoveryMode: String,
    val indexShards: Int,
    val indexedKeywords: Int,
    val routingTable: Int,
    val packetsSent: Long,
    val packetsRelayed: Long,
    val packetsDelivered: Long,
    /**
     * Packets that were dropped because they could not be understood.
     *
     * A malformed packet is never answered, but it is counted: a packet
     * that disappears without a trace is a failure nobody can see.
     */
    val packetsDropped: Long,
    val storeBlocks: Int,
    val storePoolBlocks: Int,
    val storeBytes: Long,
    /** Why the store could not be read (null when it could). */
    val storeError: String?,
    val audit: AuditReport
)

/** One adversarial scenario of the self test. */
data class ScenarioResult(
    val id: String,
    val title: String,
    val passed: Boolean,
    val summary: String,
    val metrics: Map<String, Any?>
)

/** Report of the adversarial self test. */
data class SelfTestReport(
    val passed: Boolean,
    val scenarios: List<ScenarioResult>
)

/** Result of a native call. */
sealed class NativeResult<out T> {
    data class Success<T>(val value: T) : NativeResult<T>()
    data class Failure(val code: String, val message: String) : NativeResult<Nothing>()
}

/** JSON helpers that translate the native payloads into Kotlin models. */
object Parsers {

    /**
     * Parse the answer of `nativeStartFailure`.
     *
     * The answer carries the reason of the last start that failed, or
     * `null` when the last start worked.  A payload that cannot be read
     * is a failure of the bridge itself.
     */
    fun parseStartFailure(raw: String): NativeResult<String?> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the native layer refused to answer")
            )
        }
        if (!root.has("failure") || root.isNull("failure")) {
            return NativeResult.Success(null)
        }
        return NativeResult.Success(root.optString("failure"))
    }

    /**
     * Parse the answer of `nativeStartReasoned`.
     *
     * The answer carries the handle of the engine that started, or the
     * reason of the refusal.  The reason belongs to this start, so the
     * client does not have to ask for the reason of the last refusal,
     * which could be the reason of another start.
     */
    fun parseStartOutcome(raw: String): NativeResult<Long> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the engine did not start")
            )
        }
        val handle = root.optLong("handle", -1L)
        if (handle <= 0L) {
            return NativeResult.Failure(
                "invariant",
                "the core started the engine without a handle"
            )
        }
        return NativeResult.Success(handle)
    }

    /** Parse the answer of `nativeSearch`. */
    fun parseSearch(raw: String): NativeResult<List<SearchHit>> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the search failed")
            )
        }
        val hits = root.optJSONArray("hits") ?: JSONArray()
        return NativeResult.Success((0 until hits.length()).map { index ->
            val item = hits.getJSONObject(index)
            SearchHit(
                magnet = item.optString("magnet"),
                magnetUri = item.optString("magnet_uri"),
                descriptorId = item.optString("descriptor_id"),
                size = item.optLong("size"),
                source = item.optString("source")
            )
        })
    }

    /** Parse the answer of `nativeListTorrents`. */
    fun parseTorrents(raw: String): NativeResult<List<TorrentStatus>> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the request failed")
            )
        }
        val array = root.optJSONArray("torrents") ?: JSONArray()
        return NativeResult.Success((0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            TorrentStatus(
                id = item.optString("id"),
                magnet = item.optString("magnet"),
                name = item.optString("name"),
                size = item.optLong("size"),
                chunkCount = item.optLong("chunk_count"),
                completed = item.optLong("completed"),
                state = TransferState.parse(item.optString("state")),
                error = if (item.isNull("error")) null else item.optString("error")
            )
        })
    }

    /** Parse the answer of `nativeDiagnostics`. */
    fun parseDiagnostics(raw: String): NativeResult<Diagnostics> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the request failed")
            )
        }
        val item = root.optJSONObject("diagnostics") ?: JSONObject()
        val store = item.optJSONObject("store") ?: JSONObject()
        val audit = item.optJSONObject("audit") ?: JSONObject()
        return NativeResult.Success(
            Diagnostics(
                privacy = item.optString("privacy"),
                hops = item.optInt("hops"),
                frameSize = item.optInt("frame_size"),
                midLatency = item.optBoolean("mid_latency"),
                discoveryMode = item.optString("discovery_mode"),
                indexShards = item.optInt("index_shards"),
                indexedKeywords = item.optInt("indexed_keywords"),
                routingTable = item.optInt("routing_table"),
                packetsSent = item.optLong("packets_sent"),
                packetsRelayed = item.optLong("packets_relayed"),
                packetsDelivered = item.optLong("packets_delivered"),
                packetsDropped = item.optLong("packets_dropped"),
                storeBlocks = store.optInt("blocks"),
                storePoolBlocks = store.optInt("pool_blocks"),
                storeBytes = store.optLong("total_bytes"),
                // A store that cannot be read is not an empty store: the
                // reason is kept, so that the numbers of the store are not
                // read as "there is nothing on the disk".
                storeError = if (item.isNull("store_error")) {
                    null
                } else {
                    item.optString("store_error")
                },
                audit = AuditReport(
                    clean = audit.optBoolean("clean"),
                    filesScanned = audit.optInt("files_scanned"),
                    plaintextLeaks = audit.optInt("plaintext_leaks"),
                    nameLeaks = audit.optInt("name_leaks"),
                    minEntropy = audit.optDouble("min_entropy"),
                    summary = audit.optString("summary")
                )
            )
        )
    }

    /** Parse the answer of `nativeStandardList`. */
    fun parseStandardTorrents(raw: String): NativeResult<List<StandardTorrentStatus>> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the request failed")
            )
        }
        val array = root.optJSONArray("torrents") ?: JSONArray()
        return NativeResult.Success((0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            StandardTorrentStatus(
                infoHash = item.optString("info_hash"),
                name = item.optString("name"),
                state = item.optString("state"),
                totalLength = item.optLong("total_length"),
                downloaded = item.optLong("downloaded"),
                pieceCount = item.optLong("piece_count"),
                completed = item.optLong("completed"),
                peers = item.optInt("peers"),
                error = if (item.isNull("error")) null else item.optString("error"),
                warning = if (item.isNull("warning")) null else item.optString("warning"),
                seeders = item.optLong("seeders"),
                leechers = item.optLong("leechers")
            )
        })
    }

    /** Parse the answer of `nativeStandardStart`. */
    fun parseStandardSession(raw: String): NativeResult<StandardSessionInfo> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the standard mode did not start")
            )
        }
        val item = root.optJSONObject("standard") ?: JSONObject()
        return NativeResult.Success(
            StandardSessionInfo(
                running = item.optBoolean("running"),
                peerId = item.optString("peer_id"),
                port = item.optInt("port"),
                warning = item.optString("warning")
            )
        )
    }

    /** Parse the answer of `nativeStandardWarning`. */
    fun parseStandardWarning(raw: String): NativeResult<String> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the warning is not available")
            )
        }
        return NativeResult.Success(root.optString("warning"))
    }

    /** Parse the answer of `nativeSelftest`. */
    fun parseSelfTest(raw: String): NativeResult<SelfTestReport> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the self test failed")
            )
        }
        val report = root.optJSONObject("report") ?: JSONObject()
        val array = report.optJSONArray("scenarios") ?: JSONArray()
        val scenarios = (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            val metrics = mutableMapOf<String, Any?>()
            val metricObject = item.optJSONObject("metrics")
            if (metricObject != null) {
                metricObject.keys().forEach { key -> metrics[key] = metricObject.opt(key) }
            }
            ScenarioResult(
                id = item.optString("id"),
                title = item.optString("title"),
                passed = item.optBoolean("passed"),
                summary = item.optString("summary"),
                metrics = metrics
            )
        }
        return NativeResult.Success(
            SelfTestReport(passed = report.optBoolean("passed"), scenarios = scenarios)
        )
    }
}

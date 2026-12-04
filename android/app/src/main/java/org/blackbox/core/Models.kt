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
 * A content that this node published and serves.
 *
 * The magnet link is the whole answer of a publication: it names the
 * content, the secret that opens the plan, the route of the provider and
 * the identifier of the plan.
 */
data class Publication(
    val magnetUri: String,
    val contentId: String,
    val descriptorId: String,
    val size: Long,
    val chunkCount: Long,
    val keywords: List<String>
)

/** One content that this node serves. */
data class ServedContent(
    val magnetUri: String,
    val name: String,
    /** The content id, the hexadecimal spelling of a publication. */
    val contentId: String,
    val size: Long,
    val chunkCount: Long,
    /**
     * Whether the secret of the content travels with the descriptor.
     *
     * A content that is not discoverable can be downloaded by whoever
     * holds the magnet link and by nobody else: a blind search finds the
     * title, and the title alone does not open the plan.
     */
    val discoverable: Boolean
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
    /**
     * The level of one session of cover traffic, in frames.
     *
     * Zero means that this client sends no cover frames: the count of the
     * frames of a transfer follows the transfer.
     */
    val coverFrames: Int,
    /** The level that the core recommends for a session of cover traffic. */
    val recommendedCoverFrames: Int,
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
     * Read a byte field that the core writes as a plain JSON array.
     *
     * The fields that are not a digest of the core are arrays of numbers;
     * an empty answer is an empty string and not a failure: a field that
     * the core did not write is not a field that the client invents.
     */
    private fun readBytes(array: JSONArray?): String {
        if (array == null || array.length() == 0) {
            return ""
        }
        return (0 until array.length()).joinToString("") { index ->
            val byte = array.optInt(index) and 0xFF
            "%02x".format(byte)
        }
    }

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

    /**
     * Parse the answer of `nativePublish`.
     *
     * The answer carries the magnet link of the content that was published.
     * A publication that the core refused carries the reason, so that the
     * user knows what to change - an empty payload, a payload that is too
     * large or a directory that refused the announcement.
     */
    fun parsePublication(raw: String): NativeResult<Publication> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the content could not be published")
            )
        }
        val item = root.optJSONObject("publication")
            ?: return NativeResult.Failure("parse", "the answer carries no publication")
        val keywords = item.optJSONArray("keywords") ?: JSONArray()
        return NativeResult.Success(
            Publication(
                magnetUri = item.optString("magnet_uri"),
                // The content id is a digest, so the core writes it as
                // hexadecimal text; the identifier of the plan is a plain
                // array of 16 bytes.
                contentId = item.optString("content_id"),
                descriptorId = readBytes(item.optJSONArray("descriptor_id")),
                size = item.optLong("size"),
                chunkCount = item.optLong("chunk_count"),
                keywords = (0 until keywords.length()).map { index ->
                    keywords.optString(index)
                }
            )
        )
    }

    /**
     * Parse the answer of `nativeWithdraw`.
     *
     * The answer says whether a publication was withdrawn.  `false` is not
     * a failure: the content was gone already, and the publication is gone
     * either way - a client that read "there was nothing to withdraw" as an
     * error would try a withdrawal that cannot succeed.
     */
    fun parseWithdrawal(raw: String): NativeResult<Boolean> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the content could not be withdrawn")
            )
        }
        return NativeResult.Success(root.optBoolean("withdrawn", false))
    }

    /** Parse the answer of `nativeServed`. */
    fun parseServed(raw: String): NativeResult<List<ServedContent>> {
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult.Failure("parse", "the native layer returned invalid JSON")
        if (!root.optBoolean("ok", false)) {
            return NativeResult.Failure(
                root.optString("code", "error"),
                root.optString("message", "the served contents could not be read")
            )
        }
        val array = root.optJSONArray("served") ?: JSONArray()
        return NativeResult.Success((0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            ServedContent(
                magnetUri = item.optString("magnet_uri"),
                name = item.optString("name"),
                // The core spells the content id the way the publication
                // did, so this id is the one a withdrawal names.
                contentId = item.optString("content_id"),
                size = item.optLong("size"),
                chunkCount = item.optLong("chunk_count"),
                discoverable = item.optBoolean("discoverable")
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
                // A document of an older core does not name the cover
                // traffic: zero is what such a core does, not a guess.
                coverFrames = item.optInt("cover_frames", 0),
                recommendedCoverFrames = item.optInt("recommended_cover_frames", 0),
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

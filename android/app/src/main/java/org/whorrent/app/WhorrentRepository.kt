package org.whorrent.app

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.whorrent.core.Diagnostics
import org.whorrent.core.EngineRun
import org.whorrent.core.EngineSession
import org.whorrent.core.NativeResult
import org.whorrent.core.Parsers
import org.whorrent.core.SearchHit
import org.whorrent.core.SelfTestReport
import org.whorrent.core.TorrentStatus
import org.whorrent.core.WhorrentNative

/** Privacy level of the client. */
enum class PrivacyLevel(val id: String, val label: String, val description: String) {
    STANDARD("standard", "Standard", "One hop, no padding, no jitter - fastest, weakest"),
    BALANCED("balanced", "Balanced", "Three hops, padded frames, shaped latency"),
    PARANOID("paranoid", "Paranoid", "Five hops, padded frames, shaped latency - strongest");

    companion object {
        fun from(id: String): PrivacyLevel = values().firstOrNull { it.id == id } ?: BALANCED
    }
}

/** Runtime settings of the client. */
data class EngineSettings(
    val privacy: PrivacyLevel = PrivacyLevel.BALANCED,
    val dataDirectory: String,
    val indexShards: Int = 2,
    /**
     * Seed of the engine.
     *
     * It drives the blind queries of the discovery plane and the choice of
     * the reply paths.  A fixed seed would let an operator recognise a query
     * and link it to the ones before it, so the seed is random and only
     * lives as long as the engine does.
     */
    val seed: Long = randomSeed(),
    val jitterRate: Double = 6.0,
    val frameSize: Int = 10 * 1024
)

/** A random seed for the engine. */
private fun randomSeed(): Long {
    val bytes = ByteArray(8)
    java.security.SecureRandom().nextBytes(bytes)
    var seed = 0L
    for (index in bytes.indices.reversed()) {
        seed = (seed shl 8) or (bytes[index].toLong() and 0xFF)
    }
    return seed
}

/**
 * Owns the native engine and exposes it to the UI.
 *
 * All native calls run on the IO dispatcher, the UI observes the state
 * through [StateFlow]s.
 */
class WhorrentRepository(context: Context) {

    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * The engine that runs.
     *
     * The session keeps the handle and the refresh job together and
     * serialises the changes: a start that overlaps with another one would
     * leave the first engine running without anybody holding its handle.
     */
    private val session = EngineSession { run ->
        run.refresh.cancel()
        try {
            WhorrentNative.nativeStop(run.handle)
        } catch (error: UnsatisfiedLinkError) {
            Log.w(TAG, "the native core could not be stopped: ${error.message}")
        }
    }

    private val _torrents = MutableStateFlow<List<TorrentStatus>>(emptyList())
    val torrents: StateFlow<List<TorrentStatus>> = _torrents.asStateFlow()

    private val _hits = MutableStateFlow<List<SearchHit>>(emptyList())
    val hits: StateFlow<List<SearchHit>> = _hits.asStateFlow()

    private val _diagnostics = MutableStateFlow<Diagnostics?>(null)
    val diagnostics: StateFlow<Diagnostics?> = _diagnostics.asStateFlow()

    private val _status = MutableStateFlow("idle")
    val status: StateFlow<String> = _status.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    /** Start the native engine with the given settings. */
    suspend fun start(settings: EngineSettings): Boolean = withContext(Dispatchers.IO) {
        val config = JSONObject().apply {
            put("data_dir", settings.dataDirectory)
            put("privacy", settings.privacy.id)
            put("frame_size", settings.frameSize)
            put("jitter_rate", settings.jitterRate)
            put("discovery_mode", "split_pir")
            put("index_shards", settings.indexShards)
            put("seed", settings.seed)
            put("overlay", true)
            put("overlay_nodes", 8)
            put("background_threads", true)
        }
        // The engine of a previous start is released first.  The whole
        // change happens inside the session, so that two starts that
        // overlap cannot leave the first engine running.
        val run = try {
            session.replace {
                val handle = WhorrentNative.nativeStart(config.toString())
                if (handle <= 0L) {
                    null
                } else {
                    EngineRun(
                        handle,
                        scope.launch {
                            while (true) {
                                refresh()
                                delay(1000)
                            }
                        }
                    )
                }
            }
        } catch (error: UnsatisfiedLinkError) {
            _status.value = "the native core is missing"
            _lastError.value =
                "libwhorrent_ffi.so was not found, build the native core with cargo-ndk"
            return@withContext false
        }
        if (run == null) {
            _status.value = "the engine could not be started"
            _lastError.value = "the native engine refused to start"
            return@withContext false
        }
        _status.value = "connected"
        refresh()
        true
    }

    /** Stop the native engine. */
    fun stop() {
        session.close()
    }

    /** The version of the native core. */
    fun nativeVersion(): String = try {
        WhorrentNative.nativeVersion()
    } catch (error: UnsatisfiedLinkError) {
        "unavailable"
    }

    /** Run a blind search. */
    suspend fun search(query: String): List<SearchHit> = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext emptyList()
        _status.value = "searching"
        val raw = try {
            WhorrentNative.nativeSearch(handle, query)
        } catch (error: UnsatisfiedLinkError) {
            _status.value = "idle"
            _lastError.value = "the native core is not available"
            return@withContext emptyList()
        }
        when (val parsed = Parsers.parseSearch(raw)) {
            is NativeResult.Success -> {
                _status.value = "idle"
                _hits.value = parsed.value
                parsed.value
            }
            is NativeResult.Failure -> {
                _status.value = "idle"
                _lastError.value = parsed.message
                _hits.value = emptyList()
                emptyList()
            }
        }
    }

    /** Add a torrent and start the transfer. */
    suspend fun addTorrent(magnet: String): Boolean = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext false
        val raw = try {
            WhorrentNative.nativeAddTorrent(handle, magnet)
        } catch (error: UnsatisfiedLinkError) {
            _lastError.value = "the native core is not available"
            return@withContext false
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root != null && root.optBoolean("ok", false)) {
            refresh()
            true
        } else {
            _lastError.value = root?.optString("message") ?: "the torrent could not be added"
            false
        }
    }

    /** Pause a transfer. */
    suspend fun pause(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle
        if (handle != null) WhorrentNative.nativePause(handle, id)
        refresh()
    }

    /** Resume a transfer. */
    suspend fun resume(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle
        if (handle != null) WhorrentNative.nativeResume(handle, id)
        refresh()
    }

    /**
     * Cancel a transfer and wipe its blinded data.
     *
     * The cancellation removes the blinded files of the content first.  If
     * that fails the torrent stays in the list, so that the cancellation can
     * be tried again instead of leaving files behind that nobody knows
     * about.  The reason is shown to the user.
     */
    suspend fun cancel(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        val raw = try {
            WhorrentNative.nativeCancel(handle, id)
        } catch (error: UnsatisfiedLinkError) {
            _lastError.value = "the native core is not available"
            return@withContext
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            _lastError.value = root?.optString("message")
                ?: "the blinded data of the torrent could not be removed"
        } else {
            // The blinded data is gone, an old reason must not stay on the
            // screen.
            _lastError.value = null
        }
        refresh()
    }

    /** Run the adversarial self test. */
    suspend fun selfTest(): SelfTestReport? = withContext(Dispatchers.IO) {
        val raw = try {
            WhorrentNative.nativeSelftest()
        } catch (error: UnsatisfiedLinkError) {
            _lastError.value = "the native core is not available"
            return@withContext null
        }
        when (val parsed = Parsers.parseSelfTest(raw)) {
            is NativeResult.Success -> parsed.value
            is NativeResult.Failure -> {
                Log.w(TAG, "the self test failed: ${parsed.message}")
                null
            }
        }
    }

    /** Refresh the torrents and the diagnostics. */
    suspend fun refresh() = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        try {
            val torrents = Parsers.parseTorrents(WhorrentNative.nativeListTorrents(handle))
            if (torrents is NativeResult.Success) {
                _torrents.value = torrents.value
            }
            val diagnostics = Parsers.parseDiagnostics(WhorrentNative.nativeDiagnostics(handle))
            if (diagnostics is NativeResult.Success) {
                _diagnostics.value = diagnostics.value
            }
        } catch (error: UnsatisfiedLinkError) {
            _lastError.value = "the native core is not available"
        }
    }

    /** The directory that holds the blinded store. */
    fun defaultDataDirectory(): String = "${appContext.filesDir}/whorrent"

    private companion object {
        const val TAG = "WhorrentRepository"
    }
}

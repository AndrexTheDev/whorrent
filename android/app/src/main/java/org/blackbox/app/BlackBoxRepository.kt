package org.blackbox.app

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
import org.blackbox.core.Diagnostics
import org.blackbox.core.EngineRun
import org.blackbox.core.EngineSeed
import org.blackbox.core.EngineSession
import org.blackbox.core.NativeBridge
import org.blackbox.core.NativeResult
import org.blackbox.core.Parsers
import org.blackbox.core.SearchHit
import org.blackbox.core.SelfTestReport
import org.blackbox.core.TorrentStatus
import org.blackbox.core.BlackBoxNative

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
    val jitterRate: Double = 6.0,
    val frameSize: Int = 10 * 1024
)

/**
 * Owns the native engine and exposes it to the UI.
 *
 * All native calls run on the IO dispatcher, the UI observes the state
 * through [StateFlow]s.
 */
class BlackBoxRepository(context: Context) {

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
        val stopped = NativeBridge.call("stop") {
            BlackBoxNative.nativeStop(run.handle)
        }
        when (stopped) {
            is NativeBridge.Outcome.Ok -> Unit
            is NativeBridge.Outcome.Missing ->
                Log.w(TAG, "the native core is missing: ${stopped.message}")
            is NativeBridge.Outcome.Failed ->
                Log.w(TAG, "the native core could not be stopped: ${stopped.message}")
        }
        Unit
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

    /**
     * The reason why the last start of the engine failed.
     *
     * The reason of the start belongs to the settings that were applied:
     * it is shown on the screen of the settings and not on the screens of
     * the search and of the transfers, which have their own reasons.
     */
    private val _startFailure = MutableStateFlow<String?>(null)
    val startFailure: StateFlow<String?> = _startFailure.asStateFlow()

    /**
     * The reason why the last read of the diagnostics failed.
     *
     * The reason belongs to the privacy screen: the numbers that are on
     * the screen are the ones of the last read, and a read that failed has
     * to say so there.  The other screens have their own reasons.
     */
    private val _diagnosticsFailure = MutableStateFlow<String?>(null)
    val diagnosticsFailure: StateFlow<String?> = _diagnosticsFailure.asStateFlow()

    /** Start the native engine with the given settings. */
    suspend fun start(settings: EngineSettings): Boolean = withContext(Dispatchers.IO) {
        // Every run of the engine draws its own seed: a seed that is used
        // twice would let an operator recognise the blind queries of the
        // second run and link them to the ones of the first run.
        val config = JSONObject().apply {
            put("data_dir", settings.dataDirectory)
            put("privacy", settings.privacy.id)
            put("frame_size", settings.frameSize)
            put("jitter_rate", settings.jitterRate)
            put("discovery_mode", "split_pir")
            put("index_shards", settings.indexShards)
            put("seed", EngineSeed.random())
            put("overlay", true)
            put("overlay_nodes", 8)
            put("background_threads", true)
        }
        // The engine that is replaced knows nothing about the transfers of
        // its predecessor.  Its state is cleared, otherwise the screen
        // would show the results of an engine that is not running any more.
        _hits.value = emptyList()
        _torrents.value = emptyList()
        _diagnostics.value = null
        // The reason of a failed read of the last engine belongs to that
        // engine: it must not stay on the screen of the new one.
        _diagnosticsFailure.value = null

        // The engine of a previous start is released first.  The whole
        // change happens inside the session, so that two starts that
        // overlap cannot leave the first engine running.
        var failure: String? = null
        val run = session.replace {
            when (val started = NativeBridge.call("start") {
                BlackBoxNative.nativeStartReasoned(config.toString())
            }) {
                is NativeBridge.Outcome.Ok -> {
                    // The reason of a refusal travels with the refusal:
                    // the client does not have to ask for the reason of
                    // the last refusal, which could be the reason of
                    // another start.
                    when (val outcome = Parsers.parseStartOutcome(started.value)) {
                        is NativeResult.Success -> EngineRun(
                            outcome.value,
                            scope.launch {
                                while (true) {
                                    refresh()
                                    delay(1000)
                                }
                            }
                        )
                        is NativeResult.Failure -> {
                            // The core refused the configuration and it
                            // named the reason: the user knows what to
                            // change.  A bridge that answers with
                            // something else is asked for the reason of
                            // the last refusal, which is the best that
                            // can be done then.
                            failure = if (outcome.message.isBlank()) {
                                startFailureReason() ?: outcome.message
                            } else {
                                outcome.message
                            }
                            null
                        }
                    }
                }
                is NativeBridge.Outcome.Missing -> {
                    failure = started.message
                    null
                }
                is NativeBridge.Outcome.Failed -> {
                    failure = started.message
                    null
                }
            }
        }
        if (run == null) {
            _status.value = "the engine could not be started"
            _lastError.value = failure ?: "the native engine refused to start"
            _startFailure.value = _lastError.value
            return@withContext false
        }
        _status.value = "connected"
        _lastError.value = null
        _startFailure.value = null
        refresh()
        true
    }

    /** Stop the native engine. */
    fun stop() {
        // The stop does not run on the thread of the interface: the
        // session waits for the job that polls the state of the engine
        // before the engine is released, and the thread of the interface
        // must not be blocked by it.
        scope.launch { session.close() }
    }

    /** The version of the native core. */
    fun nativeVersion(): String = when (
        val version = NativeBridge.call("version") { BlackBoxNative.nativeVersion() }
    ) {
        is NativeBridge.Outcome.Ok -> version.value
        else -> "unavailable"
    }

    /** Run a blind search. */
    suspend fun search(query: String): List<SearchHit> = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext emptyList()
        }
        _status.value = "searching"
        val raw = when (
            val answer = NativeBridge.call("search") {
                BlackBoxNative.nativeSearch(handle, query)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _status.value = "idle"
                _lastError.value = answer.message
                return@withContext emptyList()
            }
            is NativeBridge.Outcome.Failed -> {
                _status.value = "idle"
                _lastError.value = answer.message
                return@withContext emptyList()
            }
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
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext false
        }
        val raw = when (
            val answer = NativeBridge.call("add torrent") {
                BlackBoxNative.nativeAddTorrent(handle, magnet)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext false
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext false
            }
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

    /**
     * Pause a transfer.
     *
     * The answer of the native core is checked: a pause that the core
     * refused has to reach the user instead of disappearing.
     */
    suspend fun pause(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("pause") {
                BlackBoxNative.nativePause(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext
            }
        }
        reportFailure(raw, "the transfer could not be paused")
        refresh()
    }

    /** Resume a transfer. */
    suspend fun resume(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("resume") {
                BlackBoxNative.nativeResume(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext
            }
        }
        reportFailure(raw, "the transfer could not be resumed")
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
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("cancel") {
                BlackBoxNative.nativeCancel(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext
            }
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

    /**
     * Remove every blinded file of the engine and forget its transfers.
     *
     * The store of the engine lives on the disk and outlives the engine: a
     * restart of the client, a change of the privacy level or a crash leave
     * files behind that the engine does not know any more.  Such a file
     * cannot be removed with a cancellation, because the key that addresses
     * it is derived from the secret of the content.  The wipe is the way
     * out.
     *
     * @return the number of the forgotten transfers, or `-1` when the wipe
     *   failed.
     */
    suspend fun wipeStore(): Int = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            _lastError.value = "the core is not running"
            return@withContext -1
        }
        val raw = when (
            val answer = NativeBridge.call("wipe") {
                BlackBoxNative.nativeWipe(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext -1
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext -1
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            _lastError.value = root?.optString("message")
                ?: "the blinded data could not be removed"
            return@withContext -1
        }
        _lastError.value = null
        // The transfers are gone, the screen must not show them any more.
        _torrents.value = emptyList()
        root.optInt("forgotten", 0)
    }

    /** Run the adversarial self test. */
    suspend fun selfTest(): SelfTestReport? = withContext(Dispatchers.IO) {
        val raw = when (
            val answer = NativeBridge.call("self test") {
                BlackBoxNative.nativeSelftest()
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext null
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext null
            }
        }
        when (val parsed = Parsers.parseSelfTest(raw)) {
            is NativeResult.Success -> parsed.value
            is NativeResult.Failure -> {
                // The self test is the answer to the question whether the
                // client defends itself: a failure that is only written
                // into the log of the process is a failure the user never
                // sees.
                Log.w(TAG, "the self test failed: ${parsed.message}")
                _lastError.value = parsed.message
                null
            }
        }
    }

    /** Refresh the torrents and the diagnostics. */
    suspend fun refresh() = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        val listed = when (
            val answer = NativeBridge.call("list torrents") {
                BlackBoxNative.nativeListTorrents(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                return@withContext
            }
        }
        when (val torrents = Parsers.parseTorrents(listed)) {
            is NativeResult.Success -> _torrents.value = torrents.value
            // The list that is on the screen is the one of the last read:
            // the reason of the failed read is shown, so that the user
            // does not read it as the list of the transfers now.
            is NativeResult.Failure -> _lastError.value = torrents.message
        }
        val answered = when (
            val answer = NativeBridge.call("diagnostics") {
                BlackBoxNative.nativeDiagnostics(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                _lastError.value = answer.message
                _diagnosticsFailure.value = answer.message
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                _lastError.value = answer.message
                _diagnosticsFailure.value = answer.message
                return@withContext
            }
        }
        when (val diagnostics = Parsers.parseDiagnostics(answered)) {
            is NativeResult.Success -> {
                _diagnostics.value = diagnostics.value
                // The read worked: an old reason must not stay on the
                // screen.
                _diagnosticsFailure.value = null
            }
            // The numbers of the privacy screen are the ones of the last
            // read: the reason of the failed read is shown, so that the
            // user does not read them as the state of the engine now.
            is NativeResult.Failure -> {
                _lastError.value = diagnostics.message
                _diagnosticsFailure.value = diagnostics.message
            }
        }
    }

    /**
     * Show the reason of a failed native call.
     *
     * The native core answers every call with a JSON document that says
     * whether it worked.  A call that failed has to reach the user.
     */
    private fun reportFailure(raw: String, fallback: String) {
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            _lastError.value = root?.optString("message") ?: fallback
        } else {
            _lastError.value = null
        }
    }

    /** The directory that holds the blinded store. */
    fun defaultDataDirectory(): String = "${appContext.filesDir}/blackbox"

    /**
     * The reason why the core refused to start the engine.
     *
     * The core names the reason of a refusal: a configuration that it
     * cannot honour has to reach the user, otherwise the user does not
     * know what to change.  A bridge that cannot answer leaves the
     * reason empty, and the caller falls back to its own message.
     */
    private fun startFailureReason(): String? {
        return when (
            val answer = NativeBridge.call("start failure") {
                BlackBoxNative.nativeStartFailure()
            }
        ) {
            is NativeBridge.Outcome.Ok -> when (val parsed = Parsers.parseStartFailure(answer.value)) {
                is NativeResult.Success -> parsed.value
                is NativeResult.Failure -> null
            }
            is NativeBridge.Outcome.Missing -> null
            is NativeBridge.Outcome.Failed -> null
        }
    }

    private companion object {
        const val TAG = "BlackBoxRepository"
    }
}

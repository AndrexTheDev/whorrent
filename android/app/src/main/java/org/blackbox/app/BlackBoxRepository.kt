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
import org.blackbox.core.StandardSessionInfo
import org.blackbox.core.StandardTorrentStatus
import org.blackbox.core.ScreenFailures
import org.blackbox.core.FailureTopic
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

    /**
     * The torrents of the standard mode of BitTorrent.
     *
     * The standard mode is a **public** network: the tracker and the
     * peers of a swarm see the address of the client.  Its state is
     * therefore kept apart from the state of the private transfers.
     */
    private val _standardTorrents = MutableStateFlow<List<StandardTorrentStatus>>(emptyList())
    val standardTorrents: StateFlow<List<StandardTorrentStatus>> = _standardTorrents.asStateFlow()

    /**
     * The session of the standard mode.
     *
     * The session is `null` while the standard mode is not started.  The
     * warning of the mode travels with it: the interface shows it next
     * to the transfers of the standard mode.
     */
    private val _standardSession = MutableStateFlow<StandardSessionInfo?>(null)
    val standardSession: StateFlow<StandardSessionInfo?> = _standardSession.asStateFlow()



    /**
     * The reasons of the failures, one per subject.
     *
     * Every screen reads the reasons of its own subjects.  The client
     * used to keep one reason for all of them: a failed read of the
     * transfers said on the screen of the search that the search did not
     * answer, and the user read a reason that belonged to another
     * operation.
     */
    private val failures = ScreenFailures()

    /**
     * The reason why the last start of the engine failed.
     *
     * The reason of the start belongs to the settings that were applied:
     * it is shown on the screen of the settings and not on the screens of
     * the search and of the transfers, which have their own reasons.
     */
    val startFailure: StateFlow<String?> = failures.of(FailureTopic.START)

    /**
     * The reason why the last read of the diagnostics failed.
     *
     * The reason belongs to the privacy screen: the numbers that are on
     * the screen are the ones of the last read, and a read that failed has
     * to say so there.  The other screens have their own reasons.
     */
    val diagnosticsFailure: StateFlow<String?> = failures.of(FailureTopic.DIAGNOSTICS)

    /** The reason why the last search did not answer. */
    val searchFailure: StateFlow<String?> = failures.of(FailureTopic.SEARCH)

    /** The reason why the last torrent could not be added. */
    val addFailure: StateFlow<String?> = failures.of(FailureTopic.ADD)

    /** The reason why the last read of the transfers did not answer. */
    val transferListFailure: StateFlow<String?> = failures.of(FailureTopic.TRANSFER_LIST)

    /** The reason why the last command of a transfer was refused. */
    val transferCommandFailure: StateFlow<String?> = failures.of(FailureTopic.TRANSFER_COMMAND)

    /** The reason why the last erasure of the store was refused. */
    val wipeFailure: StateFlow<String?> = failures.of(FailureTopic.WIPE)

    /** The reason why the last self test did not answer. */
    val selfTestFailure: StateFlow<String?> = failures.of(FailureTopic.SELF_TEST)

    /** The reason why the last command of the standard mode was refused. */
    val standardFailure: StateFlow<String?> = failures.of(FailureTopic.STANDARD)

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
        // The reasons of the last engine belong to that engine: they must
        // not stay on the screen of the new one.
        failures.forgetAll()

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
            failures.record(
                FailureTopic.START,
                failure ?: "the native engine refused to start"
            )
            return@withContext false
        }
        _status.value = "connected"
        failures.forget(FailureTopic.START)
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
            failures.record(FailureTopic.SEARCH, "the core is not running")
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
                failures.record(FailureTopic.SEARCH, answer.message)
                return@withContext emptyList()
            }
            is NativeBridge.Outcome.Failed -> {
                _status.value = "idle"
                failures.record(FailureTopic.SEARCH, answer.message)
                return@withContext emptyList()
            }
        }
        when (val parsed = Parsers.parseSearch(raw)) {
            is NativeResult.Success -> {
                _status.value = "idle"
                _hits.value = parsed.value
                // The search worked: an old reason must not stay on the
                // screen.
                failures.forget(FailureTopic.SEARCH)
                parsed.value
            }
            is NativeResult.Failure -> {
                _status.value = "idle"
                failures.record(FailureTopic.SEARCH, parsed.message)
                // The results of the last search that answered stay on the
                // screen: they are the results of that search, and the
                // reason of the failed one is shown next to them.
                emptyList()
            }
        }
    }

    /** Add a torrent and start the transfer. */
    suspend fun addTorrent(magnet: String): Boolean = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.ADD, "the core is not running")
            return@withContext false
        }
        val raw = when (
            val answer = NativeBridge.call("add torrent") {
                BlackBoxNative.nativeAddTorrent(handle, magnet)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.ADD, answer.message)
                return@withContext false
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.ADD, answer.message)
                return@withContext false
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root != null && root.optBoolean("ok", false)) {
            failures.forget(FailureTopic.ADD)
            refresh()
            true
        } else {
            failures.record(
                FailureTopic.ADD,
                root?.optString("message") ?: "the torrent could not be added"
            )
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
            failures.record(FailureTopic.TRANSFER_COMMAND, "the core is not running")
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("pause") {
                BlackBoxNative.nativePause(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
        }
        reportFailure(raw, "the transfer could not be paused", FailureTopic.TRANSFER_COMMAND)
        refresh()
    }

    /** Resume a transfer. */
    suspend fun resume(id: String) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.TRANSFER_COMMAND, "the core is not running")
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("resume") {
                BlackBoxNative.nativeResume(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
        }
        reportFailure(raw, "the transfer could not be resumed", FailureTopic.TRANSFER_COMMAND)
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
            failures.record(FailureTopic.TRANSFER_COMMAND, "the core is not running")
            return@withContext
        }
        val raw = when (
            val answer = NativeBridge.call("cancel") {
                BlackBoxNative.nativeCancel(handle, id)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.TRANSFER_COMMAND, answer.message)
                return@withContext
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            failures.record(
                FailureTopic.TRANSFER_COMMAND,
                root?.optString("message")
                    ?: "the blinded data of the torrent could not be removed"
            )
        } else {
            // The blinded data is gone, an old reason must not stay on the
            // screen.
            failures.forget(FailureTopic.TRANSFER_COMMAND)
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
            failures.record(FailureTopic.WIPE, "the core is not running")
            return@withContext -1
        }
        val raw = when (
            val answer = NativeBridge.call("wipe") {
                BlackBoxNative.nativeWipe(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.WIPE, answer.message)
                return@withContext -1
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.WIPE, answer.message)
                return@withContext -1
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            failures.record(
                FailureTopic.WIPE,
                root?.optString("message") ?: "the blinded data could not be removed"
            )
            return@withContext -1
        }
        failures.forget(FailureTopic.WIPE)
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
                failures.record(FailureTopic.SELF_TEST, answer.message)
                return@withContext null
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.SELF_TEST, answer.message)
                return@withContext null
            }
        }
        when (val parsed = Parsers.parseSelfTest(raw)) {
            is NativeResult.Success -> {
                // The self test worked: an old reason must not stay on the
                // screen.
                failures.forget(FailureTopic.SELF_TEST)
                parsed.value
            }
            is NativeResult.Failure -> {
                // The self test is the answer to the question whether the
                // client defends itself: a failure that is only written
                // into the log of the process is a failure the user never
                // sees.
                Log.w(TAG, "the self test failed: ${parsed.message}")
                failures.record(FailureTopic.SELF_TEST, parsed.message)
                null
            }
        }
    }

    /**
     * Start the standard mode of BitTorrent.
     *
     * The standard mode speaks the **public** protocol: the tracker and
     * the peers of the swarm see the address of the client and the
     * content of the swarm is public to everybody who knows its
     * identifier.  The interface shows the warning of the core next to
     * the transfers of the mode, and the warning is part of the answer.
     *
     * @param port the port on which the client listens, `0` lets the
     *   system choose one.
     * @param seed whether the client shares the pieces that it has.
     * @return the state of the session, or `null` when the mode did not
     *   start.
     */
    suspend fun startStandard(port: Int = 0, seed: Boolean = true): StandardSessionInfo? =
        withContext(Dispatchers.IO) {
            val handle = session.running()?.handle ?: run {
                failures.record(FailureTopic.STANDARD, "the core is not running")
                return@withContext null
            }
            val config = JSONObject().apply {
                put("port", port)
                put("seed", seed)
            }
            val raw = when (
                val answer = NativeBridge.call("standard start") {
                    BlackBoxNative.nativeStandardStart(handle, config.toString())
                }
            ) {
                is NativeBridge.Outcome.Ok -> answer.value
                is NativeBridge.Outcome.Missing -> {
                    failures.record(FailureTopic.STANDARD, answer.message)
                    return@withContext null
                }
                is NativeBridge.Outcome.Failed -> {
                    failures.record(FailureTopic.STANDARD, answer.message)
                    return@withContext null
                }
            }
            when (val parsed = Parsers.parseStandardSession(raw)) {
                is NativeResult.Success -> {
                    failures.forget(FailureTopic.STANDARD)
                    _standardSession.value = parsed.value
                    refreshStandard()
                    parsed.value
                }
                is NativeResult.Failure -> {
                    failures.record(FailureTopic.STANDARD, parsed.message)
                    _standardSession.value = null
                    null
                }
            }
        }

    /** Stop the standard mode of BitTorrent. */
    suspend fun stopStandard() = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        when (
            val answer = NativeBridge.call("standard stop") {
                BlackBoxNative.nativeStandardStop(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> {
                failures.forget(FailureTopic.STANDARD)
                _standardSession.value = null
                _standardTorrents.value = emptyList()
            }
            is NativeBridge.Outcome.Missing ->
                failures.record(FailureTopic.STANDARD, answer.message)
            is NativeBridge.Outcome.Failed ->
                failures.record(FailureTopic.STANDARD, answer.message)
        }
    }

    /**
     * Add a torrent of the standard mode by magnet link.
     *
     * The plan of the content is not known yet: the client asks a peer
     * of the swarm for it.
     */
    suspend fun addStandardMagnet(magnet: String): Boolean = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.STANDARD, "the core is not running")
            return@withContext false
        }
        val raw = when (
            val answer = NativeBridge.call("standard add") {
                BlackBoxNative.nativeStandardAdd(handle, magnet)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext false
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext false
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root != null && root.optBoolean("ok", false)) {
            failures.forget(FailureTopic.STANDARD)
            refreshStandard()
            true
        } else {
            failures.record(
                FailureTopic.STANDARD,
                root?.optString("message") ?: "the torrent could not be added"
            )
            false
        }
    }

    /**
     * Add a torrent of the standard mode by its document.
     *
     * The document is the bytes of a `.torrent` file: the plan of the
     * content is known already and the client looks for the peers right
     * away.
     */
    suspend fun addStandardFile(document: ByteArray): Boolean = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.STANDARD, "the core is not running")
            return@withContext false
        }
        val raw = when (
            val answer = NativeBridge.call("standard add file") {
                BlackBoxNative.nativeStandardAddFile(handle, document)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext false
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext false
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root != null && root.optBoolean("ok", false)) {
            failures.forget(FailureTopic.STANDARD)
            refreshStandard()
            true
        } else {
            failures.record(
                FailureTopic.STANDARD,
                root?.optString("message") ?: "the torrent could not be added"
            )
            false
        }
    }

    /** Pause a torrent of the standard mode. */
    suspend fun pauseStandard(infoHash: String) = withContext(Dispatchers.IO) {
        standardCommand("standard pause") { handle ->
            BlackBoxNative.nativeStandardPause(handle, infoHash)
        }
    }

    /** Resume a torrent of the standard mode. */
    suspend fun resumeStandard(infoHash: String) = withContext(Dispatchers.IO) {
        standardCommand("standard resume") { handle ->
            BlackBoxNative.nativeStandardResume(handle, infoHash)
        }
    }

    /** Remove a torrent of the standard mode. */
    suspend fun removeStandard(infoHash: String) = withContext(Dispatchers.IO) {
        standardCommand("standard remove") { handle ->
            BlackBoxNative.nativeStandardRemove(handle, infoHash)
        }
    }

    /**
     * Run a command of the standard mode and report its reason.
     *
     * The reason of the command belongs to the standard mode: a refused
     * command of the public network must not say on the screen of the
     * private transfers that the private transfers failed.
     */
    private suspend fun standardCommand(
        what: String,
        call: (Long) -> String
    ) = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.STANDARD, "the core is not running")
            return@withContext
        }
        val raw = when (val answer = NativeBridge.call(what) { call(handle) }) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext
            }
        }
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            failures.record(
                FailureTopic.STANDARD,
                root?.optString("message") ?: "the command was refused"
            )
        } else {
            failures.forget(FailureTopic.STANDARD)
        }
        refreshStandard()
    }

    /** Read the torrents of the standard mode. */
    suspend fun refreshStandard() = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        val raw = when (
            val answer = NativeBridge.call("standard list") {
                BlackBoxNative.nativeStandardList(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.STANDARD, answer.message)
                return@withContext
            }
        }
        when (val parsed = Parsers.parseStandardTorrents(raw)) {
            is NativeResult.Success -> {
                _standardTorrents.value = parsed.value
            }
            is NativeResult.Failure -> {
                failures.record(FailureTopic.STANDARD, parsed.message)
            }
        }
    }

    /**
     * The warning of the standard mode.
     *
     * The words come from the core, so that every version of the client
     * says the same thing about what the public network gives away.
     */
    fun standardWarning(): String = when (
        val answer = NativeBridge.call("standard warning") {
            BlackBoxNative.nativeStandardWarning()
        }
    ) {
        is NativeBridge.Outcome.Ok -> when (val parsed = Parsers.parseStandardWarning(answer.value)) {
            is NativeResult.Success -> parsed.value
            is NativeResult.Failure -> FALLBACK_STANDARD_WARNING
        }
        else -> FALLBACK_STANDARD_WARNING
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
                failures.record(FailureTopic.TRANSFER_LIST, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.TRANSFER_LIST, answer.message)
                return@withContext
            }
        }
        when (val torrents = Parsers.parseTorrents(listed)) {
            is NativeResult.Success -> {
                _torrents.value = torrents.value
                // The read worked: an old reason must not stay on the
                // screen.
                failures.forget(FailureTopic.TRANSFER_LIST)
            }
            // The list that is on the screen is the one of the last read:
            // the reason of the failed read is shown, so that the user
            // does not read it as the list of the transfers now.
            is NativeResult.Failure ->
                failures.record(FailureTopic.TRANSFER_LIST, torrents.message)
        }
        val answered = when (
            val answer = NativeBridge.call("diagnostics") {
                BlackBoxNative.nativeDiagnostics(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.DIAGNOSTICS, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.DIAGNOSTICS, answer.message)
                return@withContext
            }
        }
        when (val diagnostics = Parsers.parseDiagnostics(answered)) {
            is NativeResult.Success -> {
                _diagnostics.value = diagnostics.value
                // The read worked: an old reason must not stay on the
                // screen.
                failures.forget(FailureTopic.DIAGNOSTICS)
            }
            // The numbers of the privacy screen are the ones of the last
            // read: the reason of the failed read is shown, so that the
            // user does not read them as the state of the engine now.
            is NativeResult.Failure ->
                failures.record(FailureTopic.DIAGNOSTICS, diagnostics.message)
        }
    }

    /**
     * Show the reason of a failed native call.
     *
     * The native core answers every call with a JSON document that says
     * whether it worked.  A call that failed has to reach the user, and
     * the reason belongs to the subject of the call.
     */
    private fun reportFailure(raw: String, fallback: String, topic: FailureTopic) {
        val root = runCatching { JSONObject(raw) }.getOrNull()
        if (root == null || !root.optBoolean("ok", false)) {
            failures.record(topic, root?.optString("message") ?: fallback)
        } else {
            failures.forget(topic)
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

        /**
         * The warning of the standard mode, when the core cannot be
         * asked for it.
         *
         * The words are the ones of the core: the client shows the same
         * warning even when the native library is missing, because the
         * warning is a property of the mode and not of the build.
         */
        const val FALLBACK_STANDARD_WARNING =
            "Standard BitTorrent is not anonymous: the tracker and the peers of the " +
                "swarm see your address, and the content is public to everybody who " +
                "knows its identifier. The private mode of BlackBox is a different network."
    }
}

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
import org.blackbox.core.Publication
import org.blackbox.core.SearchHit
import org.blackbox.core.ServedContent
import org.blackbox.core.ScreenFailures
import org.blackbox.core.FailureTopic
import org.blackbox.core.SelfTestReport
import org.blackbox.core.TorrentStatus
import org.blackbox.core.BlackBoxNative

/**
 * Privacy level of the client.
 *
 * The levels are named after what they cost: the level `fast` is the
 * weakest one, and the label says so.  A level that was called
 * `standard` would be a name that the public mode of BitTorrent used,
 * and the public mode is not part of this client.
 */
enum class PrivacyLevel(val id: String, val label: String, val description: String) {
    FAST("fast", "Fast", "One hop, no padding, no jitter - fastest, weakest"),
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
    val frameSize: Int = 10 * 1024,
    /**
     * The level of one session of cover traffic, in frames.
     *
     * Zero is the default of the core: the count of the frames of a
     * transfer follows the transfer.  A session wide enough for a whole
     * round covers a round of any size - the core names the number in its
     * diagnostics, and the screen offers it next to this field.
     */
    val coverFrames: Int = 0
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

    /**
     * The contents that this node serves.
     *
     * The list is read from the core like the transfers are: the core owns
     * the store of the served contents, and a screen that kept its own
     * list would show what the user published in this run and not what the
     * node serves.
     */
    private val _served = MutableStateFlow<List<ServedContent>>(emptyList())
    val served: StateFlow<List<ServedContent>> = _served.asStateFlow()

    private val _diagnostics = MutableStateFlow<Diagnostics?>(null)
    val diagnostics: StateFlow<Diagnostics?> = _diagnostics.asStateFlow()

    private val _status = MutableStateFlow("idle")
    val status: StateFlow<String> = _status.asStateFlow()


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

    /** The reason why the last publication was refused. */
    val publishFailure: StateFlow<String?> = failures.of(FailureTopic.PUBLISH)

    /** The reason why the served contents could not be read. */
    val servedFailure: StateFlow<String?> = failures.of(FailureTopic.SERVED)

    /** The reason why the last withdrawal was refused. */
    val withdrawFailure: StateFlow<String?> = failures.of(FailureTopic.WITHDRAW)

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
            // Every index shard needs a node of the overlay of its own:
            // the blind query travels through the overlay, so a shard that
            // was reached directly would see the address of the client.
            // The directory, the seeder and the client are nodes as well.
            put("overlay_nodes", maxOf(8, settings.indexShards + 3))
            put("background_threads", true)
            // The cover traffic of this client: zero sends none, which is
            // what the app does unless its operator asks otherwise.  The
            // core refuses a level of one - every message would be a
            // session of its own - and the screen does not offer it.
            put("cover_frames", settings.coverFrames)
        }
        // The engine that is replaced knows nothing about the transfers of
        // its predecessor.  Its state is cleared, otherwise the screen
        // would show the results of an engine that is not running any more.
        _hits.value = emptyList()
        _torrents.value = emptyList()
        _served.value = emptyList()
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
                                    refreshServed()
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
        refreshServed()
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
     * Publish a content of this node and serve it.
     *
     * The payload is read from the content resolver and handed to the core
     * as hexadecimal text: the bridge is a text surface, and a byte array
     * would need a second copy of the same size on both sides of the
     * boundary.  A publication that the core refuses answers with the
     * reason - an empty file, a file that is too large, a directory that
     * refused the announcement - and the reason belongs to the publish
     * subject, not to the transfers.
     *
     * @return the publication with its magnet link, or `null` when the
     *   core refused it or the file could not be read.
     */
    suspend fun publish(
        name: String,
        bytes: ByteArray,
        keywordsJson: String,
        discoverable: Boolean
    ): Publication? = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.PUBLISH, "the core is not running")
            return@withContext null
        }
        if (bytes.isEmpty()) {
            failures.record(FailureTopic.PUBLISH, "a content without bytes cannot be published")
            return@withContext null
        }
        val raw = when (
            val answer = NativeBridge.call("publish") {
                BlackBoxNative.nativePublish(
                    handle,
                    name,
                    bytes.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xFF) },
                    keywordsJson,
                    discoverable
                )
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.PUBLISH, answer.message)
                return@withContext null
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.PUBLISH, answer.message)
                return@withContext null
            }
        }
        when (val parsed = Parsers.parsePublication(raw)) {
            is NativeResult.Success -> {
                failures.forget(FailureTopic.PUBLISH)
                refresh()
                parsed.value
            }
            is NativeResult.Failure -> {
                failures.record(FailureTopic.PUBLISH, parsed.message)
                null
            }
        }
    }

    /**
     * Read the contents that this node serves.
     *
     * The read is part of the refresh of the screens: a content that was
     * published is served from that moment on, and the list of the served
     * contents is what the screen of the publications shows.
     */
    suspend fun refreshServed() = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: return@withContext
        val raw = when (
            val answer = NativeBridge.call("served") {
                BlackBoxNative.nativeServed(handle)
            }
        ) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.SERVED, answer.message)
                return@withContext
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.SERVED, answer.message)
                return@withContext
            }
        }
        when (val parsed = Parsers.parseServed(raw)) {
            is NativeResult.Success -> {
                _served.value = parsed.value
                failures.forget(FailureTopic.SERVED)
            }
            // The list on the screen is the one of the last read: the
            // reason of the failed read is shown, so that the user does
            // not read it as the list of the served contents now.
            is NativeResult.Failure ->
                failures.record(FailureTopic.SERVED, parsed.message)
        }
    }

    /**
     * Withdraw a content that this node published.
     *
     * The content id is the spelling that the publication answered with.  A
     * withdrawal of this directory is not a revocation: a client that
     * already downloaded the bytes keeps them, and the magnet link still
     * names a content — the index only says that it was withdrawn.
     *
     * The answer `false` is not a failure: the content was gone already,
     * and the publication is gone either way.
     */
    suspend fun withdraw(contentId: String): Boolean = withContext(Dispatchers.IO) {
        val handle = session.running()?.handle ?: run {
            failures.record(FailureTopic.WITHDRAW, "the core is not running")
            return@withContext false
        }
        val raw = when (val answer = NativeBridge.call("withdraw") {
            BlackBoxNative.nativeWithdraw(handle, contentId)
        }) {
            is NativeBridge.Outcome.Ok -> answer.value
            is NativeBridge.Outcome.Missing -> {
                failures.record(FailureTopic.WITHDRAW, answer.message)
                return@withContext false
            }
            is NativeBridge.Outcome.Failed -> {
                failures.record(FailureTopic.WITHDRAW, answer.message)
                return@withContext false
            }
        }
        when (val parsed = Parsers.parseWithdrawal(raw)) {
            is NativeResult.Success -> {
                failures.forget(FailureTopic.WITHDRAW)
                // The content is not served any more and its title left the
                // index: both lists are read again.
                refreshServed()
                refresh()
                parsed.value
            }
            is NativeResult.Failure -> {
                failures.record(FailureTopic.WITHDRAW, parsed.message)
                false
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
    }
}

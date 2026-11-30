package org.blackbox.app.ui

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.blackbox.app.EngineSettings
import org.blackbox.app.PrivacyLevel
import org.blackbox.app.BlackBoxRepository
import org.blackbox.core.SearchHit
import org.blackbox.core.SelfTestReport
import org.blackbox.core.StandardSessionInfo
import org.blackbox.core.StandardTorrentStatus

/** View model that binds the UI to the native engine. */
class BlackBoxViewModel(private val repository: BlackBoxRepository) : ViewModel() {

    /** The results of the last blind search. */
    val hits: StateFlow<List<SearchHit>> = repository.hits

    /** The known transfers. */
    val torrents = repository.torrents

    /** The diagnostics of the engine. */
    val diagnostics = repository.diagnostics

    /** The status line of the engine. */
    val status = repository.status

    /** The reason why the last start of the engine failed. */
    val startFailure = repository.startFailure

    /** The reason why the last read of the diagnostics failed. */
    val diagnosticsFailure = repository.diagnosticsFailure

    /** The reason why the last search did not answer. */
    val searchFailure = repository.searchFailure

    /** The reason why the last torrent could not be added. */
    val addFailure = repository.addFailure

    /** The reason why the last read of the transfers did not answer. */
    val transferListFailure = repository.transferListFailure

    /** The reason why the last command of a transfer was refused. */
    val transferCommandFailure = repository.transferCommandFailure

    /** The reason why the last erasure of the store was refused. */
    val wipeFailure = repository.wipeFailure

    /** The reason why the last self test did not answer. */
    val selfTestFailure = repository.selfTestFailure

    /**
     * The torrents of the standard mode of BitTorrent.
     *
     * The standard mode is a **public** network: the tracker and the
     * peers of the swarm see the address of the client.  Its state is
     * kept apart from the state of the private transfers.
     */
    val standardTorrents = repository.standardTorrents

    /** The session of the standard mode, `null` while it is not started. */
    val standardSession = repository.standardSession

    /** The reason why the last command of the standard mode was refused. */
    val standardFailure = repository.standardFailure

    /** The report of the last self test. */
    private val _selfTest = MutableStateFlow<SelfTestReport?>(null)
    val selfTest: StateFlow<SelfTestReport?> = _selfTest.asStateFlow()

    /** The settings of the engine. */
    private val _settings = MutableStateFlow(
        EngineSettings(dataDirectory = repository.defaultDataDirectory())
    )
    val settings: StateFlow<EngineSettings> = _settings.asStateFlow()

    /** Whether the engine is running. */
    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running.asStateFlow()

    /** Start the engine if it is not running yet. */
    fun ensureStarted() {
        if (_running.value) return
        viewModelScope.launch {
            _running.value = repository.start(_settings.value)
        }
    }

    /** Restart the engine with the given settings. */
    fun restart(settings: EngineSettings) {
        _settings.value = settings
        viewModelScope.launch {
            _running.value = repository.start(settings)
        }
    }

    /** Change the privacy level and restart the engine. */
    fun updatePrivacy(level: PrivacyLevel) {
        restart(_settings.value.copy(privacy = level))
    }

    /** Run a blind search. */
    fun search(query: String) {
        viewModelScope.launch { repository.search(query) }
    }

    /** Add a torrent. */
    fun add(magnet: String) {
        viewModelScope.launch { repository.addTorrent(magnet) }
    }

    /** Pause a transfer. */
    fun pause(id: String) {
        viewModelScope.launch { repository.pause(id) }
    }

    /** Resume a transfer. */
    fun resume(id: String) {
        viewModelScope.launch { repository.resume(id) }
    }

    /** Cancel a transfer. */
    fun cancel(id: String) {
        viewModelScope.launch { repository.cancel(id) }
    }

    /**
     * Remove every blinded file of the engine.
     *
     * The store of the engine outlives the engine: files that a restart
     * left behind cannot be removed with a cancellation.  The wipe removes
     * them and forgets the transfers.
     */
    fun wipeStore() {
        viewModelScope.launch { repository.wipeStore() }
    }

    /**
     * Start the standard mode of BitTorrent.
     *
     * The mode is public: the tracker and the peers of the swarm see the
     * address of the client.  The interface shows the warning of the
     * core next to the transfers of the mode.
     */
    fun startStandard(port: Int = 0, seed: Boolean = true) {
        viewModelScope.launch { repository.startStandard(port, seed) }
    }

    /** Stop the standard mode of BitTorrent. */
    fun stopStandard() {
        viewModelScope.launch { repository.stopStandard() }
    }

    /** Add a torrent of the standard mode by magnet link. */
    fun addStandardMagnet(magnet: String) {
        viewModelScope.launch { repository.addStandardMagnet(magnet) }
    }

    /** Add a torrent of the standard mode by its document. */
    fun addStandardFile(document: ByteArray) {
        viewModelScope.launch { repository.addStandardFile(document) }
    }

    /** Pause a torrent of the standard mode. */
    fun pauseStandard(infoHash: String) {
        viewModelScope.launch { repository.pauseStandard(infoHash) }
    }

    /** Resume a torrent of the standard mode. */
    fun resumeStandard(infoHash: String) {
        viewModelScope.launch { repository.resumeStandard(infoHash) }
    }

    /** Remove a torrent of the standard mode. */
    fun removeStandard(infoHash: String) {
        viewModelScope.launch { repository.removeStandard(infoHash) }
    }

    /** The warning of the standard mode. */
    fun standardWarning(): String = repository.standardWarning()

    /** Run the adversarial self test. */
    fun runSelfTest() {
        viewModelScope.launch { _selfTest.value = repository.selfTest() }
    }

    /** The version of the native core. */
    fun nativeVersion(): String = repository.nativeVersion()

    override fun onCleared() {
        repository.stop()
        super.onCleared()
    }

    companion object {
        /** Factory for the view model. */
        fun factory(context: Context): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    BlackBoxViewModel(BlackBoxRepository(context)) as T
            }
    }
}

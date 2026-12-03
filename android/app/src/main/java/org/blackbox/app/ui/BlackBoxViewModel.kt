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
import org.blackbox.core.Publication
import org.blackbox.core.SearchHit
import org.blackbox.core.SelfTestReport
import org.blackbox.core.ServedContent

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

    /** The contents that this node serves. */
    val served: StateFlow<List<ServedContent>> = repository.served

    /** The reason why the last publication was refused. */
    val publishFailure = repository.publishFailure

    /** The reason why the served contents could not be read. */
    val servedFailure = repository.servedFailure

    /** The reason why the last withdrawal was refused. */
    val withdrawFailure = repository.withdrawFailure

    /** The publication of this run, once the core accepted it. */
    private val _publication = MutableStateFlow<Publication?>(null)
    val publication: StateFlow<Publication?> = _publication.asStateFlow()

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
     * Publish the bytes of a file.
     *
     * The publication is the answer of the core: the magnet link of the
     * content that the node serves from now on.  A refusal leaves the last
     * publication on the screen and carries its reason to
     * [publishFailure].
     */
    fun publish(name: String, bytes: ByteArray, keywords: String, discoverable: Boolean) {
        viewModelScope.launch {
            _publication.value = repository.publish(
                name = name,
                bytes = bytes,
                keywordsJson = PublishKeywords.of(keywords),
                discoverable = discoverable
            )
        }
    }

    /**
     * Take a publication back.
     *
     * The content id is the one that the publication answered with.  The
     * publication on the screen is cleared only when the core withdrew it:
     * a refusal leaves it there with its reason in [withdrawFailure], and a
     * content that was gone already is not a refusal.
     */
    fun withdraw(contentId: String) {
        viewModelScope.launch {
            if (repository.withdraw(contentId)) {
                if (_publication.value?.contentId == contentId) {
                    _publication.value = null
                }
            }
        }
    }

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

package org.blackbox.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The subject of a failure of the client.
 *
 * Every subject owns its reason.  The client used to keep one reason for
 * all of them: a failed read of the transfers said on the screen of the
 * search that the search did not answer, and a search that was refused
 * said on the screen of the transfers that the list of the transfers
 * could not be read.  The user read a reason that belonged to another
 * operation and had no way of knowing that.
 */
enum class FailureTopic {
    /** A blind search of the index that did not answer. */
    SEARCH,

    /** A torrent that could not be added to the transfers. */
    ADD,

    /** The list of the transfers that could not be read. */
    TRANSFER_LIST,

    /** A command of a transfer (pause, resume, cancel) that was refused. */
    TRANSFER_COMMAND,

    /** The diagnostics of the engine that could not be read. */
    DIAGNOSTICS,

    /** The engine that could not be started. */
    START,

    /** The blinded store that could not be erased. */
    WIPE,

    /** The self test that did not answer. */
    SELF_TEST,

    /**
     * The standard mode of BitTorrent that did not start or that refused
     * a command.
     *
     * The standard mode is a separate subject: a failure of the public
     * network must not say on the screen of the private transfers that
     * the private transfers failed.
     */
    STANDARD,
}

/**
 * The reasons of the failures of the client, one per subject.
 *
 * A reason belongs to the subject that produced it.  The screens read the
 * reasons of their own subjects, so that a screen never claims that an
 * operation failed when it was another one that failed.
 */
class ScreenFailures {

    private val reasons: MutableMap<FailureTopic, MutableStateFlow<String?>> =
        FailureTopic.values().associateWith { MutableStateFlow<String?>(null) }.toMutableMap()

    /**
     * The reason of the last failure of the subject.
     *
     * The reason is `null` when the last run of the subject worked.
     */
    fun of(topic: FailureTopic): StateFlow<String?> =
        reasons.getValue(topic).asStateFlow()

    /**
     * Remember the reason of a failure of the subject.
     *
     * The reason replaces the reason of the last failure of the same
     * subject: the user reads the reason of the last failure, not the
     * reason of a failure that is over.
     */
    fun record(topic: FailureTopic, reason: String) {
        reasons.getValue(topic).value = reason
    }

    /** Forget the reason of the last failure of the subject. */
    fun forget(topic: FailureTopic) {
        reasons.getValue(topic).value = null
    }

    /**
     * Forget the reasons of every subject.
     *
     * The engine that is replaced is gone: the reasons that belong to it
     * must not stay on the screen of the new one.
     */
    fun forgetAll() {
        reasons.values.forEach { it.value = null }
    }
}

package org.blackbox.core

import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking

/**
 * One run of the native engine.
 *
 * The run owns the handle of the engine and the job that refreshes its
 * state.  Both have to be released together: a run that is replaced must
 * not leave the worker threads of the old engine behind.
 */
class EngineRun(
    /** The handle of the native engine. */
    val handle: Long,
    /** The job that refreshes the state of the engine. */
    val refresh: Job
)

/**
 * The engine of the client, guarded against overlapping starts.
 *
 * The engine is started from the worker dispatcher and stopped from the
 * thread of the interface, and the user may start it again while a start
 * is still running.  Two starts that overlap would leave the first engine
 * running without anybody holding its handle: its worker threads would
 * stay alive for the lifetime of the process and the state of the client
 * would be read from an engine that is not the current one.
 *
 * Every change of the run therefore happens inside one lock, and the
 * handle that the client uses is always the one of the run that the lock
 * published.
 */
class EngineSession(
    /** Release a run: cancel its refresh job and stop the engine. */
    private val release: (EngineRun) -> Unit
) {

    private val lock = Any()

    @Volatile
    private var run: EngineRun? = null

    /** The run that is active, if any. */
    fun running(): EngineRun? = run

    /**
     * Replace the run.
     *
     * The previous run is released first, so that its worker threads are
     * gone before the new engine is started.  The factory runs inside the
     * lock, therefore two starts cannot overlap.  A factory that returns
     * `null` means that the engine refused to start; the client is then
     * left without an engine.
     */
    fun replace(start: () -> EngineRun?): EngineRun? = synchronized(lock) {
        stop()
        val next = start()
        run = next
        next
    }

    /** Release the run, if there is one. */
    fun close() = synchronized(lock) { stop() }

    /**
     * Stop the run that is active.
     *
     * The refresh job is stopped *and waited for* before the engine is
     * released.  The job polls the state of the engine, so a call that is
     * still running would use the handle of an engine that has already
     * been stopped: the core would answer with a handle that it does not
     * know any more, and the client would show a failure that never
     * happened.
     *
     * The wait happens inside the lock of the session, so that a second
     * start cannot slip between the end of the job and the release of the
     * engine.  The refresh job never takes the lock of the session, the
     * wait therefore cannot deadlock.
     */
    private fun stop() {
        val current = run ?: return
        run = null
        current.refresh.cancel()
        // The caller of the session is not a coroutine, the job is waited
        // for in a blocking way.  The job runs on another dispatcher, the
        // wait is therefore short: at most the round of the refresh that
        // is already running.
        runBlocking { current.refresh.join() }
        release(current)
    }
}

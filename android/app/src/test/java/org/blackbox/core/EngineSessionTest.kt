package org.blackbox.core

import kotlinx.coroutines.Job
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The session has to survive a start that overlaps with another one.
 *
 * The engine of the client is started from the worker dispatcher and
 * stopped from the thread of the interface.  Without the lock of the
 * session, a second start would leave the first engine running without
 * anybody holding its handle.
 */
class EngineSessionTest {

    /** A run that carries the number of the engine it belongs to. */
    private fun run(id: Int): EngineRun = EngineRun(id.toLong(), Job())

    @Test
    fun a_second_start_releases_the_first_run() {
        val released = AtomicInteger()
        val session = EngineSession { released.incrementAndGet() }
        session.replace { run(1) }
        session.replace { run(2) }
        assertEquals("the first run must be released", 1L, released.get().toLong())
        assertEquals(2L, session.running()?.handle ?: 0L)
    }

    @Test
    fun two_starts_that_overlap_do_not_leak_a_run() {
        val released = AtomicInteger()
        val session = EngineSession { released.incrementAndGet() }
        val threads = 8
        val ready = CountDownLatch(threads)
        val started = CountDownLatch(1)

        // Every thread starts the engine at the same time.  The session has
        // to serialise them: exactly one run may be left, and every run
        // that was replaced has to be released.
        val workers = (0 until threads).map { index ->
            Thread {
                ready.countDown()
                started.await()
                session.replace { run(index) }
            }
        }
        workers.forEach { it.start() }
        ready.await()
        started.countDown()
        workers.forEach { it.join(5000) }

        assertEquals(
            "every replaced run has to be released",
            (threads - 1).toLong(),
            released.get().toLong()
        )
        assertTrue("exactly one run may be left", session.running() != null)
    }

    @Test
    fun closing_the_session_releases_the_run() {
        val released = AtomicInteger()
        val session = EngineSession { released.incrementAndGet() }
        session.replace { run(1) }
        session.close()
        assertEquals(1L, released.get().toLong())
        assertNull(session.running())
        // A second close must not release the run twice.
        session.close()
        assertEquals(1L, released.get().toLong())
    }

    @Test
    fun an_engine_that_refuses_to_start_leaves_no_run() {
        val released = AtomicInteger()
        val session = EngineSession { released.incrementAndGet() }
        session.replace { run(1) }
        val result = session.replace { null }
        assertNull(result)
        assertNull(session.running())
        assertEquals("the first run must be released", 1L, released.get().toLong())
    }

    @Test
    fun the_session_waits_for_a_running_start() {
        val released = AtomicInteger()
        val session = EngineSession { released.incrementAndGet() }
        val inside = CountDownLatch(1)
        val release = CountDownLatch(1)
        val worker = Thread {
            session.replace {
                inside.countDown()
                release.await(5, TimeUnit.SECONDS)
                run(1)
            }
        }
        worker.start()
        assertTrue(inside.await(5, TimeUnit.SECONDS))
        // The second start has to wait for the first one, otherwise the two
        // engines would run at the same time.
        val finished = AtomicInteger()
        val other = Thread {
            session.replace { run(2) }
            finished.incrementAndGet()
        }
        other.start()
        Thread.sleep(100)
        assertEquals("the second start must wait", 0L, finished.get().toLong())
        release.countDown()
        worker.join(5000)
        other.join(5000)
        assertEquals(1L, finished.get().toLong())
    }
}

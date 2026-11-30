package org.blackbox.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The JSON boundary of the standard mode.
 *
 * The native core answers with JSON.  The client must not crash when that
 * answer is not what it expects, and it must not read the state of the
 * standard mode as the state of the private transfers.
 */
class StandardParsersTest {

    @Test
    fun `the list of the standard mode is translated into torrents`() {
        val raw = """
            {"ok": true, "torrents": [
              {"info_hash": "0123456789abcdef0123456789abcdef01234567",
               "name": "debian.iso", "state": "downloading",
               "total_length": 1048576, "downloaded": 524288,
               "piece_count": 4, "completed": 2, "peers": 3, "error": null,
               "warning": "the tracker is not happy", "seeders": 7, "leechers": 5}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseStandardTorrents(raw)
        assertTrue(parsed is NativeResult.Success)
        val torrents = (parsed as NativeResult.Success).value
        assertEquals(1, torrents.size)
        assertEquals("0123456789abcdef0123456789abcdef01234567", torrents[0].infoHash)
        assertEquals("debian.iso", torrents[0].name)
        assertEquals("downloading", torrents[0].state)
        assertEquals(1048576L, torrents[0].totalLength)
        assertEquals(524288L, torrents[0].downloaded)
        assertEquals(4L, torrents[0].pieceCount)
        assertEquals(2L, torrents[0].completed)
        assertEquals(3, torrents[0].peers)
        assertNull(torrents[0].error)
        // The progress is the share of the bytes that the client has.
        assertEquals(0.5f, torrents[0].progress, 0.001f)
        // The warning of the trackers and the size of the swarm travel
        // with the answer: the user has to know them.
        assertEquals("the tracker is not happy", torrents[0].warning)
        assertEquals(7L, torrents[0].seeders)
        assertEquals(5L, torrents[0].leechers)
    }

    @Test
    fun `a torrent without a length has no progress`() {
        val raw = """
            {"ok": true, "torrents": [
              {"info_hash": "aa", "name": "", "state": "resolving",
               "total_length": 0, "downloaded": 0,
               "piece_count": 0, "completed": 0, "peers": 0, "error": null}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseStandardTorrents(raw) as NativeResult.Success
        assertEquals(0f, parsed.value[0].progress, 0.001f)
    }

    @Test
    fun `an answer of an older core is understood`() {
        // The warning and the size of the swarm are new: an answer that
        // does not carry them is still an answer that the client reads.
        val raw = """
            {"ok": true, "torrents": [
              {"info_hash": "aa", "name": "", "state": "resolving",
               "total_length": 0, "downloaded": 0,
               "piece_count": 0, "completed": 0, "peers": 0, "error": null}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseStandardTorrents(raw) as NativeResult.Success
        assertNull(parsed.value[0].warning)
        assertEquals(0L, parsed.value[0].seeders)
        assertEquals(0L, parsed.value[0].leechers)
    }

    @Test
    fun `a list of the standard mode that is not JSON is a failure`() {
        val parsed = Parsers.parseStandardTorrents("this is not JSON")
        assertTrue(parsed is NativeResult.Failure)
        assertTrue((parsed as NativeResult.Failure).message.isNotBlank())
    }

    @Test
    fun `a refused list of the standard mode keeps the code of the refusal`() {
        val raw = """{"ok": false, "code": "not_found", "message": "unknown engine handle"}"""
        val parsed = Parsers.parseStandardTorrents(raw)
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("not_found", failure.code)
        assertEquals("unknown engine handle", failure.message)
    }

    @Test
    fun `the session of the standard mode carries the warning`() {
        val raw = """
            {"ok": true, "standard": {"running": true, "peer_id": "2d424558",
             "port": 6881, "warning": "Standard BitTorrent is not anonymous."}}
        """.trimIndent()
        val parsed = Parsers.parseStandardSession(raw)
        assertTrue(parsed is NativeResult.Success)
        val session = (parsed as NativeResult.Success).value
        assertTrue(session.running)
        assertEquals("2d424558", session.peerId)
        assertEquals(6881, session.port)
        // The warning of the core travels with the answer: the interface
        // shows the words of the core and not words of its own.
        assertEquals("Standard BitTorrent is not anonymous.", session.warning)
    }

    @Test
    fun `a session of the standard mode that did not start is a failure`() {
        val raw = """{"ok": false, "code": "not_found", "message": "the core is not running"}"""
        val parsed = Parsers.parseStandardSession(raw)
        assertTrue(parsed is NativeResult.Failure)
    }

    @Test
    fun `the warning of the standard mode is read`() {
        val raw = """{"ok": true, "warning": "Standard BitTorrent is not anonymous."}"""
        val parsed = Parsers.parseStandardWarning(raw)
        assertTrue(parsed is NativeResult.Success)
        assertEquals("Standard BitTorrent is not anonymous.", (parsed as NativeResult.Success).value)
    }

    @Test
    fun `a warning that is not there is a failure`() {
        val parsed = Parsers.parseStandardWarning("""{"ok": false, "code": "error", "message": "x"}""")
        assertTrue(parsed is NativeResult.Failure)
    }

    @Test
    fun `the standard mode has a subject of its own`() {
        // A failure of the public network must not say on the screen of
        // the private transfers that the private transfers failed.
        val failures = ScreenFailures()
        failures.record(FailureTopic.STANDARD, "the tracker did not answer")
        assertEquals(
            "the tracker did not answer",
            failures.of(FailureTopic.STANDARD).value
        )
        assertNull(failures.of(FailureTopic.TRANSFER_LIST).value)
        assertNull(failures.of(FailureTopic.ADD).value)
        // Forgetting the reason of the standard mode leaves the reasons
        // of the other subjects alone.
        failures.forget(FailureTopic.STANDARD)
        assertNull(failures.of(FailureTopic.STANDARD).value)
    }
}

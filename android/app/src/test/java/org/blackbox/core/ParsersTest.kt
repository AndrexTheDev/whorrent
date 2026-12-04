package org.blackbox.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The JSON boundary of the client.
 *
 * The native core answers with JSON.  The client must not crash when that
 * answer is not what it expects: a broken answer becomes a failure that
 * the user can read.
 */
class ParsersTest {

    @Test
    fun `a search answer is translated into hits`() {
        val raw = """
            {"ok": true, "hits": [
              {"magnet": "aabb", "magnet_uri": "magnet:?xt=blackbox", "descriptor_id": "ccdd",
               "size": 1048576, "source": "split_pir"}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseSearch(raw)
        assertTrue(parsed is NativeResult.Success)
        val hits = (parsed as NativeResult.Success).value
        assertEquals(1, hits.size)
        assertEquals("aabb", hits[0].magnet)
        assertEquals("magnet:?xt=blackbox", hits[0].magnetUri)
        assertEquals("ccdd", hits[0].descriptorId)
        assertEquals(1048576L, hits[0].size)
        assertEquals("split_pir", hits[0].source)
    }

    @Test
    fun `a search answer that is not JSON is a failure`() {
        val parsed = Parsers.parseSearch("this is not JSON")
        assertTrue(parsed is NativeResult.Failure)
        assertTrue((parsed as NativeResult.Failure).message.isNotBlank())
    }

    @Test
    fun `a search answer that reports an error is a failure`() {
        val parsed = Parsers.parseSearch(
            """{"ok": false, "code": "invalid_argument", "message": "empty search query"}"""
        )
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("invalid_argument", failure.code)
        assertEquals("empty search query", failure.message)
    }

    @Test
    fun `a search answer without hits is an empty list`() {
        val parsed = Parsers.parseSearch("""{"ok": true}""")
        assertTrue(parsed is NativeResult.Success)
        assertEquals(0, (parsed as NativeResult.Success).value.size)
    }

    @Test
    fun `a refused transfer keeps the code of the refusal`() {
        // Every refusal of the core carries a machine readable code: the
        // client shows the reason, and it does not have to guess what kind
        // of failure it was.
        val raw = """{"ok": false, "code": "not_found", "message": "unknown torrent"}"""
        val parsed = Parsers.parseTorrents(raw)
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("not_found", failure.code)
        assertEquals("unknown torrent", failure.message)
    }

    @Test
    fun `a refused diagnostics keeps the code of the refusal`() {
        val raw = """{"ok": false, "code": "not_found", "message": "invalid handle"}"""
        val parsed = Parsers.parseDiagnostics(raw)
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("not_found", failure.code)
        assertEquals("invalid handle", failure.message)
    }

    @Test
    fun `a transfer answer is translated into transfers`() {
        val raw = """
            {"ok": true, "torrents": [
              {"id": "0102", "magnet": "aabb", "name": "Ubuntu", "size": 2048,
               "chunk_count": 8, "completed": 2, "state": "downloading", "error": null}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseTorrents(raw)
        assertTrue(parsed is NativeResult.Success)
        val torrent = (parsed as NativeResult.Success).value[0]
        assertEquals("0102", torrent.id)
        assertEquals("Ubuntu", torrent.name)
        assertEquals(8L, torrent.chunkCount)
        assertEquals(2L, torrent.completed)
        assertEquals(TransferState.DOWNLOADING, torrent.state)
        assertNull(torrent.error)
        assertEquals(0.25, torrent.progress.toDouble(), 0.0001)
    }

    @Test
    fun `a transfer without a name keeps its place`() {
        val raw = """
            {"ok": true, "torrents": [
              {"id": "0102", "name": "", "chunk_count": 0, "completed": 0, "state": "resolving"}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseTorrents(raw)
        val torrent = (parsed as NativeResult.Success).value[0]
        assertEquals("", torrent.name)
        assertEquals(TransferState.RESOLVING, torrent.state)
        // A transfer without chunks has no progress, it must not divide by
        // zero.
        assertEquals(0.0, torrent.progress.toDouble(), 0.0001)
    }

    @Test
    fun `an unknown state does not become a progress of a hundred percent`() {
        val raw = """
            {"ok": true, "torrents": [
              {"id": "0102", "chunk_count": 4, "completed": 1, "state": "something_new"}
            ]}
        """.trimIndent()
        val parsed = Parsers.parseTorrents(raw)
        val torrent = (parsed as NativeResult.Success).value[0]
        assertEquals(TransferState.RESOLVING, torrent.state)
        assertEquals(0.25, torrent.progress.toDouble(), 0.0001)
    }

    @Test
    fun `the diagnostics answer is translated into a report`() {
        val raw = """
            {"ok": true, "diagnostics": {
              "privacy": "balanced", "hops": 3, "frame_size": 10240, "mid_latency": true,
              "discovery_mode": "split_pir", "index_shards": 2, "indexed_keywords": 5,
              "routing_table": 8, "packets_sent": 11, "packets_relayed": 4, "packets_delivered": 7,
              "packets_dropped": 2,
              "store": {"blocks": 3, "pool_blocks": 2, "total_bytes": 4096},
              "audit": {"clean": true, "files_scanned": 3, "plaintext_leaks": 0,
                        "name_leaks": 0, "min_entropy": 7.9, "summary": "the store is noise"}
            }}
        """.trimIndent()
        val parsed = Parsers.parseDiagnostics(raw)
        assertTrue(parsed is NativeResult.Success)
        val diagnostics = (parsed as NativeResult.Success).value
        assertEquals("balanced", diagnostics.privacy)
        assertEquals(3, diagnostics.hops)
        assertEquals(10240, diagnostics.frameSize)
        assertTrue(diagnostics.midLatency)
        assertEquals(2, diagnostics.indexShards)
        assertEquals(11L, diagnostics.packetsSent)
        // A packet that could not be understood is counted, so that it does
        // not disappear without a trace.
        assertEquals(2L, diagnostics.packetsDropped)
        assertEquals(4096L, diagnostics.storeBytes)
        assertTrue(diagnostics.audit.clean)
        assertEquals("the store is noise", diagnostics.audit.summary)
    }

    @Test
    fun `diagnostics without a store do not break the report`() {
        val parsed = Parsers.parseDiagnostics("""{"ok": true, "diagnostics": {}}""")
        assertTrue(parsed is NativeResult.Success)
        val diagnostics = (parsed as NativeResult.Success).value
        assertEquals(0, diagnostics.storeBlocks)
        assertEquals(0L, diagnostics.storeBytes)
        assertEquals(0, diagnostics.audit.filesScanned)
        // A store that could be read has no reason.
        assertNull(diagnostics.storeError)
    }

    @Test
    fun `the diagnostics name the cover traffic of the client`() {
        // The level of the cover traffic and the level that the core
        // recommends are numbers of the protocol: the screen reads them
        // from here instead of carrying a constant of its own.  A document
        // of an older core does not name them, and zero is what such a
        // core does - it is not a guess about what it might do.
        val raw = """{"ok": true, "diagnostics": {"cover_frames": 18, "recommended_cover_frames": 18}}"""
        val parsed = Parsers.parseDiagnostics(raw)
        assertTrue(parsed is NativeResult.Success)
        val diagnostics = (parsed as NativeResult.Success).value
        assertEquals(18, diagnostics.coverFrames)
        assertEquals(18, diagnostics.recommendedCoverFrames)

        val older = Parsers.parseDiagnostics("""{"ok": true, "diagnostics": {}}""")
        assertEquals(0, (older as NativeResult.Success).value.coverFrames)
    }

    @Test
    fun `a store that could not be read keeps its reason`() {
        // A store that cannot be read is not an empty store: the reason
        // has to reach the user, so that the numbers of the store are not
        // read as "there is nothing on the disk".
        val raw = """
            {"ok": true, "diagnostics": {
              "store": {"blocks": 0, "pool_blocks": 0, "total_bytes": 0},
              "store_error": "permission denied"
            }}
        """.trimIndent()
        val parsed = Parsers.parseDiagnostics(raw)
        assertTrue(parsed is NativeResult.Success)
        val diagnostics = (parsed as NativeResult.Success).value
        assertEquals("permission denied", diagnostics.storeError ?: "")
        assertEquals(0L, diagnostics.storeBytes)
    }

    @Test
    fun `the self test answer is translated into scenarios`() {
        val raw = """
            {"ok": true, "report": {"passed": true, "scenarios": [
              {"id": "sybil", "title": "Sybil and eclipse resistance", "passed": true,
               "summary": "the shards are replaced and nothing changes",
               "metrics": {"shards": 4, "queries": 32}}
            ]}}
        """.trimIndent()
        val parsed = Parsers.parseSelfTest(raw)
        assertTrue(parsed is NativeResult.Success)
        val report = (parsed as NativeResult.Success).value
        assertTrue(report.passed)
        assertEquals(1, report.scenarios.size)
        assertEquals("sybil", report.scenarios[0].id)
        assertTrue(report.scenarios[0].passed)
        assertEquals(4, (report.scenarios[0].metrics["shards"] as Number).toInt())
    }

    @Test
    fun `a self test answer that is not JSON is a failure`() {
        val parsed = Parsers.parseSelfTest("")
        assertTrue(parsed is NativeResult.Failure)
    }

    @Test
    fun `a self test answer that reports an error is a failure`() {
        // A self test that the native core refused must not look like a
        // self test without a single scenario.
        val parsed = Parsers.parseSelfTest(
            """{"ok": false, "code": "invariant", "message": "the core stopped unexpectedly"}"""
        )
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("invariant", failure.code)
        assertEquals("the core stopped unexpectedly", failure.message)
    }

    @Test
    fun `the reason of a refused start is read`() {
        // The core names the reason why it did not start: the client shows
        // it, otherwise the user does not know what to change.
        val parsed = Parsers.parseStartFailure(
            """{"ok": true, "failure": "the configuration asks for 1 index shards"}"""
        )
        assertTrue(parsed is NativeResult.Success)
        val reason = (parsed as NativeResult.Success).value
        assertEquals("the configuration asks for 1 index shards", reason)
    }

    @Test
    fun `a start that worked has no reason`() {
        val parsed = Parsers.parseStartFailure("""{"ok": true, "failure": null}""")
        assertTrue(parsed is NativeResult.Success)
        assertNull((parsed as NativeResult.Success).value)
    }

    @Test
    fun `a reason that is not JSON is a failure`() {
        val parsed = Parsers.parseStartFailure("not JSON")
        assertTrue(parsed is NativeResult.Failure)
        assertTrue((parsed as NativeResult.Failure).message.isNotBlank())
    }

    @Test
    fun `a start that worked carries its handle`() {
        // The reason of a refusal travels with the refusal: a start that
        // worked answers with the handle of the engine.
        val parsed = Parsers.parseStartOutcome("""{"ok": true, "handle": 7}""")
        assertTrue(parsed is NativeResult.Success)
        assertEquals(7L, (parsed as NativeResult.Success<Long>).value)
    }

    @Test
    fun `a refused start carries its own reason`() {
        // The reason belongs to this start and not to the last refusal of
        // the core: the client does not have to ask for it afterwards.
        val parsed = Parsers.parseStartOutcome(
            """{"ok": false, "code": "invalid_argument", "message": "the configuration asks for 1 index shards"}"""
        )
        assertTrue(parsed is NativeResult.Failure)
        val failure = parsed as NativeResult.Failure
        assertEquals("invalid_argument", failure.code)
        assertTrue(failure.message.contains("shards"))
    }

    @Test
    fun `a start without a handle is a failure`() {
        // A core that answers that the engine started without a handle is
        // not believed: the client would wait for an engine that is not
        // there.
        val parsed = Parsers.parseStartOutcome("""{"ok": true}""")
        assertTrue(parsed is NativeResult.Failure)
        assertEquals("invariant", (parsed as NativeResult.Failure).code)
    }

    @Test
    fun `a start that is not JSON is a failure`() {
        val parsed = Parsers.parseStartOutcome("not JSON")
        assertTrue(parsed is NativeResult.Failure)
        assertTrue((parsed as NativeResult.Failure).message.isNotBlank())
    }

    @Test
    fun `a publication answer carries the link and the plan id`() {
        // The content id is a digest and arrives as hexadecimal text, the
        // identifier of the plan is a plain array of 16 numbers.
        val raw = """
            {"ok": true, "publication": {
              "magnet_uri": "magnet:?xt=urn:whr:0084aabb",
              "content_id": "aabbcc",
              "descriptor_id": [1, 2, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
              "size": 98304,
              "chunk_count": 2,
              "keywords": ["film", "documentary"]
            }}
        """.trimIndent()
        val parsed = Parsers.parsePublication(raw)
        assertTrue(parsed is NativeResult.Success)
        val value = (parsed as NativeResult.Success).value
        assertEquals("magnet:?xt=urn:whr:0084aabb", value.magnetUri)
        assertEquals("aabbcc", value.contentId)
        // Sixteen bytes, so thirty-two characters: the field is a plain
        // array and not a digest.
        assertEquals("0102ff" + "00".repeat(12) + "09", value.descriptorId)
        assertEquals(32, value.descriptorId.length)
        assertEquals(98304L, value.size)
        assertEquals(2L, value.chunkCount)
        assertEquals(listOf("film", "documentary"), value.keywords)
    }

    @Test
    fun `a refused publication carries its reason`() {
        val parsed = Parsers.parsePublication(
            """{"ok": false, "code": "invalid_argument", "message": "a content without bytes cannot be published"}"""
        )
        assertTrue(parsed is NativeResult.Failure)
        assertEquals("invalid_argument", (parsed as NativeResult.Failure).code)
        assertTrue(parsed.message.contains("without bytes"))
    }

    @Test
    fun `a publication without a document is a failure`() {
        // The core answered that the call worked and did not carry the
        // publication: the client does not invent one.
        val parsed = Parsers.parsePublication("""{"ok": true}""")
        assertTrue(parsed is NativeResult.Failure)
        assertTrue((parsed as NativeResult.Failure).message.contains("no publication"))
    }

    @Test
    fun `served contents are translated and a failure is not an empty list`() {
        val ok = Parsers.parseServed(
            """{"ok": true, "served": [{"magnet_uri": "magnet:?xt=urn:whr:00", "name": "a film",
               "content_id": "00", "size": 12, "chunk_count": 1, "discoverable": false}]}"""
        )
        assertTrue(ok is NativeResult.Success)
        val list = (ok as NativeResult.Success).value
        assertEquals(1, list.size)
        assertEquals("a film", list[0].name)
        // The id of the content travels with the served list: it is what a
        // withdrawal names, and a screen that had to ask for it elsewhere
        // could withdraw a publication the user did not mean.
        assertEquals("00", list[0].contentId)
        assertEquals(false, list[0].discoverable)

        val refused = Parsers.parseServed(
            """{"ok": false, "code": "not_found", "message": "invalid handle"}"""
        )
        assertTrue(refused is NativeResult.Failure)
        assertEquals("not_found", (refused as NativeResult.Failure).code)
    }

    @Test
    fun `a withdrawal answers whether a publication was taken back`() {
        val withdrawn = Parsers.parseWithdrawal("""{"ok": true, "withdrawn": true}""")
        assertTrue(withdrawn is NativeResult.Success)
        assertEquals(true, (withdrawn as NativeResult.Success).value)
        // A content that is gone already is not a failure: the publication
        // is gone either way.
        val gone = Parsers.parseWithdrawal("""{"ok": true, "withdrawn": false}""")
        assertEquals(false, (gone as NativeResult.Success).value)
        val refused = Parsers.parseWithdrawal(
            """{"ok": false, "code": "invalid_argument", "message": "invalid content id"}"""
        )
        assertTrue(refused is NativeResult.Failure)
        assertEquals("invalid_argument", (refused as NativeResult.Failure).code)
    }
}

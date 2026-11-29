package org.blackbox.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The rules of the start intro of the client and the animation that carries
 * the brand of the project.
 */
class BrandIntroTest {

    @Test
    fun `the intro is shown on the first start only`() {
        assertTrue("the intro belongs to the first start", Intro.shouldShow(seen = false))
        assertFalse("the intro is shown once", Intro.shouldShow(seen = true))
    }

    @Test
    fun `the intro gives up before it can block the client`() {
        assertTrue(
            "the intro must not keep the client waiting",
            Intro.TIMEOUT_MILLIS in 1L..15_000L
        )
    }

    @Test
    fun `the flag of the intro has a stable name`() {
        assertEquals("brand_intro_seen", Intro.PREFERENCE_SEEN)
    }

    @Test
    fun `the animation of the brand is part of the client`() {
        val animation = animationFile()
        assertTrue("the animation of the brand is missing", animation != null)
        val document = animation!!.readText()
        assertTrue("the animation runs at 24 frames per second", document.contains("\"fr\": 24"))
        assertTrue("the animation lasts four seconds", document.contains("\"op\": 96"))
        assertTrue("the animation carries the mark", document.contains("\"nm\": \"Top left front\""))
        assertTrue("the animation carries the arrow", document.contains("\"nm\": \"Download arrow\""))
        assertTrue(
            "the animation carries the tile that holds the mark",
            document.contains("\"nm\": \"Dark rounded app tile\"")
        )
    }

    /**
     * The animation of the brand, wherever the test runs from.
     *
     * The unit tests of the client run in the directory of the module, but
     * the path is looked up in both places to survive a change of the
     * working directory of the test task.
     */
    private fun animationFile(): File? {
        val candidates = listOf(
            File("src/main/res/raw/blackbox_logo_intro.json"),
            File("app/src/main/res/raw/blackbox_logo_intro.json")
        )
        return candidates.firstOrNull { it.isFile }
    }
}

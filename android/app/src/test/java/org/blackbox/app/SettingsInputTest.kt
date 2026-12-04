package org.blackbox.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The reading of the numbers of the settings screen.
 *
 * The screen used to correct the numbers in silence: a shard count that
 * was too small was raised to two and a text that was not a number became
 * the default.  The engine then ran with numbers that were not the ones
 * on the screen.
 */
class SettingsInputTest {

    @Test
    fun `a number that the core can work with is taken as it is written`() {
        val reading = SettingsInput.read("4", "6.0")
        assertTrue("the reading has to be a valid one: $reading", reading is SettingsInput.Reading.Valid)
        reading as SettingsInput.Reading.Valid
        assertEquals(4, reading.shards)
        assertEquals(6.0, reading.jitterRate, 0.0001)
    }

    @Test
    fun `a number of shards that is too large is not cut`() {
        // The core knows the largest number of shards it can work with and
        // refuses the rest with its reason.  The client does not cut the
        // number silently: the user would not know what the engine runs
        // with.
        val reading = SettingsInput.read("64", "6.0")
        assertTrue("the reading has to be a valid one: $reading", reading is SettingsInput.Reading.Valid)
        reading as SettingsInput.Reading.Valid
        assertEquals(64, reading.shards)
    }

    @Test
    fun `a number of shards that is too small is named`() {
        val reading = SettingsInput.read("1", "6.0")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the number: $reason", reason.contains("two"))
    }

    @Test
    fun `a shard count that is not a number is named`() {
        val reading = SettingsInput.read("many", "6.0")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("whole number"))
    }

    @Test
    fun `a rate that is not a number is named`() {
        val reading = SettingsInput.read("4", "fast")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("number of messages"))
    }

    @Test
    fun `a rate that is not finite is named`() {
        val reading = SettingsInput.read("4", "NaN")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("finite"))
    }

    @Test
    fun `the cover traffic of a session is read like the other numbers`() {
        // The level of cover traffic was a field of the core that no screen
        // reached: the count of the frames of a transfer followed the
        // transfer on every client the project ships.
        val idle = SettingsInput.read("4", "6.0", "0")
        assertTrue("the reading has to be valid: $idle", idle is SettingsInput.Reading.Valid)
        assertEquals(0, (idle as SettingsInput.Reading.Valid).coverFrames)

        val level = SettingsInput.read("4", "6.0", "18")
        assertEquals(18, (level as SettingsInput.Reading.Valid).coverFrames)
    }

    @Test
    fun `a session of one cover frame is refused with its reason`() {
        // The core refuses it: every message would be a session of its own
        // and the count would follow the transfer again.  The screen says
        // why instead of restarting the engine with a number that the core
        // will refuse.
        val reading = SettingsInput.read("4", "6.0", "1")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the session: $reason", reason.contains("session"))
        // The reason names the level that the core accepts, and it is the
        // number of the reader and not a word that a translation would
        // change: the test reads the same constant.
        assertTrue(
            "the reason has to name the level: $reason",
            reason.contains(SettingsInput.MINIMUM_COVER_FRAMES.toString())
        )
    }

    @Test
    fun `a number of cover frames that is not a number is named`() {
        val reading = SettingsInput.read("4", "6.0", "many")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("cover frames"))
    }

    @Test
    fun `a negative number of cover frames is named`() {
        val reading = SettingsInput.read("4", "6.0", "-3")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("negative"))
    }

    @Test
    fun `a negative rate is named`() {
        val reading = SettingsInput.read("4", "-1.0")
        assertTrue("the reading has to be invalid: $reading", reading is SettingsInput.Reading.Invalid)
        val reason = (reading as SettingsInput.Reading.Invalid).reason
        assertTrue("the reason has to name the field: $reason", reason.contains("negative"))
    }
}

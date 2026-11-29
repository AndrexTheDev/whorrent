package org.blackbox.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The seed of an engine run belongs to the run and not to the settings.
 *
 * The seed drives the blind queries of the discovery plane and the choice
 * of the reply paths.  A seed that is used twice would let an operator
 * recognise the queries of the second run and link them to the ones of the
 * first run, so every run of the engine has to draw a seed of its own.
 */
class EngineSeedTest {

    @Test
    fun every_run_draws_a_seed_of_its_own() {
        val seeds = (0 until 64).map { EngineSeed.random() }
        assertEquals(
            "two runs of the engine must not share their seed",
            seeds.size,
            seeds.toSet().size
        )
    }

    @Test
    fun a_seed_is_not_the_default_of_the_core() {
        // The core uses a fixed seed in its own tests.  A run of the client
        // must not use it, the queries of such a run would be recognisable.
        val default = 0xC0FFEE.toLong()
        val seeds = (0 until 64).map { EngineSeed.random() }
        assertTrue(
            "the seed of the client must not be the seed of the tests of the core",
            seeds.none { it == default }
        )
    }

    @Test
    fun a_seed_spans_the_whole_range() {
        // The seed is drawn from the whole range of the core, a seed that
        // is always small would make the queries of the client easier to
        // recognise.
        val seeds = (0 until 64).map { EngineSeed.random() }
        assertTrue(
            "the seeds have to differ in more than the lowest bytes",
            seeds.any { it shr 32 != 0L }
        )
        assertTrue(
            "a seed of zero is the seed of the core itself",
            seeds.none { it == 0L }
        )
    }
}

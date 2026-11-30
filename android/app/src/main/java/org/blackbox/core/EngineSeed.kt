package org.blackbox.core

import java.security.SecureRandom

/**
 * The seed of an engine run.
 *
 * The seed drives the blind queries of the discovery plane, the identity of
 * the nodes of the overlay and the choice of the reply paths.  A seed that
 * is used twice would let an operator recognise the queries of the second
 * run and link them to the ones of the first run, so the seed belongs to a
 * single run of the engine and never to the settings of the client.
 *
 * The client therefore draws a new seed for every start.  The settings
 * cannot carry one, so a restart cannot reuse the seed of the run before it.
 */
object EngineSeed {

    /** A new seed for an engine run. */
    fun random(): Long {
        val bytes = ByteArray(8)
        SecureRandom().nextBytes(bytes)
        var seed = 0L
        for (index in bytes.indices.reversed()) {
            seed = (seed shl 8) or (bytes[index].toLong() and 0xFF)
        }
        return seed
    }
}
